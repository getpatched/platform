"""Public vendor comparisons, status classification and issue handoff. No network writes."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from maintenance import advisory_status
from maintenance_issues import render, plan

PATCH = "CVE-2025-10001"
OTHER = "CVE-2025-10002"
ROW = dict(source="sample", patches=[dict(cves=[PATCH])], baseVersion="1.2.3-1")
DEBIAN = dict(distribution="Debian", codename="trixie")


class PublicVendorComparison(unittest.TestCase):
    def test_require_data_for_the_specific_debian_suite(self):
        for records in ({}, {PATCH: {"releases": {"bookworm": {"status": "open"}}}}):
            with self.subTest(records=records), self.assertRaises(ValueError):
                advisory_status(ROW, DEBIAN, {"sample": records}, "1.2.3-1")

    def test_vendor_changes_are_distinct_from_remaining_open_records(self):
        def release(status, fixed=None):
            return {"releases": {"trixie": {"status": status, "fixed_version": fixed}}}

        third = "CVE-2025-10003"
        records = {"sample": {PATCH: release("resolved", "1.2.3-2"),
                              OTHER: release("resolved", "1.2.3-9"), third: release("open")}}
        result = advisory_status(ROW, DEBIAN, records, "1.2.3-10")
        self.assertEqual([PATCH], result["vendorReview"])
        self.assertEqual([OTHER], result["vendorChanges"])
        self.assertEqual([third], result["advisories"])

    def test_pro_only_fix_cannot_confirm_a_public_vendor_replacement(self):
        profile = dict(distribution="Ubuntu", advisoryEcosystem="Ubuntu:20.04:LTS",
                       packageEcosystem="Ubuntu:Pro:20.04:LTS")
        records = {("sample", profile["packageEcosystem"]): [(PATCH, {"1.2.3-1"}, ["1.2.3-2"])]}
        result = advisory_status(ROW, profile, records, "1.2.3-3")
        self.assertEqual([], result["vendorReview"])
        self.assertEqual([], result["vendorChanges"])
        self.assertIn(PATCH, result["unclear"])
        self.assertTrue(result["publicMissing"])
        records["sample", profile["advisoryEcosystem"]] = [(OTHER, {"1.2.3-1"}, [])]
        result = advisory_status(ROW, profile, records, "1.2.3-3")
        self.assertFalse(result["publicMissing"])
        self.assertIn(PATCH, result["unclear"])


class MaintenanceHandoff(unittest.TestCase):
    def test_green_package_ci_still_assigns_missing_or_stale_platform_verification(self):
        from unittest.mock import patch
        from maintenance import assess

        target = "debian-trixie-amd64"
        row = dict(ROW, target=target, version="1.2.3-1+getpatched1", state="recipe",
                   commit="b" * 40, patches=[dict(cves=[PATCH], sha256="d" * 64)])
        archive = {"versions": {"sample": row["baseVersion"]}}
        records = {"sample": {PATCH: {"releases": {"trixie": {"status": "open"}}}}}
        policy = {"sample": {"targets": {target: {"packageVersion": row["version"]}}}}
        review = dict(source="sample", target=target, version=row["version"], baseVersion=row["baseVersion"],
                      level="security-verified", conclusion="success", commit=row["commit"], patches=["d" * 64],
                      checkedCves=[PATCH])
        def result(packages, reviews, recipe=row):
            with patch("maintenance_feeds.checks", return_value={"outcome": "success", "run": 1}):
                report = assess(recipe, DEBIAN, archive, records, set(), packages, reviews)
            return render("sample", dict(upstream={}, targets=[report]), {target: DEBIAN}, {})
        missing = result({}, [])
        self.assertIn("Missing Platform enrollment", missing["text"])
        self.assertIn("before merging", missing["text"])
        self.assertIn("before merging", result(policy, [], dict(row, version="1.2.3-1+getpatched9"))["text"])
        self.assertFalse(missing["incomplete"])
        issue = self.issue(missing)
        self.assertEqual("skip", plan("sample", result({}, []), [issue], 2)[0])
        for reviews in ([], [dict(review, commit="c" * 40)], [dict(review, patches=["a" * 64])],
                        [dict(review, checkedCves=[OTHER])], [dict(review, pending=[PATCH])]):
            stale = result(policy, reviews)
            self.assertIn("Awaiting verification", stale["text"])
            self.assertIn("before merging", stale["text"])
            self.assertIn("independent execution", stale["text"])
            self.assertIn("docs/debian-verification.md", stale["text"])
            self.assertEqual("update", plan("sample", stale, [issue], 3)[0])
        self.assertFalse(result(policy, [review])["active"])
        baseline = result({}, [], dict(row, state="baseline", patches=[]))
        self.assertNotIn("Missing Platform enrollment", baseline["text"])
        self.assertIn("Public vendor records", baseline["text"])

    def decision(self, **overrides):
        target = "debian-trixie-amd64"
        row = dict(target=target, baseVersion="1.2.3-1", version="1.2.3-1+getpatched1",
                   current="1.2.3-1", state="recipe", commit="a" * 40, ci={"outcome": "success"},
                   selected=[PATCH], gaps=[], held=True)
        row.update(overrides)
        return render("sample", dict(upstream={}, targets=[row]), {target: DEBIAN}, {})

    def test_unclear_work_names_the_missing_fact_and_preserves_the_hold(self):
        result = self.decision(gaps=["advisories"])
        self.assertTrue(result["incomplete"])
        self.assertIn("Investigation needed", result["text"])
        self.assertIn("No usable advisory feed", result["text"])
        self.assertIn("Verification hold", result["text"])

    def test_scanner_evidence_drift_routes_to_the_existing_issue(self):
        first = self.decision(assessmentGap="expiry")
        self.assertTrue(first["active"])
        self.assertIn("review deadline", first["text"])
        issue = self.issue(first)
        self.assertEqual("skip", plan("sample", first, [issue], 2)[0])
        changed = self.decision(assessmentGap="assets")
        self.assertIn("immutable", changed["text"])
        self.assertIn("Investigation needed", changed["text"])
        self.assertEqual("update", plan("sample", changed, [issue], 3)[0])

    def test_daily_inventory_requires_exact_identity_and_timely_reviews(self):
        from datetime import date
        from maintenance import assessment_gap
        row = dict(source="sample", target="debian-trixie-amd64", version="1+getpatched1", commit="a"*40)
        item = dict(row, reviewBy="2027-01-31")
        status = dict(verificationGap=None, state="recipe")
        def gap(items, today=date(2027, 1, 1), **signals):
            return assessment_gap(row, dict(status, **signals), items, today)
        self.assertIsNone(gap([item]))
        self.assertEqual("expiry", gap([item], date(2027, 1, 25)))
        self.assertEqual("signature", gap(None))
        self.assertEqual("assets", gap([dict(item, problem="assets")]))
        self.assertEqual("vendor", gap([item], vendorReview=[PATCH]))
        self.assertEqual("review", gap([dict(item, commit="c"*40)]))
        self.assertIsNone(gap(None, state="baseline"))
        self.assertIsNone(gap(None, verificationGap="missing"))

    def test_reviewed_predecessor_remains_visible_during_recipe_turnover(self):
        from datetime import date
        from maintenance import other_assessments
        target = "debian-trixie-amd64"
        prior = dict(source="sample", target=target, version="1.2.3-1+getpatched1",
                     commit="a" * 40, level="security-verified", baseVersion="1.2.3-1")
        successor = dict(prior, version="1.2.3-1+getpatched2", commit="b" * 40,
                         current="1.2.3-1", state="recipe", ci={"outcome": "success"},
                         selected=[PATCH], gaps=[], held=False, verificationGap="missing")
        for inventory in (None, [dict(prior, problem="assets")], [dict(prior, problem="signature")]):
            package = dict(upstream={}, targets=[successor])
            other_assessments({"sample": package}, [prior], inventory, date(2027, 1, 1))
            result = render("sample", package, {target: DEBIAN}, {})
            self.assertTrue(result["incomplete"])
            self.assertIn(prior["version"], result["text"])
            self.assertIn(successor["version"], result["text"])

    def test_published_version_outside_current_pins_has_its_own_warning(self):
        from datetime import date
        from maintenance import other_assessments
        target = "debian-trixie-amd64"
        item = dict(source="sample", target=target, version="1.2.3-1+getpatched1", problem="coverage")
        packages = {"sample": dict(upstream={}, targets=[])}
        other_assessments(packages, [], [item], date(2027, 1, 1))
        result = render("sample", packages["sample"], {target: DEBIAN}, {})
        self.assertTrue(result["incomplete"])
        self.assertIn(item["version"], result["text"])
        self.assertIn("published version", result["text"])

    def test_preview_uses_unsigned_inputs_only_for_prs(self):
        from unittest.mock import patch
        import maintenance
        with patch.dict("os.environ", GITHUB_EVENT_NAME="pull_request"):
            self.assertTrue(maintenance.public_assessments())
            self.assertEqual(maintenance.assessment_mode(), "unsigned PR preview")
        for event in ("schedule", "workflow_dispatch"):
            with patch.dict("os.environ", GITHUB_EVENT_NAME=event):
                self.assertEqual(maintenance.assessment_mode(), "live signatures")

    def test_candidate_archive_alerts_stop_once_public(self):
        from datetime import date
        from maintenance import archive_gap
        item = dict(run=33, artifact=22, sha256="d"*64, public=False)
        artifact = dict(id=22, expired=False, expires_at="2027-01-21T07:00:00Z",
                        digest="sha256:" + "d"*64, workflow_run={"id":33})
        def check(day):
            return archive_gap(item, date(2027, 1, day), lambda path: artifact)
        self.assertIsNone(check(1))
        self.assertEqual("archive-due", check(19))
        self.assertFalse(self.decision(assessmentGap=check(19))["incomplete"])
        def unavailable(path):
            raise OSError("GitHub unavailable")
        problem = archive_gap(item, date(2027, 1, 1), unavailable)
        failure = self.decision(assessmentGap=problem)
        self.assertTrue(failure["incomplete"])
        self.assertIn("Confirm access", failure["text"])
        artifact["expired"] = True
        self.assertEqual("archive-missing", check(19))
        item["public"] = True
        self.assertIsNone(check(19))

    def test_pro_only_coverage_requires_investigation_without_reporting_a_feed_outage(self):
        from unittest.mock import patch
        from maintenance import assess

        target = "ubuntu-focal-amd64"
        profile = dict(distribution="Ubuntu", advisoryEcosystem="Ubuntu:20.04:LTS",
                       packageEcosystem="Ubuntu:Pro:20.04:LTS")
        records = {("sample", profile["packageEcosystem"]): [(PATCH, {"1.2.3-1"}, [])]}
        row = dict(ROW, target=target, version="1.2.3-1+getpatched1", state="recipe",
                   commit="b" * 40, patches=[dict(cves=[PATCH], sha256="d" * 64)])
        with patch("maintenance_feeds.checks", return_value={"outcome": "success", "run": 1}):
            report = assess(row, profile, {"versions": {"sample": "1.2.3-1"}}, records, {("sample", target)}, {}, [])
        self.assertEqual("investigate", report["status"])
        result = render("sample", dict(upstream={}, targets=[report]), {target: profile}, {})
        self.assertTrue(result["active"])
        self.assertFalse(result["incomplete"])
        self.assertIn("Only Pro records matched", result["text"])
        self.assertIn("Investigation needed", result["text"])
        self.assertIn("Verification hold", result["text"])

    def issue(self, result):
        action, _, payload = plan("sample", result, [], 1)
        self.assertEqual("create", action)
        return dict(**payload, state="open", locked=False, user={"login": "github-actions[bot]", "type": "Bot"})

    def test_same_report_leaves_one_assignment_and_changed_evidence_preserves_notes(self):
        first = self.decision(advisories=[OTHER])
        issue = self.issue(first)
        issue["body"] = "Notes\r\n" + issue["body"].replace("\n", "\r\n") + "\r\nDecision"
        self.assertEqual("skip", plan("sample", first, [issue], 2)[0])
        changed = self.decision(current="1.2.3-2", ordering="overtakes")
        action, _, payload = plan("sample", changed, [issue], 3)
        self.assertEqual("update", action)
        self.assertTrue(payload["body"].startswith("Notes\r\n"))
        self.assertTrue(payload["body"].endswith("\r\nDecision"))
        self.assertIn("rebase or retire", payload["body"])

    def test_recovery_keeps_issue_closed_but_recurrence_reopens_it(self):
        failure = self.decision(ci={"outcome": "failure", "run": 11})
        issue = dict(self.issue(failure), state="closed")
        self.assertEqual("skip", plan("sample", failure, [issue], 2)[0])
        action, _, payload = plan("sample", self.decision(), [issue], 3)
        self.assertEqual("update", action)
        self.assertNotIn("state", payload)
        issue.update(payload)
        self.assertIn("No current signal", issue["body"])
        action, _, payload = plan("sample", failure, [issue], 4)
        self.assertEqual("reopen", action)
        self.assertEqual("open", payload["state"])

    def test_conflicting_or_edited_assignments_require_manual_review(self):
        result = self.decision(advisories=[OTHER])
        issue = self.issue(result)
        with self.assertRaises(ValueError):
            plan("sample", result, [issue, issue], 2)
        issue["body"] = issue["body"].replace(OTHER, "removed")
        with self.assertRaises(ValueError):
            plan("sample", result, [issue], 2)

    def test_retired_only_source_clears_stale_instructions_without_opening_an_issue(self):
        from unittest.mock import patch
        import maintenance
        row = dict(source="sample", target="debian-trixie-amd64", state="retired")
        with patch("maintenance.repositories", return_value={"sample": "packaging-sample main"}), \
                patch("maintenance.inventory", return_value=([row], [], [])), \
                patch("maintenance.public_assessments", return_value=[]):
            report = maintenance.collect()
        self.assertEqual(report["active"], 0)
        recovered = render("sample", report["packages"]["sample"], {}, {})
        self.assertFalse(recovered["active"])
        self.assertEqual(plan("sample", recovered, [], 3)[0], "skip")
        issue = dict(self.issue(self.decision(ordering="overtakes")), state="closed")
        action, _, payload = plan("sample", recovered, [issue], 3)
        self.assertEqual(action, "update")
        self.assertNotIn("state", payload)
        self.assertIn("retired", payload["body"])


class ReportStatus(unittest.TestCase):
    def test_bad_metadata_marks_only_its_source_for_investigation(self):
        import json
        from unittest.mock import patch
        from maintenance import inventory
        from recipe_directory import generate

        # The directory reader is the external input to the status report.
        valid = {"source": "working", "target": "debian-trixie-amd64"}
        records = [AttributeError("list has no attribute get"), json.dumps([valid])]
        public = {s: f"packaging-{s} main" for s in ("broken", "working")}
        with patch("maintenance.generate", autospec=generate, side_effect=records):
            rows, _, missing = inventory(public, set(public))
        self.assertEqual([valid], rows)
        self.assertEqual(["broken"], missing)
        result = render("broken", {"upstream": {"error": "inventory"}, "targets": []}, {}, {})
        self.assertTrue(result["incomplete"])
        self.assertIn("Investigation needed", result["text"])


    def test_scheduled_drift_success_does_not_clear_a_failed_package_build(self):
        from unittest.mock import patch
        from maintenance_feeds import checks
        row = dict(source="sample", branch="main", commit="a" * 40)
        common = dict(head_branch="main", head_sha=row["commit"], status="completed",
                      head_repository={"full_name": "getpatched/packaging-sample"})
        runs = [dict(common, id=22, event="schedule", conclusion="success"),
                dict(common, id=21, event="push", conclusion="failure")]
        with patch("maintenance_feeds.github", return_value={"workflow_runs": runs}):
            self.assertEqual({"run": 21, "outcome": "failure"}, checks(row))
            self.assertEqual({"run": 22, "outcome": "success"}, checks(row, "schedule"))

    def test_default_branch_drift_failure_is_a_source_signal(self):
        default_ci = dict(commit="a" * 40, schedule=dict(run=81, outcome="failure"),
                          push=dict(run=80, outcome="success"))
        package = {"upstream": {}, "targets": [], "defaultCI": default_ci}
        result = render("sample", package, {}, {})
        self.assertTrue(result["active"])
        self.assertIn("scheduled drift", result["text"])
        self.assertIn("/actions/runs/81", result["text"])
        default_ci["schedule"] = dict(run=None, outcome="unobserved")
        self.assertFalse(render("sample", package, {}, {})["active"])

    def test_new_run_link_alone_does_not_reopen_the_assignment(self):
        def report(number, outcome):
            default = dict(commit="a" * 40, schedule=dict(run=number, outcome=outcome))
            return render("sample", dict(upstream={}, targets=[], defaultCI=default), {}, {})

        first = report(81, "failure")
        repeated = report(82, "failure")
        self.assertIn("/actions/runs/82", repeated["text"])
        self.assertEqual(first["digest"], repeated["digest"])
        self.assertNotEqual(first["digest"], report(83, "timed_out")["digest"])
