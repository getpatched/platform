"""Exercise the reporting and retry boundaries without running a package build."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from recipe_handoff import dispatch_args

COMMIT = "9efc2651550b9bd1cc266596a37b762d2a1f5f06"
TARGET = "ubuntu-focal-amd64"


class PatchCoverage(unittest.TestCase):
    def test_multiple_drift_rows(self):
        from patch_coverage import inventory
        import json
        recipes = json.loads((ROOT / "site/recipes.json").read_text())
        pending = json.loads((ROOT / "verification/pending.json").read_text())
        changed = [r for r in recipes if r["state"] == "recipe"][:2]
        for item in pending[:2]:
            item["reason"] = None
        for r in changed:
            r["commit"] = ""
        report = inventory(recipes, pending)
        self.assertEqual({row[0] for row in report if row[-1] == "drift"},
                         {r["source"] + "/" + r["target"] for r in changed + pending[:2]})

    def test_partial_review_pins_held_patches(self):
        from patch_coverage import coverage
        recipe = dict(source="sample", target=TARGET, state="recipe", commit=COMMIT,
                      version="2", baseVersion="1", patches=[
                          dict(kind="security", sha256="a"*64, cves=["A"])])
        target = dict(candidateStatus="development", baselineVersion="1",
                      packageVersion="2", targetCves=["A"])
        policy = {"sample": {"targets": {TARGET: target}}}
        review = dict(recipe, level="partial", patches=["a"*64])
        def result():
            return coverage([recipe], policy, [review], {("sample", TARGET, COMMIT)})
        self.assertEqual(result()[0][-1], "held")
        review["patches"] = ["b"*64]
        with self.assertRaises(ValueError):
            result()

    def test_pending_reason_is_bound_to_exact_revision_and_scope(self):
        from patch_coverage import reconcile
        import json
        from copy import deepcopy
        recipes = json.loads((ROOT / "site/recipes.json").read_text())
        pending = json.loads((ROOT / "verification/pending.json").read_text())
        result = reconcile(recipes, pending)
        self.assertEqual(len(pending), sum(r[-1] == "pending" for r in result))
        if not pending:
            return
        malformed = deepcopy(pending)
        candidate = deepcopy(recipes)
        for row in candidate:
            if row.get("commit") == malformed[0]["commit"]:
                row["commit"] = ""
        malformed[0]["commit"] = ""
        with self.assertRaises(ValueError):
            reconcile(candidate, malformed)
        for field in ("commit", "patches", "advisories", "reason"):
            altered = deepcopy(pending)
            altered[0][field] = ""
            with self.assertRaises(ValueError):
                reconcile(recipes, altered)
        with self.assertRaises(ValueError):
            reconcile(recipes, [])

    def test_patch_growth_cannot_inherit_a_review(self):
        from patch_coverage import coverage
        recipe = dict(source="sample", target=TARGET, state="recipe", commit=COMMIT,
                      version="2", baseVersion="1", patches=[
                          dict(kind="security", sha256="a"*64, cves=["A", "B"]),
                          dict(kind="build-compatibility", sha256="b"*64, cves=[])])
        target = dict(candidateStatus="development-verified-production-release-pending",
                      baselineVersion="1", packageVersion="2", targetCves=["A", "B"])
        policy = {"sample": {"targets": {TARGET: target}}}
        review = dict(recipe, level="security-verified", conclusion="success",
                      checkedCves=["A", "B"], patches=["a"*64, "b"*64])
        def result():
            return coverage([recipe], policy, [review], set())
        self.assertEqual(result()[0][-1], "verified")
        target["followUpAssessments"] = {"D": {}}
        with self.assertRaises(ValueError):
            result()
        review["checkedCves"].append("D")
        self.assertEqual(result()[0][-1], "verified")
        review["checkedCves"].pop()
        del target["followUpAssessments"]
        for field, value in (("commit", "f"*40), ("patches", review["patches"][::-1]),
                             ("checkedCves", ["A"]), ("checkedCves", ["A","B","C"])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                coverage([recipe], policy, [dict(review, **{field:value})], set())
        recipe["patches"].append(dict(kind="security", sha256="c"*64, cves=["C"]))
        with self.assertRaises(ValueError):
            result()
        target["targetCves"].append("C")
        with self.assertRaises(ValueError):
            result()
        with self.assertRaises(ValueError):
            coverage([], policy, [], set())
        target["candidateStatus"] = "unverified-development-candidate"
        self.assertEqual(coverage([recipe], policy, [], set())[0][-1], "pending")
        self.assertEqual(coverage([recipe], policy, [], {("sample", TARGET, COMMIT)})[0][-1], "held")


class RetryPolicy(unittest.TestCase):
    def test_exact_held_recipe_cannot_dispatch_or_consume_a_build_runner(self):
        candidate = dict(package="libpng1.6", target_id=TARGET, source_commit=COMMIT)
        for sha in [COMMIT, COMMIT.upper()]:
            with self.assertRaisesRegex(ValueError, "49146525506"):
                dispatch_args(dict(candidate, source_commit=sha))
        for change in (dict(source_commit="a"*40), dict(package="tiff"), dict(target_id="ubuntu-jammy-amd64")):
            self.assertIn("stage_on_success=false", dispatch_args({**candidate, **change}))
        workflow = (ROOT / ".github/workflows/package-verification.yml").read_text()
        self.assertIn("scripts/verification_hold.py", workflow.split("  release-approval:")[0])
        self.assertIn("needs: resolve-target", workflow.split("  release-approval:")[1].split("  package:")[0])
        result = subprocess.run([sys.executable, "-B", ROOT / "scripts/verification_hold.py",
                                 "libpng1.6", TARGET, COMMIT], capture_output=True, text=True)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("CVE-2025-65018", result.stderr)


class VendorReferences(unittest.TestCase):
    def test_require_the_whole_orig_set_from_the_exact_revision(self):
        from vendor_reference import compare
        import hashlib
        item = {"name": "sample_1.orig.tar.xz", "bytes": 20, "sha256": "a" * 64}
        data = ("Source: sample\nVersion: 1-3\nChecksums-Sha256:\n " +
                "a"*64 + " 20 sample_1.orig.tar.xz\n " + "b"*64 + " 30 sample_1-3.debian.tar.xz\n").encode()
        pin = dict(version="1-3", sha256=hashlib.sha256(data).hexdigest())
        compare(data, "sample", pin, [item])
        for doc, name, ref, files in [
            (data + b" ", "sample", pin, [item]), (data, "other", pin, [item]),
            (data, "sample", dict(pin, version="1-2"), [item]),
            (data, "sample", pin, [dict(item, sha256="d"*64)]),
            (data, "sample", pin, [item, dict(item, name="sample_1.orig-extra.tar.xz")]),
            (data, "sample", pin, []),
        ]:
            with self.assertRaises(ValueError):
                compare(doc, name, ref, files)


class Maturity(unittest.TestCase):
    def test_partial_evidence_cannot_become_a_security_verdict(self):
        from verification_status import build_level
        report = json.loads((ROOT / "evidence/libpng-focal-49146525506.json").read_text())
        previous = json.loads((ROOT / "evidence/libpng-focal-49144112191.json").read_text())
        self.assertEqual(build_level(report, previous), "build-validated")
        for key, bad in [("smoke", False), ("compatibility", False), ("pairedScan", False),
                         ("observed", 31), ("minimum", 0), ("observed", True)]:
            copy = json.loads(json.dumps(report))
            copy["routineBuild"]["tests"][key] = bad
            with self.assertRaises(ValueError):
                build_level(copy, previous)
        report["routineBuild"]["installedConsumer"]["candidate"]["debSha256"]["libpng16-16"] = "0"*64
        with self.assertRaises(ValueError):
            build_level(report, previous)

    def test_require_two_independent_passes_per_phase_for_each_cve(self):
        from verification_status import check_verdicts
        good = dict(phase="baseline", installedVersion="1", expectedVersion="1", verificationId="one",
                    passed=True, checks=[dict(cve="CVE-2025-65018", passed=True, timedOut=False)])
        second = dict(good, verificationId="two")
        check = lambda row: check_verdicts([good, row], "baseline", "1", {"CVE-2025-65018"})
        check(second)
        for bad in (good, dict(second, passed=False), dict(second, checks=[]),
                    dict(second, installedVersion="other"), dict(second, phase="patched"),
                    dict(second, checks=[dict(good["checks"][0], passed=False)])):
            with self.assertRaises(ValueError):
                check(bad)

    def test_snapshot_matches_reviewed_inputs_and_held_revision_cannot_pass(self):
        from verification_status import OUTPUT, validate
        from vendor_reference import check
        snapshot = json.loads(OUTPUT.read_text())
        validate(snapshot)
        recipes = json.loads((ROOT / "site/recipes.json").read_text())
        for row in snapshot["targets"]:
            for recipe in recipes:
                if recipe["state"] == "recipe" and all(row[k] == recipe[k] for k in ("source", "target", "commit")):
                    self.assertEqual(row["patches"], [p["sha256"] for p in recipe["patches"]])
                    for field in ("version", "baseVersion"):
                        self.assertEqual(row[field], recipe[field])
        held = next(r for r in snapshot["targets"] if r["commit"] == COMMIT)
        self.assertEqual(held["level"], "build-validated")
        self.assertEqual(held["pending"], ["CVE-2025-65018"])
        report = json.loads((ROOT / "evidence/libpng-focal-49146525506.json").read_text())
        originals = json.loads((ROOT / "evidence/libpng-focal-49144112191.json").read_text())["originalSourceFiles"]
        families = check(ROOT / "evidence/vendor-references/libpng-focal", held["source"],
                         [o for o in originals if ".orig." in o["name"]],
                         [c["cve"] for c in report["verification"]["baseline"]["checks"]])
        self.assertEqual(held["vendorReferences"], families)
        held.update(level="security-verified")
        with self.assertRaises(ValueError):
            validate(snapshot)

    def test_follow_up_is_required_even_if_all_reports_omit_it(self):
        from verification_status import required_scope
        pin = dict(source="libpng1.6", target=TARGET)
        scope = required_scope(pin)
        self.assertEqual(scope, {"CVE-2025-65018", "CVE-2026-22695", "CVE-2026-22801"})
        from verification_status import check_verdicts
        checks = [dict(cve=c, passed=True) for c in scope if c != "CVE-2026-22695"]
        reports = [dict(phase="baseline", installedVersion="1", expectedVersion="1",
                        passed=True, verificationId=name, checks=checks) for name in ("one", "two")]
        with self.assertRaises(ValueError):
            check_verdicts(reports, "baseline", "1", scope)

    def test_expired_archives_allow_only_exact_reviewed_rows(self):
        from verification_status import OUTPUT, PINS, reuse
        pins = json.loads(PINS.read_text())
        rows = json.loads(OUTPUT.read_text())["targets"]
        pin = pins[0]
        self.assertEqual(reuse(pin, ROOT), rows[0])
        for change in (dict(commit="0"*40), dict(target="new"), dict(run=5),
                       dict(sha256="0"*64), dict(references="new")):
            with self.assertRaises(ValueError):
                reuse(dict(pin, **change), ROOT)
