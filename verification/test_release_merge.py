"""Release readiness and merge boundaries. No live dispatch or publication."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


class ReleaseMerge(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads((ROOT / "packages.json").read_text())
        self.rows = json.loads((ROOT / "site/verification-status.json").read_text())["targets"]
        self.row = next(r for r in self.rows if r["source"] == "libgit2" and r["target"] == "ubuntu-jammy-amd64")
        self.proof = dict(package=self.row["source"], target_id=self.row["target"],
                          source_commit=self.row["commit"], sourceTip=self.row["commit"],
                          artifact_digest="sha256:" + "a"*64, attempt=1, tag="b"*40,
                          run_url="https://github.com/getpatched/packaging-libgit2/actions/runs/123/attempts/1")

    def test_only_exact_verified_and_enabled_candidates_can_be_prepared(self):
        from release_merge import readiness
        result = readiness(self.policy, self.proof)
        self.assertEqual(result["verificationRun"], self.row["run"])
        self.assertEqual(result["access"]["policy"], "public-after-checks")
        self.assertEqual(result["access"]["sponsorDelayHours"], 0)
        config = self.policy["packages"][self.row["source"]]["targets"][self.row["target"]]
        with patch.dict(config, candidateStatus="development-verified-sponsor-flow-pending"):
            with self.assertRaises(ValueError):
                readiness(self.policy, self.proof)
        with patch("release_merge.require_fresh_attempt", side_effect=ValueError("hold")):
            with self.assertRaisesRegex(ValueError, "hold"):
                readiness(self.policy, self.proof)
        with self.assertRaises(ValueError):
            readiness(self.policy, dict(self.proof, source_commit="d"*40))
        self.policy["targets"][self.row["target"]]["repository"]["enabled"] = False
        with self.assertRaises(ValueError):
            readiness(self.policy, self.proof)

    def test_only_one_new_preflight_artifact_can_be_merged(self):
        from release_merge import readiness, path_for, check_receipt, encode, check_change
        import hashlib
        base = "d"*40
        doc = dict(readiness(self.policy, self.proof), base=base, run=789, attempt=1)
        name = path_for(self.proof)
        raw = encode(doc)
        run = dict(id=789, run_attempt=1, head_sha=base, head_branch="main", event="workflow_dispatch",
                   repository={"full_name": "getpatched/platform"}, head_repository={"full_name": "getpatched/platform"},
                   status="completed", conclusion="success", path=".github/workflows/prepare-release.yml")
        artifact = dict(name="release-ready-" + hashlib.sha256(raw).hexdigest(),
                        expired=False, workflow_run=dict(id=789, head_sha=base))

        def api(path):
            if path.endswith("/runs/789"):
                return run
            if path.endswith("/runs/789/artifacts?per_page=100"):
                return {"artifacts": [artifact]}
            self.fail(path)

        self.assertIsNone(check_change([("M", "README.md")]))
        self.assertEqual(check_change([("A", name)]), name)
        for changes in [[("M", name)], [("D", name)], [("A", name), ("M", "scripts/foo.py")]]:
            with self.assertRaises(ValueError):
                check_change(changes)
        from datetime import date
        assessment = json.loads((ROOT / "verification/assessments" / f"{self.row['run']}.json").read_bytes())
        check_receipt(self.policy, raw, name, api, base=base, today=date.fromisoformat(assessment["reviewed"]))
        with self.assertRaisesRegex(ValueError, "renewed review"):
            check_receipt(self.policy, raw, name, api, base=base, today=date(2099, 1, 1))
        for change in (dict(version="other"), dict(verificationRun=9), dict(proof=dict(self.proof, tag="e"*40))):
            with self.assertRaises(ValueError):
                check_receipt(self.policy, encode(dict(doc, **change)), name, api, base=base)
        with self.assertRaises(ValueError):
            check_receipt(self.policy, raw, name, api, base="e"*40)
        for field, value in [("run_attempt", 2), ("head_branch", "other"), ("conclusion", "failure"),
                             ("event", "pull_request"), ("path", ".github/workflows/other.yml")]:
            old = run[field]
            run[field] = value
            with self.assertRaises(ValueError):
                check_receipt(self.policy, raw, name, api, base=base)
            run[field] = old
        artifact["expired"] = True
        with self.assertRaises(ValueError):
            check_receipt(self.policy, raw, name, api, base=base)

    def test_release_requires_one_merged_pr_with_the_approved_blob(self):
        from release_merge import merged_pr, path_for
        import hashlib
        path, raw = path_for(self.proof), b"reviewed"
        base, merged = "c"*40, "d"*40
        entry = dict(filename=path, status="added", sha=hashlib.sha1(b"blob 8\0reviewed").hexdigest())
        change = dict(sha=merged, parents=[dict(sha=base)], files=[entry])
        pr = dict(merged_at="2026-01-01", merge_commit_sha=merged,
                  base={"ref": "main", "repo": {"full_name": "getpatched/platform"}})

        def api(endpoint):
            if "/commits?" in endpoint:
                return [dict(sha=merged)]
            if endpoint.endswith("/pulls"):
                return [pr]
            if endpoint.endswith("/commits/" + merged):
                return change
            self.fail(endpoint)

        merged_pr(path, raw, base, api)
        for obj, key, value in [(entry, "sha", base), (pr, "merged_at", None), (pr, "merge_commit_sha", base),
                                (change, "files", [entry, entry]), (change, "parents", [dict(sha=merged)])]:
            old = obj[key]
            obj[key] = value
            with self.assertRaises(ValueError):
                merged_pr(path, raw, base, api)
            obj[key] = old

    def test_release_route_and_retries_obey_the_approved_policy(self):
        from release_merge import readiness, prepare_record
        public = readiness(self.policy, self.proof)
        self.assertEqual(public["access"]["sponsorDelayHours"], 0)
        row = next(r for r in self.rows if r["source"] == "libxml2")
        early = readiness(self.policy, dict(self.proof, package=row["source"], target_id=row["target"],
                                             source_commit=row["commit"]))
        self.assertEqual(early["access"]["sponsorDelayHours"], 168)
        self.assertEqual(early["access"]["policy"], "sponsor-first")
        title = f"Verify libgit2 on {self.row['target']} at {self.row['commit']}"
        with self.assertRaisesRegex(ValueError, "already"):
            prepare_record(self.policy, self.proof, "c"*40, 100, 1, {title})
        with TemporaryDirectory() as tmp, patch("release_merge.ROOT", Path(tmp)):
            doc = prepare_record(self.policy, self.proof, "c"*40, 100, 1, set())
        self.assertEqual(doc["proof"]["tag"], self.proof["tag"])
        self.assertEqual(doc["access"], public["access"])

    def test_public_verification_must_be_the_reviewed_attempt_and_artifact(self):
        from release_merge import readiness, verification_run
        r = self.row
        pin = next(p for p in json.loads((ROOT / "verification/reviews.json").read_text()) if p["run"] == r["run"])
        doc = readiness(self.policy, self.proof)
        run = dict(id=r["run"], run_attempt=pin["attempt"], head_sha=pin["platformCommit"],
                   head_branch="main", event="workflow_dispatch", status="completed", conclusion="success",
                   path=".github/workflows/package-verification.yml", repository={"full_name": "getpatched/platform"},
                   head_repository={"full_name": "getpatched/platform"},
                   display_title=f"Verification only {r['source']} on {r['target']} at {r['commit']}")
        artifact = dict(id=pin["artifact"], digest="sha256:" + pin["sha256"], expired=False,
                        name=f"verification-{r['source']}-{r['target']}-{r['run']}-{pin['attempt']}",
                        workflow_run=dict(id=r["run"], head_sha=pin["platformCommit"]))
        def api(path):
            return artifact if "/artifacts/" in path else run
        verification_run(doc, api)
        for obj, key, value in [(artifact, "digest", "sha256:" + "a"*64), (artifact, "expired", True),
                                (run, "run_attempt", 5), (run, "head_branch", "other"),
                                (run, "display_title", "Verify"), (run, "conclusion", "failure")]:
            old = obj[key]
            obj[key] = value
            with self.assertRaises(ValueError):
                verification_run(doc, api)
            obj[key] = old

    def test_release_version_cannot_be_promoted_again_from_another_commit(self):
        from release_merge import encode, path_for, prepare_record, unique_version
        with TemporaryDirectory() as tmp, patch("release_merge.ROOT", Path(tmp)):
            doc = prepare_record(self.policy, self.proof, "c"*40, 100, 1, set())
            other = dict(self.proof, source_commit="d"*40)
            path = Path(tmp) / path_for(other)
            path.parent.mkdir(parents=True)
            path.write_bytes(encode(dict(doc, proof=other)))
            unique_version(dict(doc, proof=other))
            unique_version(dict(doc, version=doc["version"]+"2"))
            with self.assertRaisesRegex(ValueError, "version"):
                unique_version(doc)
            with self.assertRaisesRegex(ValueError, "version"):
                prepare_record(self.policy, self.proof, "c"*40, 101, 1, set())

    def test_preflight_covers_all_and_only_selected_vendor_binaries(self):
        from release_merge import vendor_check
        from unittest.mock import patch
        import runpy
        audit = runpy.run_path(str(ROOT / "scripts/check-vendor-apt-versions.py"))
        with patch.dict(audit, audit_target=lambda *a: False):
            with self.assertRaisesRegex(ValueError, "vendor"):
                vendor_check(self.policy, self.proof, Path("unused"), audit)
        with patch.dict(audit, audit_target=lambda *a: True) as checked:
            rows = vendor_check(self.policy, self.proof, Path("unused"), checked)
            self.assertEqual(rows, [row for row in audit["configured_rows"](self.policy, self.row["target"])
                                    if row[0] == self.row["source"]])

    def test_promotion_automation_is_scoped_to_main_and_never_grants_pr_secrets(self):
        workflows = ROOT / ".github/workflows"
        quality = (workflows / "platform-quality.yml").read_text()
        self.assertIn("release_merge.py check-pr", quality.split("  catalogue:")[1])
        self.assertNotIn("pull_request_target", quality)
        preflight = (workflows / "prepare-release.yml").read_text()
        for text in ("workflow_dispatch:", "github.ref == 'refs/heads/main'", "getpatched-index-build",
                     "GETPATCHED_APPROVED_TAG_OBJECT", "release_merge.py prepare", "release-ready-"):
            self.assertIn(text, preflight)
        for text in ("actions: write", "contents: write", "id-token: write", "secrets.", "stage_on_success"):
            self.assertNotIn(text, preflight)
        reconcile = (workflows / "package-requests.yml").read_text()
        self.assertIn('paths: ["promotions/**/*.json"]', reconcile)
        self.assertIn("--merged-only", reconcile)

    def test_push_selects_only_the_added_release(self):
        from package_requests import merged_path
        from release_merge import path_for
        from unittest.mock import patch
        name = path_for(self.proof)
        with patch.dict("os.environ", GITHUB_EVENT_NAME="push", GITHUB_REF="refs/heads/main", GITHUB_SHA="a"*40):
            entry = dict(status="added", filename=name)
            self.assertEqual(merged_path(lambda _: dict(files=[entry])), name)
            for files in ([], [entry, entry], [dict(entry, status="modified")], [dict(entry, filename="foo")]):
                with self.assertRaises(ValueError):
                    merged_path(lambda _: dict(files=files))

    def test_install_checks_wait_for_signed_public_listing(self):
        from release_merge import public_clients, path_for, encode, readiness
        from tempfile import TemporaryDirectory
        doc = readiness(self.policy, self.proof)
        check = dict(source=self.row["source"], target=self.row["target"], version=doc["version"], listed=True)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(public_clients([check], root), [])
            path = root / path_for(self.proof)
            path.parent.mkdir(parents=True)
            path.write_bytes(encode(doc))
            self.assertEqual(public_clients([dict(check, listed=False), dict(check, version="other")], root), [])
            self.assertEqual(public_clients([check], root), [dict(source=check["source"], target=check["target"],
                                                                promotion=False, commit=self.row["commit"],
                                                                policy=doc["policySha256"])])
            import refresh_catalogue
            row = next(r for r in self.rows if r["source"] == "libxml2")
            proof = dict(self.proof, package="libxml2", target_id=row["target"], source_commit=row["commit"])
            doc = readiness(self.policy, proof)
            path = root / path_for(proof)
            path.parent.mkdir(parents=True)
            path.write_bytes(encode(doc))
            early = dict(source="libxml2", target=row["target"], version=doc["version"], listed=True)
            clients = public_clients([check, early], root)
            self.assertEqual([x["promotion"] for x in clients], [False, True])
            for client in clients:
                refresh_catalogue.apt.live_target_policy(self.policy, client["source"], client["target"],
                                                         promotion=client["promotion"])

    def test_sponsor_receipt_is_bound_to_healthy_early_listing_and_exact_commit(self):
        from sponsor_receipt import capture, validate_window
        from datetime import datetime, timezone
        from release_merge import readiness
        row = next(r for r in self.rows if r["source"] == "libxml2")
        proof = dict(self.proof, package="libxml2", target_id=row["target"], source_commit=row["commit"])
        doc = readiness(self.policy, proof)
        now = datetime(2026, 12, 10, tzinfo=timezone.utc)
        record = dict(id="test-release", repository="getpatched/packaging-libxml2", state="sponsor-period",
                      source_commit=row["commit"], tag=f"getpatched/{row['target']}/{doc['version']}",
                      public_after="2026-12-14T07:11:05.031Z",
                      required_assets=[dict(name="example.deb", sha256="d"*64)],
                      source_assets=[dict(name="example.dsc", sha256="e"*64)])
        active = dict(healthy=True, id="focal-20261209T010101-r123-early", release_ids=[record["id"]])
        inventory = dict(releases=[record], active_snapshot=active)
        observation = dict(channel="early", commit=row["commit"], source="libxml2", version=doc["version"],
                           target=row["target"], until=record["public_after"])
        receipt = capture(doc, inventory, [observation], now)
        self.assertEqual(receipt["privateBinaryExpectedHashes"], {"example.deb": "d"*64})
        validate_window(doc, receipt)
        for field in ("version", "commit", "target", "until", "channel"):
            self.assertIsNone(capture(doc, inventory, [dict(observation, **{field:"different"})], now))
        with patch.dict(active, healthy=False):
            self.assertIsNone(capture(doc, inventory, [observation], now))
        with self.assertRaises(ValueError):
            validate_window(doc, dict(receipt, publicAfter="2026-12-13T07:11:05.031Z"))
        with self.assertRaises(ValueError):
            validate_window(doc, dict(receipt, commit="1"*40))
        import hashlib
        import io
        import zipfile
        import sponsor_receipt
        from refresh_catalogue import apt
        evidence, deadline = apt.promotion_window("libxml2", row["target"], doc["version"],
                                                  datetime(2026, 12, 15, tzinfo=timezone.utc), receipt)
        with self.assertRaisesRegex(ValueError, "window is open"):
            apt.promotion_window("libxml2", row["target"], doc["version"], now, receipt)
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("window.json", json.dumps(evidence))
        raw = archive.getvalue()
        head = "4"*40
        repo = {"full_name":"getpatched/platform"}
        run = dict(path=".github/workflows/repository-snapshot.yml", head_branch="main", event="schedule",
                   head_sha=head, repository=repo, head_repository=repo, conclusion="success", status="completed")
        artifact = dict(name="sponsor-window-" + receipt["promotion"], expired=False, id=22,
                        workflow_run=dict(id=77, head_branch="main", head_sha=head),
                        size_in_bytes=len(raw), digest="sha256:" + hashlib.sha256(raw).hexdigest())
        def api(path):
            return run if path.endswith("/runs/77") else dict(artifacts=[artifact])
        with TemporaryDirectory() as tmp, patch("sponsor_receipt.ROOT", Path(tmp)), \
                patch("sponsor_receipt.subprocess.check_output", return_value=raw):
            self.assertEqual(sponsor_receipt.read_window(doc, api), receipt)
            for record, changes in [(run, dict(path="other")), (run, dict(event="pull_request")),
                                    (artifact, dict(expired=True)), (artifact, dict(digest="sha256:"+"f"*64))]:
                with patch.dict(record, changes), self.assertRaises(ValueError):
                    sponsor_receipt.read_window(doc, api)

    def test_unlisted_releases_report_waiting_and_stalled_publication(self):
        from datetime import datetime, timedelta, timezone
        from release_merge import availability_status, pending_promotions, encode, path_for, readiness
        now = datetime(2026, 12, 12, tzinfo=timezone.utc)
        late = now - timedelta(hours=9)
        doc = readiness(self.policy, self.proof)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / path_for(self.proof)
            path.parent.mkdir(parents=True)
            path.write_bytes(encode(doc))
            check = dict(source=self.row["source"], target=self.row["target"], version=doc["version"], listed=False)
            self.assertEqual(pending_promotions([check], root), [path_for(self.proof)])
            self.assertEqual(pending_promotions([dict(check, listed=True)], root), [])
            newer = [dict(check, version="next", listed=True)]
            self.assertEqual(pending_promotions(newer, root), [path_for(self.proof)])
            self.assertEqual(pending_promotions([], root), [path_for(self.proof)])
            import hashlib
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            outcome = root / "evidence/release-outcomes" / (digest + ".json")
            outcome.parent.mkdir(parents=True)
            decision = dict(promotionSha256=digest, decision="withdrawn", reason="Withdrawn by operator",
                            evidence="https://github.com/getpatched/platform/pull/42")
            outcome.write_bytes(encode(dict(decision, promotionSha256="a"*64)))
            with self.assertRaises(ValueError):
                pending_promotions(newer, root)
            outcome.write_bytes(encode(decision))
            self.assertEqual(pending_promotions(newer, root), [])
            self.assertEqual(pending_promotions([check], root), [path_for(self.proof)])
            from release_merge import check_policy_transition
            config = self.policy["packages"][check["source"]]["targets"][check["target"]]
            with patch("release_merge.ROOT", root), patch("release_merge.subprocess.check_output") as original:
                check_policy_transition(self.policy, "a"*40)
                original.assert_not_called()
                with patch.dict(config, packageVersion="next"):
                    original.return_value = b"different"
                    with self.assertRaises(ValueError):
                        check_policy_transition(self.policy, "a"*40)
                    original.return_value = outcome.read_bytes()
                    check_policy_transition(self.policy, "a"*40)
                    self.assertIn("a"*40 + ":evidence/release-outcomes/" + digest + ".json", original.call_args.args[0])
            outcome.write_bytes(encode(dict(decision, decision="published", reason="Signed APT verified",
                                           evidence="https://github.com/getpatched/platform/actions/runs/99")))
            self.assertEqual(pending_promotions(newer, root), [])
        self.assertFalse(availability_status(doc, now, now, None)[0])
        self.assertTrue(availability_status(doc, late, now, None)[0])
        sponsor = dict(doc, access=dict(policy="sponsor-first", sponsorDelayHours=168))
        self.assertTrue(availability_status(sponsor, late, now, None)[0])
        self.assertFalse(availability_status(sponsor, late, now, now+timedelta(days=6))[0])
        self.assertTrue(availability_status(sponsor, late, now, now-timedelta(hours=5))[0])

    def test_existing_source_or_binary_release_blocks_a_new_promotion(self):
        from release_merge import require_unpublished, readiness
        doc = readiness(self.policy, self.proof)
        require_unpublished(doc, lambda _: [])
        for prefix in ("getpatched", "getpatched-source"):
            tag = f"{prefix}/{self.row['target']}/{doc['version']}"
            with self.assertRaisesRegex(ValueError, "reserved"):
                require_unpublished(doc, lambda _: [{"tag_name": tag}])

    def test_published_provenance_matches_raw_policy_and_recipe(self):
        import hashlib
        from release_merge import readiness
        from refresh_catalogue import apt
        digest = hashlib.sha256((ROOT / "packages.json").read_bytes()).hexdigest()
        self.assertEqual(readiness(self.policy, self.proof)["policySha256"], digest)
        proof = dict(sourceCommit=self.row["commit"], platformPolicySha256=digest)
        apt.check_promoted_provenance(proof, self.row["commit"], digest)
        for field in proof:
            with self.assertRaises(ValueError):
                apt.check_promoted_provenance(dict(proof, **{field:"bad"}), self.row["commit"], digest)
