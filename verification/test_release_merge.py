"""Release readiness and merge boundaries. No live dispatch or publication."""
import json
from pathlib import Path
import sys
import unittest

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
        for source in ("libpng1.6", "tiff", "brotli"):
            row = next(r for r in self.rows if r["source"] == source)
            with self.assertRaises(ValueError):
                readiness(self.policy, dict(self.proof, package=source, target_id=row["target"],
                                            source_commit=row["commit"]))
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
        check_receipt(self.policy, raw, name, api, base=base)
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
            self.assertEqual(public_clients([check], root), [dict(source=check["source"], target=check["target"])])
