import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import package_requests as requests

SOURCE = "libgit2"
TARGET = "ubuntu-jammy-amd64"
SHA = "a" * 40
TIP = "b" * 40
TAG = "c" * 40
NOW = datetime.now(timezone.utc)


class Requests(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads((ROOT / "packages.json").read_text())
        self.config = self.policy["packages"][SOURCE]["targets"][TARGET]
        self.request = dict(operation="verify", version=self.config["packageVersion"], commit=SHA,
                            run="https://github.com/getpatched/packaging-libgit2/actions/runs/123/attempts/1")
        self.manifest = dict(schemaVersion=3, package=dict(source=SOURCE),
                             project=dict(repository="getpatched/packaging-libgit2"),
                             targets=[dict(id=TARGET, file="targets/ubuntu/jammy-amd64.json")])
        self.recipe = dict(id=TARGET, packageVersion=self.config["packageVersion"], schemaVersion=2,
                           status="unreleased-development-candidate", binaryPackages=self.config["binaryPackages"],
                           source=dict(version=self.config["baselineVersion"]), releaseSerial=self.config["releaseSerial"],
                           releaseAccess=self.config["releaseAccess"], patches=["security"])
        self.seen = set()
        self.candidate = dict(package=SOURCE, target_id=TARGET, source_commit=SHA, attempt=1)
        self.created = NOW
        self.signed = True
        self.protected = True
        self.tag = f"getpatched/{TARGET}/{self.request['version']}"
        environment = patch.dict(os.environ, {"GITHUB_SHA": TIP, "GH_TOKEN": "fixture",
                                             "REPOSITORY_ENABLED": "true"}, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

    def api(self, path):
        if "/workflows/" in path:
            return dict(total_count=0, workflow_runs=[])
        if "/branches/" in path:
            name = path.split("/branches/")[1].replace("%2F", "/")
            return dict(name=name, protected=self.protected, commit=dict(sha=TIP if name == "main" else SHA))
        if "/contents/" in path:
            filename = path.split("/contents/")[1].split("?")[0]
            content = json.dumps(self.manifest if filename == "package-manifest.json" else self.recipe).encode()
            return dict(type="file", encoding="base64", path=filename,
                        size=len(content), content=base64.b64encode(content))
        if path.endswith("/runs/123"):
            return dict(created_at=self.created.isoformat(), run_attempt=1, conclusion="success")
        if "/git/ref/tags/" in path:
            return dict(ref="refs/tags/" + self.tag, object=dict(type="tag", sha=TAG))
        if "/git/tags/" in path:
            return dict(sha=TAG, tag=self.tag, object=dict(type="commit", sha=SHA),
                        verification=dict(verified=self.signed, reason="valid"))
        self.fail(path)

    def process(self):
        with patch.object(requests, "resolve", return_value=self.candidate):
            requests.process(self.policy, SOURCE, TARGET, self.request, "main", TIP, NOW, self.seen, True, self.api)

    @patch("subprocess.run")
    def test_verify_only_and_duplicate(self, dispatch):
        self.process()
        self.process()
        dispatch.assert_called_once()
        self.assertIn("stage_on_success=false", dispatch.call_args.args[0])
        self.assertIn("request_id=123-1", dispatch.call_args.args[0])
        self.assertEqual(self.seen, {f"Verification only {SOURCE} on {TARGET} at {SHA} request 123-1"})

    @patch("subprocess.run")
    def test_rejects_untrusted_inputs_and_expired_runs(self, dispatch):
        self.created -= timedelta(days=15)
        self.process()
        with patch.dict(self.request, operation="release"), self.assertRaisesRegex(ValueError, "expired"):
            self.process()
        self.created = NOW
        for changes in [dict(run=self.request["run"].replace("libgit2", "libxml2")), dict(operation="publish"),
                        dict(commit=TIP), dict(version="other"), dict(extra=True)]:
            with patch.dict(self.request, changes), self.assertRaises(ValueError):
                self.process()
        self.protected = False
        with self.assertRaises(ValueError):
            self.process()
        dispatch.assert_not_called()

    @patch("subprocess.run")
    def test_aged_dispatch_is_never_retried_or_accepted_as_fresh(self, dispatch):
        self.created -= timedelta(days=30)
        self.request.update(operation="release")
        title = f"Verify {SOURCE} on {TARGET} at {SHA}"
        def api(path):
            if "/workflows/" in path:
                self.assertIn(self.created.date().isoformat(), path)
                self.assertIn("..", path)
                return dict(total_count=1, workflow_runs=[dict(id=111, display_title=title)])
            return self.api(path)
        args = (self.policy, SOURCE, TARGET, self.request, "main", TIP, NOW, set())
        requests.process(*args, True, api)
        with self.assertRaisesRegex(ValueError, "expired"):
            requests.process(*args, False, api, recheck=True)
        dispatch.assert_not_called()

    @patch("subprocess.run")
    def test_release_needs_verified_tag_exact_approval_policy_and_credential(self, dispatch):
        self.request["operation"] = "release"
        with self.assertRaisesRegex(ValueError, "approval"):
            self.process()
        os.environ["APPROVED_TAG_OBJECT"] = "getpatched/packaging-libgit2@" + TAG
        with self.assertRaisesRegex(ValueError, "credential"):
            self.process()
        os.environ["RELEASE_DISPATCH_TOKEN"] = "fixture-release"
        self.signed = False
        with self.assertRaisesRegex(ValueError, "tag"):
            self.process()
        self.signed = True
        with patch.dict(self.policy["targets"][TARGET]["repository"], enabled=False), self.assertRaises(ValueError):
            self.process()
        with patch.dict(self.config, candidateStatus="development-verified-sponsor-flow-pending"), self.assertRaises(ValueError):
            self.process()
        for env in [{"REPOSITORY_ENABLED": "false"}, {"GITHUB_SHA": SHA},
                    {"APPROVED_TAG_OBJECT": "getpatched/packaging-libgit2@" + TIP}]:
            with patch.dict(os.environ, env), self.assertRaises(ValueError):
                self.process()
        with patch.dict(self.recipe, releaseAccess={}), self.assertRaises(ValueError):
            self.process()
        with self.assertRaisesRegex(ValueError, "merged release PR"):
            self.process()
        dispatch.assert_not_called()
        with patch("package_requests.require_promotion", return_value="1"*64):
            self.process()
            self.process()
        dispatch.assert_called_once()
        self.assertEqual(dispatch.call_args.args[0][-1], "stage_on_success=true")
        self.assertEqual(dispatch.call_args.kwargs["env"]["GH_TOKEN"], "fixture-release")
        self.assertEqual(self.seen, {f"Verify {SOURCE} on {TARGET} at {SHA}"})

    @patch("subprocess.run")
    def test_manifest_and_build_must_select_the_same_nonbaseline_target(self, dispatch):
        for changes in [dict(package=dict(source="wrong")), dict(project=dict(repository="other")),
                        dict(targets=self.manifest["targets"] * 2), dict(targets=[dict(id=TARGET, file="different")])]:
            with patch.dict(self.manifest, changes), self.assertRaises(ValueError):
                self.process()
        for changes in [dict(status="ci-baseline"), dict(schemaVersion=3), dict(patches=[]), dict(binaryPackages=[])]:
            with patch.dict(self.recipe, changes), self.assertRaises(ValueError):
                self.process()
        dispatch.assert_not_called()

    def test_shared_default_and_target_branch_may_change_only_requests(self):
        def api(path):
            if "/compare/" in path:
                return dict(status="ahead", merge_base_commit=dict(sha=SHA))
            if "/trees/" in path:
                return dict(truncated=False, tree=[dict(path="requests", mode="040000", sha=path[-40:]),
                                                   dict(path="patches", mode="040000", sha=patches[path[-40:]])])
            return self.api(path)
        patches = {SHA: SHA, TIP: SHA}
        args = ("repo", "main", "main", TIP, SHA, api)
        self.assertEqual(requests.current_source(*args), TIP)
        patches[TIP] = TIP
        with self.assertRaises(ValueError):
            requests.current_source(*args)

    def test_fail_closed_if_history_is_incomplete(self):
        with self.assertRaises(ValueError):
            requests.history(NOW, lambda path: dict(total_count=1001, workflow_runs=[]))

        records = [dict(id=i, display_title=str(i)) for i in range(100)]
        for pages in [
            [dict(total_count=2, workflow_runs=records[:1])],
            [dict(total_count=101, workflow_runs=records), dict(total_count=101, workflow_runs=records[:1])],
            [dict(total_count=101, workflow_runs=records), dict(total_count=100, workflow_runs=[])],
        ]:
            with self.assertRaises(ValueError):
                requests.history(NOW, lambda path: pages.pop(0))
        pages = [dict(total_count=101, workflow_runs=records),
                 dict(total_count=101, workflow_runs=[dict(id=101, display_title="last")])]
        self.assertIn("last", requests.history(NOW, lambda path: pages.pop(0)))

    @patch("package_requests.process")
    def test_bad_request_does_not_block_another_package(self, process):
        self.policy["packages"] = {s: self.policy["packages"][s] for s in ("libarchive", SOURCE)}

        def api(path):
            if "/workflows/" in path:
                return dict(total_count=0, workflow_runs=[])
            if "/trees/" in path:
                if path.endswith(TIP):
                    return dict(truncated=False, tree=[dict(path="requests", type="tree", sha=SHA)])
                target = TARGET if SOURCE in path else "ubuntu-focal-amd64"
                tree = [dict(path=target + ".json", mode="100644")]
                if SOURCE in path:
                    tree.extend([dict(path="README.md", mode="100644"), dict(path="ubuntu-focal-amd64.json", mode="120000")])
                return dict(truncated=False, tree=tree)
            if "/contents/" in path:
                data = json.dumps(self.request) if SOURCE in path else "[" * 10000 + "]" * 10000
                return dict(type="file", encoding="base64", path=path.split("/contents/")[1].split("?")[0],
                            size=len(data), content=base64.b64encode(data.encode()))
            if "/branches/" in path:
                return self.api(path)
            return dict(private=False, full_name=path[6:], archived=False, default_branch="main")

        with self.assertRaisesRegex(SystemExit, "libarchive.*unexpected files.*ubuntu-focal-amd64.*regular target"):
            requests.reconcile(self.policy, True, api)
        process.assert_called_once()
        self.assertEqual(process.call_args.args[1:4], (SOURCE, TARGET, self.request))

    @patch("subprocess.run")
    def test_duplicate_release_operation_is_never_accepted(self, dispatch):
        content = b'{"operation":"verify","operation":"release"}'
        data = dict(type="file", encoding="base64", path="request.json", size=len(content),
                    content=base64.b64encode(content))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            requests.read_json("repo", TIP, "request.json", lambda path: data)
        dispatch.assert_not_called()

    @patch("subprocess.run")
    def test_staging_proof_requires_current_approved_exact_request_without_dispatch(self, dispatch):
        def api(path):
            if path == f"repos/getpatched/packaging-{SOURCE}":
                return dict(full_name=path[6:], private=False, archived=False, default_branch="main")
            if path.endswith("/git/trees/" + TIP):
                return dict(truncated=False, tree=[dict(path="requests", type="tree", sha=TAG)])
            if path.endswith("/git/trees/" + TAG):
                return dict(truncated=False, tree=[dict(path=TARGET + ".json", mode="100644")])
            if "/contents/requests/" in path:
                content = json.dumps(self.request).encode()
                return dict(type="file", encoding="base64", path="requests/" + TARGET + ".json",
                            size=len(content), content=base64.b64encode(content))
            return self.api(path)

        def proof(commit=SHA):
            with patch.object(requests, "resolve", return_value=self.candidate):
                return requests.release_proof(self.policy, SOURCE, TARGET, commit, api)

        with self.assertRaises(ValueError):
            proof()
        self.request["operation"] = "release"
        with self.assertRaisesRegex(ValueError, "approval"):
            proof()
        os.environ["APPROVED_TAG_OBJECT"] = "getpatched/packaging-libgit2@" + TAG
        with self.assertRaisesRegex(ValueError, "merged release PR"):
            proof()
        with patch("package_requests.require_promotion", return_value="1"*64):
            self.assertEqual(proof(), dict(self.candidate, tag=TAG, sourceTip=SHA, promotion="1"*64))
        with self.assertRaises(ValueError):
            proof(TIP)
        self.created -= timedelta(days=15)
        with self.assertRaisesRegex(ValueError, "expired"):
            proof()
        dispatch.assert_not_called()

    def test_staging_checks_proof_before_registering(self):
        workflow = (ROOT / ".github/workflows/private-staging.yml").read_text()
        self.assertLess(workflow.index("staging-tooling/scripts/check-release-proof.py"),
                        workflow.index("cmp \"$RUNNER_TEMP/candidate/package-ci-proof.json"))
        self.assertLess(workflow.index("cmp \"$RUNNER_TEMP/candidate/package-ci-proof.json"),
                        workflow.index("staging-tooling/scripts/stage-release.py"))
        verify = (ROOT / ".github/workflows/package-verification.yml").read_text()
        self.assertLess(verify.index("scripts/check-release-proof.py"), verify.index("scripts/build-package.py"))
        self.assertIn("if: inputs.stage_on_success", verify)

    def test_workflow_boundaries(self):
        workflow = (ROOT / ".github/workflows/package-requests.yml").read_text()
        self.assertIn("github.ref == 'refs/heads/main'", workflow)
        self.assertIn("github.repository == 'getpatched/platform'", workflow)
        self.assertIn("cancel-in-progress: false", workflow)
        self.assertNotIn("id-token", workflow)
        self.assertNotIn("contents: write", workflow)
        self.assertNotIn("stage_on_success", workflow)

    def test_dispatch_check_only_requests_an_existing_public_install(self):
        workflow = (ROOT / ".github/workflows/check-release-dispatch.yml").read_text()
        self.assertIn("on:\n  workflow_dispatch:\n\npermissions: {}", workflow)
        self.assertIn("if: github.repository == 'getpatched/platform' && github.ref == 'refs/heads/main'", workflow)
        self.assertIn("environment: getpatched-index-build", workflow)
        self.assertIn("GH_TOKEN: ${{ secrets.GETPATCHED_RELEASE_DISPATCH_TOKEN }}", workflow)
        self.assertNotIn("uses:", workflow)
        self.assertNotIn("inputs:", workflow)
        self.assertNotIn("package-verification", workflow)
        self.assertNotIn("stage_on_success", workflow)
        self.assertEqual(workflow.count("gh workflow run"), 1)
        self.assertIn("gh workflow run verify-public-apt.yml --repo getpatched/platform --ref main", workflow)
        self.assertIn("-f source=libgit2 -f target_id=ubuntu-jammy-amd64 -f verify_release_assets=true", workflow)
