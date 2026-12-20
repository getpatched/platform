import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from recipe_handoff import BASELINE_TOOLING, resolve, dispatch_args

URL = "https://github.com/getpatched/packaging-poppler/actions/runs/123"
TARGET = "debian-bookworm-amd64"
SHA = "a" * 40
TOOLING = "48d581a498b3b174ac10feb9079562f602d015db"
SHARED = "getpatched/actions/.github/workflows/package-ci.yml@"


class Handoff(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads((ROOT / "packages.json").read_text())
        repo = {"full_name": "getpatched/packaging-poppler", "private": False}
        self.run = dict(id=123, run_attempt=2, head_sha=SHA, event="push", status="completed",
                        conclusion="success", head_branch="getpatched/debian-bookworm",
                        path=".github/workflows/package-ci.yml", repository=repo, head_repository=repo)
        self.run["referenced_workflows"] = [dict(path=SHARED + TOOLING, sha=TOOLING)]
        self.jobs = [dict(name="package / " + name, conclusion="success", run_id=123,
                          run_attempt=2, head_sha=SHA, steps=[]) for name in
                     ("Recipe validation", f"Build and test ({TARGET})", "Package CI")]
        self.jobs[1]["steps"] = [dict(name=name, conclusion="success") for name in
                                 ("Build, test and install", f"Require upstream and installed test evidence ({TOOLING})",
                                  "Validate required build evidence",
                                  "Upload verified build inputs")]
        self.artifact = dict(name=f"package-build-inputs-{TARGET}-2", expired=False,
                             digest="sha256:" + "b" * 64, workflow_run=dict(id=123, head_sha=SHA))

    def api(self, endpoint):
        prefix = "repos/getpatched/packaging-poppler/actions/runs/123"
        return {prefix: self.run, prefix + "/attempts/2/jobs?per_page=100": {"jobs": self.jobs},
                prefix + "/artifacts?per_page=100": {"artifacts": [self.artifact]}}[endpoint]

    def resolve(self):
        return resolve(self.policy, URL, TARGET, self.api)

    def test_exact_push_maps_to_verification_only_on_main(self):
        candidate = self.resolve()
        self.assertEqual(candidate["source_commit"], SHA)
        self.assertEqual(candidate["package"], "poppler")
        args = dispatch_args(candidate)
        self.assertEqual(args, [
            "gh", "workflow", "run", "package-verification.yml", "--repo", "getpatched/platform",
            "--ref", "main", "-f", "package=poppler", "-f", "target_id=" + TARGET,
            "-f", "source_commit=" + SHA, "-f", "stage_on_success=false",
        ])

    def test_requires_executed_test_evidence_at_the_reviewed_tooling_revision(self):
        for change in (dict(conclusion="skipped"), dict(conclusion="failure"),
                       dict(name=f"Require upstream and installed test evidence ({SHA})")):
            self.setUp()
            self.jobs[1]["steps"][1].update(change)
            with self.assertRaises(ValueError):
                self.resolve()

    def test_debian_expat_only_accepts_its_reviewed_workflow_for_verification(self):
        repository = "getpatched/packaging-expat"
        ref = "e2f2ea3c995fb909b73d7bb643177315bf058798"
        drift = "67bb1a2e9f477b62c13b9e3fd1fc34951593c473"
        self.run["repository"]["full_name"] = repository
        url = URL.replace("packaging-poppler", "packaging-expat")
        with self.assertRaisesRegex(ValueError, "not configured"):
            resolve(self.policy, url, TARGET, self.api)
        target = "debian-trixie-amd64"
        self.run["head_branch"] = "getpatched/debian-trixie"
        self.jobs[1]["name"] = f"package / Build and test ({target})"
        self.artifact["name"] = f"package-build-inputs-{target}-2"

        def verify():
            return resolve(self.policy, url, target, lambda path: self.api(path.replace(repository, "getpatched/packaging-poppler")))
        with self.assertRaisesRegex(ValueError, "workflow revision"):
            verify()
        self.run["referenced_workflows"] = [dict(path=SHARED + pin, sha=pin) for pin in (drift, ref)]
        self.jobs[1]["steps"][1]["name"] = f"Require upstream and installed test evidence ({drift})"
        with self.assertRaises(ValueError):
            verify()
        self.jobs[1]["steps"][1]["name"] = f"Require upstream and installed test evidence ({ref})"
        self.assertIn("stage_on_success=false", dispatch_args(verify()))

    def test_template_and_schedule_cannot_authorize_handoff(self):
        self.run["event"] = "schedule"
        with self.assertRaises(ValueError):
            self.resolve()
        self.run["event"] = "push"
        self.run["referenced_workflows"] = [dict(path=SHARED + BASELINE_TOOLING, sha=BASELINE_TOOLING)]
        self.jobs[1]["steps"][1]["name"] = f"Require upstream and installed test evidence ({BASELINE_TOOLING})"
        with self.assertRaises(ValueError):
            self.resolve()

    def test_fixture_workflow_revision_must_match_test_evidence(self):
        old = "e2f2ea3c995fb909b73d7bb643177315bf058798"
        self.run["referenced_workflows"] = [dict(path=SHARED + old, sha=old)]
        self.jobs[1]["steps"][1]["name"] = f"Require upstream and installed test evidence ({old})"
        with self.assertRaises(ValueError):
            self.resolve()
        self.run["referenced_workflows"] = [dict(path=SHARED + TOOLING, sha=TOOLING)]
        with self.assertRaises(ValueError):
            self.resolve()

    def test_existing_focal_recipe_remains_bound_to_its_pin(self):
        old = "e2f2ea3c995fb909b73d7bb643177315bf058798"
        self.run["head_branch"] = "getpatched/focal"
        target = "ubuntu-focal-amd64"
        self.jobs[1]["name"] = f"package / Build and test ({target})"
        self.artifact["name"] = f"package-build-inputs-{target}-2"
        with self.assertRaises(ValueError):
            resolve(self.policy, URL, target, self.api)
        self.run["referenced_workflows"] = [dict(path=SHARED + old, sha=old)]
        self.jobs[1]["steps"][1]["name"] = f"Require upstream and installed test evidence ({old})"
        self.assertEqual(resolve(self.policy, URL, target, self.api)["source_commit"], SHA)

    def test_focal_libpng_requires_its_runtime_evidence_revision(self):
        from installed_runtime import tooling_ref
        url = URL.replace("poppler", "libpng1.6")
        target = "ubuntu-focal-amd64"
        ref = tooling_ref("libpng1.6", target)
        self.run["head_branch"] = "getpatched/focal"
        self.run["repository"]["full_name"] = "getpatched/packaging-libpng1.6"
        self.jobs[1]["name"] = f"package / Build and test ({target})"
        self.artifact["name"] = f"package-build-inputs-{target}-2"

        def api(endpoint):
            return self.api(endpoint.replace("libpng1.6", "poppler"))

        for revision in ("e2f2ea3c995fb909b73d7bb643177315bf058798", ref):
            self.run["referenced_workflows"] = [dict(path=SHARED + revision, sha=revision)]
            self.jobs[1]["steps"][1]["name"] = f"Require upstream and installed test evidence ({revision})"
            if revision != ref:
                with self.assertRaises(ValueError):
                    resolve(self.policy, url, target, api)
            else:
                self.assertEqual(resolve(self.policy, url, target, api)["source_commit"], SHA)

    def test_default_cli_never_dispatches(self):
        import runpy
        from unittest.mock import patch
        argv = ["recipe_handoff.py", "--run-url", URL, "--target", TARGET]
        with patch.object(sys, "argv", argv), patch("builtins.print"), \
                patch("subprocess.check_output", side_effect=lambda cmd: json.dumps(self.api(cmd[-1]))), \
                patch("subprocess.run") as dispatch:
            runpy.run_path(str(ROOT / "scripts/recipe_handoff.py"), run_name="__main__")
            dispatch.assert_not_called()

    def test_rejects_wrong_repository_ref_event_target_or_old_evidence(self):
        for key, value in (("id", 321), ("event", "pull_request"), ("head_sha", "main"),
                           ("path", "foo.yml"), ("head_branch", "main"), ("conclusion", "failure"),
                           ("head_repository", {"full_name": "fork/poppler", "private": False})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.setUp()
                self.run[key] = value
                self.resolve()
        for collection, key, value in (("job", "run_attempt", 1), ("job", "name", "other"),
                                       ("job", "steps", []), ("job", "conclusion", "skipped"),
                                       ("artifact", "expired", True), ("artifact", "digest", None),
                                       ("artifact", "name", "package-build-inputs-debian-bookworm-amd64-1")):
            with self.subTest(field=key), self.assertRaises(ValueError):
                self.setUp()
                (self.jobs[1] if collection == "job" else self.artifact)[key] = value
                self.resolve()

    def test_no_requests_for_untrusted_urls_or_out_of_policy_targets(self):
        for url, target in ((URL.replace("getpatched/", "other/"), TARGET), (URL + "?x=y", TARGET),
                            (URL, "ubuntu-jammy-amd64"), (URL, "../x")):
            with self.subTest(url=url, target=target), self.assertRaises(ValueError):
                resolve(self.policy, url, target, self.fail)

    def test_handoff_has_no_stage_input_or_recipe_checkout(self):
        workflow = (ROOT / ".github/workflows/recipe-handoff.yml").read_text()
        self.assertIn("github.ref == 'refs/heads/main'", workflow)
        self.assertIn("github.repository == 'getpatched/platform'", workflow)
        self.assertIn('args=("--run-url=$RUN_URL" "--target=$TARGET_ID")', workflow)
        self.assertIn('if [[ "$VERIFY" == true ]]; then args+=(--verify); fi', workflow)
        self.assertIn("default: false", workflow)
        self.assertNotIn("stage_on_success", workflow)
        self.assertNotIn("secrets.", workflow)
        self.assertNotIn("repository:", workflow)
        self.assertNotIn("id-token: write", workflow)

    def test_requires_the_reviewed_package_ci_pin_and_current_attempt(self):
        for references in ([], [dict(path="other/repo/ci.yml@" + TOOLING, sha=TOOLING)],
                           [dict(path=SHARED + "main", sha=TOOLING)],
                           [dict(path=SHARED + TOOLING, sha=SHA)], [dict(path=SHARED + SHA, sha=SHA)]):
            with self.subTest(references=references), self.assertRaises(ValueError):
                self.run["referenced_workflows"] = references
                self.resolve()
        self.setUp()
        self.assertEqual(resolve(self.policy, URL + "/attempts/2", TARGET, self.api)["attempt"], 2)
        with self.assertRaises(ValueError):
            resolve(self.policy, URL + "/attempts/1", TARGET, self.api)
