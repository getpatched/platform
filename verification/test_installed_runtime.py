from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import installed_runtime as runtime


class InstalledRuntime(unittest.TestCase):
    def test_select_only_declared_targets(self):
        self.assertRegex(runtime.tooling_ref("libpng1.6", "ubuntu-focal-amd64"), "^[0-9a-f]{40}$")
        self.assertEqual(runtime.tooling_ref("tiff", "ubuntu-focal-amd64"), "")
        self.assertEqual(runtime.tooling_ref("libpng1.6", "debian-trixie-amd64"), "")


class RuntimeGate(unittest.TestCase):
    def test_require_exact_policy_and_source(self):
        names = ["libpng16-16", "libpng-dev", "libpng-tools"]
        policy = dict(source="libpng1.6", targetId="ubuntu-focal-amd64", binaryPackages=names,
                      baseVersion="1.6.37-2", version="1.6.37-2+getpatched1", releaseSerial=1,
                      patches=["reviewed"], buildPatches=[])
        recipe = dict(policy=policy, descriptor={"sha256": "a"*64}, sourceFiles=[])
        shared = dict(policy, descriptor=recipe["descriptor"], sourceFiles=[])
        runtime.check_policy(recipe, shared)
        for key in shared:
            with self.subTest(key=key), self.assertRaises(ValueError):
                runtime.check_policy(recipe, {**shared, key: "wrong"})

    def test_dispatch_requires_evidence_even_if_normal_build_fails(self):
        workflow = (ROOT / ".github/workflows/package-verification.yml").read_text()
        step = workflow.split("- name: Verify installed runtime evidence", 1)[1].split("- name:", 1)[0]
        self.assertIn("!cancelled() && steps.runtime_checkout.outcome == 'success'", step)
        self.assertNotIn("continue-on-error", step)
        self.assertIn("scripts/installed_runtime.py", step)
        self.assertIn("if-no-files-found: error", workflow.split("- name: Retain installed runtime evidence")[1])
        self.assertIn("steps.platform_build.outcome == 'success'", workflow)
        self.assertIn("--manifest build/output/release-candidates.json", workflow)

    def test_require_the_exact_platform_candidate_on_success(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as work:
            reports = Path(work)
            manifest = reports / "release-candidates.json"
            item = dict(package="libsample", version="1-1", architecture="amd64", debSha256="a"*64)
            inputs = dict(recipeCommit="b"*40, platformPolicySha256="c"*64, source="sample",
                          targetId="ubuntu-focal-amd64", architecture="amd64", candidateVersion="1-1")
            (reports / "runtime-candidate.json").write_text(json.dumps({"installed": [item]}))
            (reports / "build-inputs.json").write_text(json.dumps(inputs))
            with self.assertRaises(FileNotFoundError):
                runtime.match_candidate(reports, manifest)
            binary = dict(package="libsample", version="1-1", architecture="amd64",
                          name="libsample_1-1_amd64.deb", sha256="a"*64)
            data = dict(source="sample", sourceVersion="1-1", sourceCommit="b"*40, platformPolicySha256="c"*64,
                        targetId="ubuntu-focal-amd64", architecture="amd64", packages=[binary])
            manifest.write_text(json.dumps(data))
            runtime.match_candidate(reports, manifest)
            cases = [dict(packages=[]), dict(packages=[binary, binary]), dict(sourceCommit="d"*40)]
            cases += [dict(packages=[{**binary, field: "wrong"}]) for field in binary]
            for change in cases:
                manifest.write_text(json.dumps({**data, **change}))
                with self.subTest(change=change), self.assertRaises(ValueError):
                    runtime.match_candidate(reports, manifest)
