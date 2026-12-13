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
