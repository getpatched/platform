import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from channel_draft import draft
from platform_policy import CHANNEL_ACCESS, package_target_policy


class ChannelDraft(unittest.TestCase):
    def test_rollout(self):
        policy, catalogue = draft()
        for name, package in policy["packages"].items():
            for key in package["targets"]:
                target = package_target_policy(policy, name, key)
                self.assertEqual(target["candidateStatus"], "unverified-development-candidate")
                self.assertEqual(target["releaseAccess"], CHANNEL_ACCESS)
        self.assertEqual(catalogue, json.loads((ROOT / "site/catalogue.json").read_text()))

    def test_reject_mixed_policy(self):
        policy, _ = draft()
        original = json.loads((ROOT / "packages.json").read_text())
        for name, package in original["packages"].items():
            for key, target in package["targets"].items():
                policy["packages"][name]["targets"][key]["releaseAccess"] = target["releaseAccess"]
                with self.assertRaisesRegex(ValueError, "legacy target"):
                    package_target_policy(policy, name, key)
