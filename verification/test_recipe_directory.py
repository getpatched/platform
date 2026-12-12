import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


class RecipeDirectory(unittest.TestCase):
    def test_public_snapshot(self):
        rows = json.loads((ROOT / "site/recipes.json").read_text())
        by_key = {(row["source"], row["target"]): row for row in rows}
        self.assertEqual(len(by_key), len(rows))
        self.assertGreaterEqual(len({row["source"] for row in rows}), 17)
        self.assertEqual(by_key["c-ares", "debian-trixie-amd64"]["state"], "retired")
        self.assertEqual(by_key["apache2", "debian-trixie-amd64"]["state"], "baseline")
        self.assertEqual(by_key["expat", "debian-bookworm-amd64"]["branch"], "getpatched/debian-bookworm")
        for row in rows:
            if row["state"] == "unselected":
                self.assertIsNone(row["target"])
                for patch in row["patches"]:
                    self.assertRegex(patch["commit"], r"^[0-9a-f]{40}$")
                continue
            self.assertRegex(row["commit"], r"^[0-9a-f]{40}$")
            self.assertIn(row["state"], ("baseline", "recipe", "retired"))
            self.assertEqual(bool(row["patches"]), row["state"] != "baseline")
            self.assertNotIn("verification", row)
            self.assertNotIn("releaseStatus", row)
        for package in json.loads((ROOT / "site/catalogue.json").read_text())["packages"]:
            for target in package["targets"]:
                self.assertEqual(by_key[package["source"], target]["state"], "recipe")

    def test_patch_file_integrity_and_source_selection(self):
        from recipe_directory import collect_target
        import hashlib
        profile = dict(distribution="Debian", codename="bookworm", architecture="amd64", releaseVersion="12")
        target = dict(id="debian-bookworm-amd64", base=dict(**profile, release="12"), patches=["fix"],
                      source={"version": "1"}, supportedSourceVersions=["1"], packageVersion="1+getpatched1",
                      releaseSerial=1)
        patch = dict(id="fix", kind="security", file="fix.patch", title="Example", cves=["CVE-2026-1234"],
                     sha256=hashlib.sha256(b"content").hexdigest(),
                     appliesTo=[dict(target=target["id"], sourceVersion="1")])
        args = ("example", profile, "main", "a" * 40, target, {"patches": [patch]})
        self.assertEqual(collect_target(*args, lambda path: b"content")["state"], "recipe")
        with self.assertRaisesRegex(ValueError, "Invalid patch file"):
            collect_target(*args, lambda path: b"modified")
        patch["appliesTo"][0]["sourceVersion"] = "2"
        with self.assertRaisesRegex(ValueError, "invalid patch"):
            collect_target(*args, lambda path: b"content")
        target["status"] = "ci-baseline"
        with self.assertRaisesRegex(ValueError, "inconsistent patch"):
            collect_target(*args, lambda path: b"content")

    def test_patch_kind_controls_cve_requirements(self):
        import hashlib
        from recipe_directory import patch_summary
        patch = dict(id="fix", kind="security", file="fix.patch", title="Example",
                     sha256=hashlib.sha256(b"content").hexdigest())
        for cves in (None, [], ["not a CVE"], "CVE-2026-1234"):
            with self.assertRaises(ValueError):
                patch_summary(dict(**patch, cves=cves), lambda path: b"content")
        with self.assertRaises(ValueError):
            patch_summary(patch, lambda path: b"content")
        patch["kind"] = "build-compatibility"
        with self.assertRaises(ValueError):
            patch_summary(dict(**patch, cves=["CVE-2026-1234"]), lambda path: b"content")
