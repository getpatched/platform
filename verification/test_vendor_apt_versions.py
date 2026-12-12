import importlib.util
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("check_vendor_apt_versions", ROOT / "scripts/check-vendor-apt-versions.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class VendorAptVersionsTest(unittest.TestCase):
    def test_selects_all_binary_entries_even_if_publication_is_disabled(self):
        config = json.loads((ROOT / "packages.json").read_text())
        target = "debian-bookworm-amd64"
        self.assertFalse(config["targets"][target]["repository"]["enabled"])
        rows = audit.configured_rows(config, target)
        expected = [(source, binary, candidate["packageVersion"])
                    for source, package in config["packages"].items()
                    if (candidate := package["targets"].get(target))
                    for binary in candidate["binaryPackages"]]
        self.assertEqual(rows, expected)
        self.assertGreater(len(rows), 0)

    def test_report_keeps_vendor_candidate_distinct_from_highest_version(self):
        indexes, rows = audit.parse_client_output(
            f"INDEX\tdebian_dists_trixie_InRelease\t{'a' * 64}\n"
            "PACKAGE\tfixture\tlibfixture1\t1.0-1+getpatched1\t1.0-1\t1.0-2\tolder\n",
            [("fixture", "libfixture1", "1.0-1+getpatched1")],
        )
        self.assertEqual(indexes, {"debian_dists_trixie_InRelease": "a" * 64})
        self.assertEqual(rows[0]["vendorCandidate"], "1.0-1")
        self.assertEqual(rows[0]["highestVendorVersion"], "1.0-2")
        self.assertEqual(rows[0]["ordering"], "older")

    def test_partial_reports_fail(self):
        with self.assertRaisesRegex(ValueError, "every configured binary"):
            audit.parse_client_output(f"INDEX\tdebian_dists_trixie_InRelease\t{'a' * 64}\n",
                                      [("fixture", "libfixture1", "1.0-1+getpatched1")])


if __name__ == "__main__":
    unittest.main()
