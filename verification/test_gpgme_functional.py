import io
import json
from pathlib import Path
import sys
import unittest

from verification import gpgme_functional as case

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from build_getpatched_advisory_feed import SUMMARIES, build_feed


class InstalledGpgme(unittest.TestCase):
    def test_only_reviewed_versions(self):
        baseline = "1.13.1-7ubuntu2.2"
        self.assertEqual(case.VERSIONS, (baseline, baseline + "+getpatched2", baseline + "+getpatched3"))
        with self.assertRaisesRegex(ValueError, "Unexpected Focal version"):
            case.inventory(baseline + "+getpatched4", "")

    def test_exact_package_sets(self):
        for version in case.VERSIONS:
            rows = [f"{name} installed {version} " + ("all" if name.endswith("-doc") else "amd64")
                    for name in case.PACKAGES]
            case.inventory(version, "\n".join(rows))
            for wrong in (rows[:-1], rows + rows[:1], [rows[0].replace("amd64", "arm64"), *rows[1:]],
                          [rows[0].replace("installed", "removed"), *rows[1:]]):
                self.assertRaises(ValueError, case.inventory, version, "\n".join(wrong))
            self.assertRaises(ValueError, case.inventory, "other", "\n".join(rows))

    def test_readback(self):
        class ShortWrite(io.BytesIO):
            def write(self, payload):
                return super().write(payload[:-1])
        class UnboundedRead(io.BytesIO):
            def read(self, size=-1):
                return super().read()
        case.exercise(io.BytesIO())
        self.assertRaises(ValueError, case.exercise, ShortWrite())
        self.assertRaises(ValueError, case.exercise, UnboundedRead())

    def test_summary_does_not_enroll_an_unverified_target(self):
        cve = "CVE-2026-129975"
        self.assertIn(cve, SUMMARIES)
        policy = json.loads((ROOT / "packages.json").read_bytes())
        self.assertNotIn(cve, {item["id"] for item in build_feed(policy)["vulns"]})
