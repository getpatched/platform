import json
from pathlib import Path
import sys
import unittest
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from refresh_catalogue import listed, validate
import refresh_catalogue as refresh


class PublicAvailability(unittest.TestCase):
    def test_only_never_initialized_debian_can_request_pending_checks(self):
        policy = json.loads((ROOT / "packages.json").read_text())
        target = "debian-bookworm-amd64"
        policy["targets"] = {target: policy["targets"][target]}
        policy["targets"][target]["repository"]["enabled"] = True
        body = {"error": "repository snapshot is not available"}

        def fetch(url, dest, **kwargs):
            dest.write_text(json.dumps(body))
            return status

        with patch.object(refresh.apt, "fetch", fetch), patch.object(refresh.apt, "run"), \
                patch.object(refresh.apt, "archive_key_fingerprint"), \
                patch.object(refresh.apt, "verify_release_metadata", side_effect=ValueError("signature")) as verify:
            status = "503"
            with tempfile.TemporaryDirectory() as tmp:
                checks = refresh.availability(policy, Path(tmp))
            self.assertEqual({c["source"] for c in checks}, {"poppler", "tiff", "expat", "libxml2", "python-msgpack"})
            self.assertTrue(all(c["listed"] is None and c["inRelease"] is None for c in checks))
            verify.assert_not_called()
            status = "200"
            with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(ValueError, "signature"):
                refresh.availability(policy, Path(tmp))
            for status, body in [("404", body), ("503", {"error": "outage"})]:
                with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(ValueError, "InRelease"):
                    refresh.availability(policy, Path(tmp))

    def test_exact_indexes_or_fail_closed(self):
        target = dict(packageVersion="1+getpatched1", binaryPackages=["one", "two"])
        binary = "main/binary-amd64/Packages.xz"
        source = "main/source/Sources.xz"
        records = {binary: "\n\n".join(f"Package: {name}\nSource: src\nArchitecture: amd64\nVersion: 1+getpatched1"
                                       for name in target["binaryPackages"]),
                   source: "Package: src\nBinary: one, two\nVersion: 1+getpatched1"}
        self.assertTrue(listed(records, "amd64", "src", target))
        self.assertFalse(listed(records, "amd64", "src", dict(target, packageVersion="1+getpatched2")))
        for key, bad in [(binary, records[binary].split("\n\n")[0]), (source, ""),
                         (binary, records[binary].replace("amd64", "arm64")), (source, records[source] + "\n\n" + records[source])]:
            with self.assertRaises(ValueError):
                listed({**records, key: bad}, "amd64", "src", target)

    def test_directory_must_be_complete(self):
        rows = json.loads((ROOT / "site/recipes.json").read_text())
        catalogue = json.loads((ROOT / "site/catalogue.json").read_text())
        validate(rows, catalogue, rows)
        validate(rows[1:], catalogue, rows, [rows[0]["source"] + "/" + rows[0]["target"]])
        baseline = next(row for row in rows if row["state"] == "baseline")
        for invalid in [dict(baseline, state="retired"), dict(baseline, baseVersion={"toString": "bad"}),
                        dict(baseline, baseVersion="not a version", version="not a version+getpatched1"),
                        dict(baseline, version=baseline["baseVersion"] + "+getpatchedFalse")]:
            with self.assertRaises(ValueError):
                validate([invalid], catalogue, [])
        historical = next(row for row in rows if row["state"] == "unselected")
        for key in ("appliesTo", "investigated"):
            bad = dict(historical["patches"][0], **{key: [{"target": "example"}]})
            with self.assertRaises((ValueError, RuntimeError)):
                validate([dict(historical, patches=[bad])], catalogue, [])
        for partial in [[], rows[1:], rows + rows]:
            with self.assertRaises(ValueError):
                validate(partial, catalogue, rows)
