import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from refresh_catalogue import listed, validate


class PublicAvailability(unittest.TestCase):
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
