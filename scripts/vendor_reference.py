"""Compare public vendor source identities. Never executes or installs source files."""
import argparse
from email.parser import Parser
import hashlib
import json
from pathlib import Path
import re


def compare(data, source, pin, originals):
    """Match the full upstream archive set, excluding distribution packaging."""
    if hashlib.sha256(data).hexdigest() != pin["sha256"]:
        raise ValueError("Descriptor digest mismatch")
    text = data.decode("utf-8").replace("\r\n", "\n")
    if text.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        text = text.partition("\n\n")[2].partition("\n-----BEGIN PGP SIGNATURE-----")[0]
    doc = Parser().parsestr(text)
    if (doc.get_all("Source") != [source] or doc.get_all("Version") != [pin["version"]]
            or len(doc.get_all("Checksums-Sha256", [])) != 1):
        raise ValueError("Unexpected descriptor identity")
    found = []
    for line in doc["Checksums-Sha256"].strip().splitlines():
        digest, size, name = line.split()
        if re.search(r"\.orig(?:-[\w.+-]+)?\.tar\.\w+$", name):
            if not re.fullmatch("[0-9a-f]{64}", digest) or int(size) <= 0:
                raise ValueError("Invalid archive digest or size")
            found.append((name, int(size), digest))
    expected = [(f["name"], f["bytes"], f["sha256"]) for f in originals]
    if not expected or len({x[0] for x in found}) != len(found) or sorted(found) != sorted(expected):
        raise ValueError("Vendor and recipe upstream archives differ")


def check(directory, source, originals, cves):
    """Require public references for each scoped CVE in each named distribution."""
    directory = Path(directory)
    records = json.loads((directory / "references.json").read_text())
    coverage = {}
    for entry in records:
        if (not re.fullmatch(r"[a-z0-9-]+\.dsc", entry["file"])
                or not entry["url"].startswith(("https://snapshot.ubuntu.com/", "https://snapshot.debian.org/"))
                or not entry["notice"].startswith(("https://ubuntu.com/security/", "https://lists.debian.org/"))
                or not entry["cves"] or not set(entry["cves"]) <= set(cves)):
            raise ValueError("Invalid public reference")
        compare((directory / entry["file"]).read_bytes(), source, entry, originals)
        coverage.setdefault(entry["distribution"], set()).update(entry["cves"])
    if not coverage or any(ids != set(cves) for ids in coverage.values()):
        raise ValueError("Incomplete public advisory coverage")
    return sorted(coverage)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("target", type=Path, help="Local GetPatched target JSON")
    cli.add_argument("directory", type=Path, help="Reviewed references.json and pinned .dsc files")
    cli.add_argument("--source", required=True)
    cli.add_argument("--cve", action="append", required=True)
    args = cli.parse_args()
    files = json.loads(args.target.read_text())["source"]["files"]
    families = check(args.directory, args.source, [f for f in files if f["role"] == "upstream-source"], args.cve)
    print(json.dumps({"matchingUpstreamArchives": families, "securityVerdict": None}))
