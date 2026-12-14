"""Reconcile existing verification evidence with a reviewed, exact binary scope."""
import argparse
from datetime import date, datetime, timedelta, timezone
import io
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

from independent_evidence import RECORDS, digest, is_digest, require
from verification_hold import ROOT
from verification_status import OUTPUT, PINS, extract, reviewed_target, validate

REVIEWS = ROOT / "verification/assessments"


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def pairs(report, packages, version):
    result = set()
    seen = set()
    for entry in report["Results"]:
        for p in entry.get("Packages") or []:
            if p["Name"] in packages:
                require(p["ID"] == p["Name"] + "@" + version, "Unexpected installed version")
                seen.add(p["Name"])
        for hit in entry.get("Vulnerabilities") or []:
            if hit["PkgName"] in packages:
                require(hit["InstalledVersion"] == version, "Mismatched finding version")
                result.add((hit["PkgName"], hit["VulnerabilityID"]))
    require(seen == packages, "Incomplete Trivy package inventory")
    return result


def additional_evidence(source, installed):
    phases = ("before", "after")
    vendor = {p: sorted(set(source[p]["allRecordIds"])) for p in phases}
    require(not set(vendor["after"]) - set(vendor["before"]), "New vendor records require review")
    mappings = {p: {(cve, record) for cve, records in source[p]["targetRecords"].items()
                    for record in records} for p in phases}
    require(not mappings["after"] - mappings["before"], "New vendor advisory mapping requires review")
    require(not installed["after"] - installed["before"], "New package findings require review")
    return {p: digest(encode(dict(vendor=vendor[p], selected=source[p]["targetRecords"],
                                  installed=sorted(installed[p])))) for p in phases}


def observe(read, row, config):
    """Use the same comparison on the pinned archive and the release build."""
    source = row["source"]
    manifest = json.loads(read("release-candidates.json"))
    audit = json.loads(read("advisory-comparison.json"))
    require(audit["passed"] is True and manifest["source"] == audit["source"] == source
            and manifest["sourceCommit"] == audit["sourceCommit"] == row["commit"]
            and manifest["targetId"] == audit["targetId"] == row["target"]
            and audit["patchedVersion"] == manifest["sourceVersion"] == row["version"]
            and audit["baselineVersion"] == row["baseVersion"], "Different candidate")
    binaries = {}
    for item in manifest["packages"]:
        name = item["package"]
        arch = item["architecture"]
        require(name not in binaries and item["version"] == row["version"]
                and arch in (config["architecture"], "all") and is_digest(item["sha256"])
                and item["name"] == f"{name}_{row['version']}_{arch}.deb", "Invalid binary")
        binaries[name] = dict(architecture=arch, sha256=item["sha256"])
    require(set(binaries) == set(config["binaryPackages"]), "Different binary set")
    reports = []
    installed = {}
    for phase, version in (("before", row["baseVersion"]), ("after", row["version"])):
        raw = read(f"{source}-trivy-{phase}.json")
        require(digest(raw) == audit["trivy"][phase]["sha256"], "Trivy evidence changed")
        reports.append(pairs(json.loads(raw), set(binaries), version))
        scan = json.loads(read(f"{source}-getpatched-scan-{phase}.json"))
        installed[phase] = {(item["package"], item["id"]) for item in scan["findings"]}
    before, after = reports
    require(not after - before, "New runtime findings require review")
    def selected(items):
        return sorted([name, cve] for name, cve in items if cve in row["checkedCves"])
    def others(items):
        return sorted([name, cve] for name, cve in items if cve not in row["checkedCves"])
    return dict(review=row, binaries=binaries, database=audit["scanner"]["databaseSha256"],
                outsideScope=dict(before=others(before), after=others(after)),
                advisorySha256=additional_evidence(audit["canonicalOsv"], installed),
                databaseReference=audit["scanner"]["databaseReference"],
                inventorySha256=dict(before=digest(encode(sorted(before))), after=digest(encode(sorted(after)))),
                scanner=audit["scanner"]["image"], before=selected(before), after=selected(after),
                scope=config["advisoryPackagesByCve"])


def pinned(row, config):
    pin, = [p for p in json.loads(PINS.read_bytes()) if p["run"] == row["run"]]
    raw = subprocess.check_output(["gh", "api", f"repos/getpatched/platform/actions/artifacts/{pin['artifact']}/zip"])
    require(digest(raw) == row["sha256"], "Archive digest changed")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "reports.zip"
        path.write_bytes(raw)
        checked, record = extract(pin, path)
        require(checked == row and record in json.loads(RECORDS.read_bytes())["targets"],
                "Archive differs from independent verification")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        return observe(archive.read, row, config)


def review(row, policy, *, today=None, directory=REVIEWS):
    path = directory / f"{row['run']}.json"
    require(path.is_file() and not path.is_symlink(), "Missing reviewed scanner assessment")
    doc = json.loads(path.read_bytes())
    obs = doc["observation"]
    config = reviewed_target(row, policy)
    require(row["level"] == "security-verified" and row["conclusion"] == "success"
            and obs["review"] == row and obs["scope"] == config["advisoryPackagesByCve"]
            and set(obs["binaries"]) == set(config["binaryPackages"])
            and doc["evidenceSha256"] == digest(encode(obs))
            and set(map(tuple, obs["after"])) <= set(map(tuple, obs["before"]))
            and all(is_digest(obs[field][phase]) for field in ("inventorySha256", "advisorySha256")
                    for phase in ("before", "after"))
            and obs["scanner"] == policy["scanner"]["image"]
            and obs["databaseReference"] == policy["scanner"]["databaseReference"]
            and obs["database"] == policy["scanner"]["databaseSha256"]
            and is_digest(obs["database"]), "Stale or incomplete assessment")
    other = obs["outsideScope"]
    for phase in ("before", "after"):
        full = sorted(obs[phase] + other[phase])
        require(all(name in obs["binaries"] and cve in row["checkedCves"] for name, cve in obs[phase])
                and all(name in obs["binaries"] and cve not in row["checkedCves"] for name, cve in other[phase])
                and len(set(map(tuple, full))) == len(full)
                and digest(encode(full)) == obs["inventorySha256"][phase], "Incomplete inventory classification")
    require(doc.get("unchangedOutsideScope") == other["after"]
            and set(map(tuple, other["after"])) <= set(map(tuple, other["before"])),
            "Unclassified findings outside the selected fixes")
    expected = "reconciled" if obs["after"] else "clear"
    require(doc["decision"] == expected and doc["basis"].strip(), "Unresolved scanner evidence")
    start, end = (date.fromisoformat(doc[k]) for k in ("reviewed", "reviewBy"))
    require(start < end <= start + timedelta(days=90), "Invalid review interval")
    if today is not None:
        require(start <= today < end, "Scanner assessment requires renewed review")
    return doc


def check_observation(doc, observed):
    require(observed == doc["observation"], "Release differs from assessed evidence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("observe", "replay", "build"))
    parser.add_argument("--run", type=int)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    snapshot = json.loads(OUTPUT.read_bytes())
    policy = json.loads((ROOT / "packages.json").read_bytes())
    validate(snapshot, policy=policy)
    rows = [r for r in snapshot["targets"] if r["level"] == "security-verified"
            and (args.run is None or args.run == r["run"])]
    if args.operation == "build":
        manifest = json.loads((args.output / "release-candidates.json").read_bytes())
        rows = [r for r in rows if (r["source"], r["target"], r["commit"]) ==
                (manifest["source"], manifest["targetId"], manifest["sourceCommit"])]
    require(rows, "No verified evidence")
    if args.operation == "build":
        require(len(rows) == 1 and args.output, "Select a single release")
    for row in rows:
        config = reviewed_target(row, policy)
        if args.operation == "build":
            observed = observe(lambda name: (args.output / name).read_bytes(), row, config)
        else:
            observed = pinned(row, config)
        if args.operation == "observe":
            path = args.output / f"{row['run']}.json"
            with path.open("xb") as f:
                f.write(encode(dict(observation=observed, evidenceSha256=digest(encode(observed)),
                                    unchangedOutsideScope=[], decision="pending", basis="", reviewed=None, reviewBy=None)))
        else:
            doc = review(row, policy, today=datetime.now(timezone.utc).date())
            check_observation(doc, observed)
        print(args.operation, row["run"], row["source"], row["target"], len(observed["after"]), flush=True)


if __name__ == "__main__":
    main()
