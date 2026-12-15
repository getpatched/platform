"""Build the display-only status snapshot from reviewed verification archives."""
import argparse
import json
from pathlib import Path
import re
import zipfile

from independent_evidence import (RECORDS, check_verdicts, collect, digest, installed_baseline,
                                  require, scope_hash, validate_record)
from platform_policy import package_target_policy, target_profile
from vendor_reference import check as vendor_check
from verification_hold import ROOT, holds

OUTPUT = ROOT / "site/verification-status.json"
PINS = ROOT / "verification/reviews.json"


def native_ok(tests):
    return (type(tests["minimum"]) is int and type(tests["observed"]) is int
            and tests["observed"] >= tests["minimum"] > 0)


def build_level(report, previous):
    """Two independent routine builds can establish build quality only."""
    routine = report["routineBuild"]
    inputs = report["inputs"]
    package = previous["archives"]["packageCI"]
    tests = routine["tests"]
    require(report["verified"] is False and report["stageOnSuccess"] is False
            and previous["verified"] is False and previous["stageOnSuccess"] is False
            and all(inputs[k] == package["build"][k] for k in (
                "recipeCommit", "toolingCommit", "platformPolicySha256", "toolchainInventorySha256"))
            and inputs["recipeCommit"] == previous["recipeCommit"]
            and native_ok(tests) and all(tests[k] is True for k in ("compatibility", "smoke", "pairedScan"))
            and not tests["approvedSkips"]
            and all(tests[k] == package["tests"][k] == previous["archives"]["platformRuntime"]["tests"][k]
                    for k in ("minimum", "observed", "approvedSkips", "smoke", "compatibility", "pairedScan", "format"))
            and routine["signedTestApt"].startswith("Verified matching InRelease and Release.gpg signatures")
            and routine["signedTestApt"] == package["signedTestApt"]["result"]
            and routine["retrievedSourceSha256"] == previous["candidateSourceSha256"]
            and routine["retrievedSourceSha256"], "Unmatched routine build evidence")
    for phase in ("baseline", "candidate"):
        before = previous["matchingRuntimeEvidence"][phase]
        after = routine["installedConsumer"][phase]
        require(before["exitCode"] == after["consumerExit"] == 0
                and before["library"] == after["library"]
                and after["library"]["sha256"] == after["library"]["archiveMemberSha256"]
                and before["inventorySha256"] == after["inventorySha256"]
                and after["version"] == inputs[phase + "Version"]
                and before["installed"] and all(
                    p["version"] == after["version"] and p["architecture"] == inputs["architecture"]
                    for p in before["installed"])
                and {p["package"]: p["debSha256"] for p in before["installed"]} == after["debSha256"],
                "Installed packages or loaded library changed")
    return "build-validated"


def verify_success(read, row, cves):
    for phase, version in (("baseline", installed_baseline(row)), ("patched", row["version"])):
        check_verdicts([read(phase + "-regression" + suffix) for suffix in ("", "-verified-by-scanner")],
                       phase, version, cves)
    gate = read("release-eligibility")
    scans = read("advisory-comparison")
    apt = read("repository-smoke")
    native = read("upstream-evidence")
    hooks = read("installed-hooks", hooks=True)
    require(gate["sourceCommit"] == scans["sourceCommit"] == row["commit"]
            and gate["verificationChecksPassed"] is True and gate["releaseEligible"] is False
            and scans["passed"] is True and scans["baselineVersion"] == row["baseVersion"]
            and scans["patchedVersion"] == gate["sourceVersion"] == apt["version"] == native["version"]
            == hooks["version"] == row["version"] and hooks["target"] == row["target"]
            and {"smoke", "compatibility"} <= set(hooks["passed"]) and native_ok(native)
            and all(apt[k] is True for k in ("inReleaseVerified", "releaseGpgVerified",
                                             "byHashSha256", "sourcePackageFetched")),
            "Missing complete verification-only result")


def partial(row, pin, originals, baseline):
    report = json.loads((ROOT / "evidence" / pin["comparison"]).read_text())
    prior = report["comparedWith"]
    data = (ROOT / "evidence" / prior["file"]).read_bytes()
    require(digest(data) == prior["sha256"], "Previous evidence changed")
    previous = json.loads(data)
    inputs, verification = report["inputs"], report["verification"]
    artifact = verification["artifact"]
    checks = [{k: c[k] for k in ("cve", "passed", "timedOut")} for c in baseline["checks"]]
    require((inputs["source"], inputs["targetId"], inputs["recipeCommit"], inputs["baselineVersion"],
             inputs["candidateVersion"]) == tuple(row[k] for k in ("source", "target", "commit", "baseVersion", "version"))
            and inputs["architecture"] == row["target"].split("-")[-1]
            and artifact["id"] == pin["artifact"] and artifact["sha256"] == pin["sha256"]
            and verification["baseline"]["checks"] == checks and baseline["passed"] is False
            and verification["candidate"] == "not run", "Unmatched baseline evidence")
    row["level"] = build_level(report, previous)
    row["pending"] = sorted({c["cve"] for c in checks if c["passed"] is not True})
    if "references" in pin:
        directory = ROOT / "evidence/vendor-references" / pin["references"]
        cves = {c["cve"] for c in checks}
        row["vendorReferences"] = vendor_check(directory, row["source"], originals, cves)
        # Matching upstream tarballs alone never attest to equivalent fixes.
        if "vendorReview" in pin:
            review = json.loads((directory / pin["vendorReview"]).read_text())
            require(all(review[k] == row[k] for k in ("source", "target", "commit", "patches"))
                    and review["referencesSha256"] == digest((directory / "references.json").read_bytes())
                    and set(review["crosswalk"]) == cves and all(v.strip() for v in review["crosswalk"].values())
                    and re.fullmatch(r"https://github.com/getpatched/platform/pull/[1-9]\d+", review["review"]),
                    "Missing reviewed source crosswalk")
            row["level"] = "vendor-corroborated"


def reviewed_target(pin, policy=None):
    if policy is None:
        policy = json.loads((ROOT / "packages.json").read_text())
    profile = target_profile(policy, pin["target"])
    return dict(package_target_policy(policy, pin["source"], pin["target"]),
                distribution=profile["distribution"], release=profile["codename"], architecture=profile["architecture"])


def required_scope(pin, policy=None):
    target = reviewed_target(pin, policy)
    return set(target["targetCves"]) | set(target.get("followUpAssessments", {}))


def extract(pin, archive):
    require(digest(archive.read_bytes()) == pin["sha256"], "Unexpected evidence archive")
    row = {k: pin[k] for k in ("source", "target", "commit", "run", "artifact", "sha256", "conclusion")}
    with zipfile.ZipFile(archive) as z:
        require(len(set(z.namelist())) == len(z.namelist()), "Duplicate evidence")

        def read(name, hooks=False):
            obj = json.loads(z.read(name + ".json"))
            if not hooks:
                require(obj["source"] == row["source"] and obj["targetId"] == row["target"]
                        and ("architecture" not in obj or row["target"].endswith("-" + obj["architecture"])),
                        "Evidence from another target")
            return obj

        src, policy = read("source-provenance"), read("package-policy")
        row.update(baseVersion=src["baseVersion"], version=src["packageVersion"],
                   patches=[p["sha256"] for p in src["patches"]])
        cves = set(policy["targetCves"])
        require(row["commit"] == src["recipeCommit"] and policy["version"] == row["version"]
                and policy["baseVersion"] == row["baseVersion"] and row["target"].endswith("-" + policy["architecture"])
                and cves == {c for p in src["patches"] for c in p["cves"]}, "Mismatched recipe")
        baseline = read("baseline-regression")
        scope = required_scope(pin)
        require(cves and cves <= scope and scope == {c["cve"] for c in baseline["checks"] if "cve" in c},
                "Missing baseline coverage")
        row["checkedCves"] = sorted(scope)
        if pin["conclusion"] == "success":
            verify_success(read, row, scope)
            row["level"] = "security-verified"
        else:
            partial(row, pin, [f for f in src["sourceFiles"] if f["role"] == "upstream-source"], baseline)
        return row, collect(row, z, src, policy, reviewed_target(pin), pin)


def reuse(pin, previous):
    """Carry forward only an exact pin from a separate, trusted reviewed checkout."""
    pins = json.loads((previous / PINS.relative_to(ROOT)).read_text())
    snapshot = json.loads((previous / OUTPUT.relative_to(ROOT)).read_text())
    require(pins.count(pin) == 1 and snapshot["schemaVersion"] == 1
            and len(snapshot["targets"]) == len(pins), "New or changed review requires its archive")
    row = snapshot["targets"][pins.index(pin)]
    if "comparison" in pin:
        report = Path("evidence") / pin["comparison"]
        files = [report, report.parent / json.loads((ROOT / report).read_text())["comparedWith"]["file"]]
        if "references" in pin:
            directory = Path("evidence/vendor-references") / pin["references"]
            manifest = directory / "references.json"
            files.append(manifest)
            files.extend(directory / entry["file"] for entry in json.loads((ROOT / manifest).read_text()))
            if "vendorReview" in pin:
                files.append(directory / pin["vendorReview"])
        require(all((previous / path).read_bytes() == (ROOT / path).read_bytes() for path in files),
                "Partial evidence changed")
    return row


def validate(snapshot, records=None, policy=None):
    if records is None:
        records = json.loads(RECORDS.read_text())
    if policy is None:
        policy = json.loads((ROOT / "packages.json").read_text())
    pins = json.loads(PINS.read_text())
    targets = snapshot["targets"]
    require(records["schemaVersion"] == snapshot["schemaVersion"] == 1
            and len(records["targets"]) == len(pins) == len(targets)
            == len({(p["source"], p["target"]) for p in pins}), "Missing or duplicate review")
    locked = holds()
    for pin, row, record in zip(pins, targets, records["targets"]):
        validate_record(row, record, pin)
        require(all(row[k] == pin[k] for k in ("source", "target", "commit", "run", "artifact", "sha256", "conclusion"))
                and re.fullmatch("[a-f0-9]{40}", row["commit"]) and re.fullmatch("[a-f0-9]{64}", row["sha256"])
                and row["patches"] and all(re.fullmatch("[a-f0-9]{64}", p) for p in row["patches"]), "Invalid pin")
        hold = locked.get((row["source"], row["target"], row["commit"]))
        target = reviewed_target(pin, policy)
        require(row["baseVersion"] == target["baselineVersion"] and row["version"] == target["packageVersion"],
                "Reviewed package version changed")
        require(record["scopeSha256"] == pin["scopeSha256"] == scope_hash(target)
                and row["checkedCves"] == sorted(required_scope(pin, policy)), "Changed verification scope")
        if pin["conclusion"] == "success":
            require(not hold and row["level"] == "security-verified" and "pending" not in row, "Invalid pass")
        else:
            expected = "vendor-corroborated" if "vendorReview" in pin else "build-validated"
            require(pin["conclusion"] == "failure" and row["level"] == expected and row["pending"]
                    and (not hold or row["run"] in hold["runs"]), "Invalid partial status")


def summary(snapshot, records):
    confirmed = sum(r["decision"] == "confirmed" for r in records["targets"])
    print(f"{confirmed}/{len(records['targets'])} independently confirmed in reviewed evidence.")
    locked = holds()
    for key, entry in locked.items():
        print("HOLD", *key, entry["reason"])
    for row in snapshot["targets"]:
        key = row["source"], row["target"], row["commit"]
        if key not in locked and row["conclusion"] != "success":
            print("INCOMPLETE", *key, "Review baseline evidence before any retry.")
    print("Reporting only. See docs/independent-verification.md before dispatch.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--archives", type=Path, help="Directory of RUN.zip files")
    cli.add_argument("--check", action="store_true", help="Validate reviewed evidence without writing files")
    cli.add_argument("--reuse-from", type=Path, help="Clean checkout of a previously reviewed Platform revision")
    args = cli.parse_args()
    if not args.archives:
        if not args.check or args.reuse_from:
            cli.error("Use --check alone or supply --archives")
        result = json.loads(OUTPUT.read_text())
        records = json.loads(RECORDS.read_text())
        validate(result, records)
        summary(result, records)
        raise SystemExit(0)
    if args.reuse_from and args.reuse_from.resolve() == ROOT:
        cli.error("--reuse-from needs a separate reviewed checkout")
    result = {"schemaVersion": 1, "targets": []}
    records = {"schemaVersion": 1, "targets": []}
    for pin in json.loads(PINS.read_text()):
        archive = args.archives / f"{pin['run']}.zip"
        if args.reuse_from and not archive.exists():
            row = reuse(pin, args.reuse_from)
            prior = json.loads((args.reuse_from / RECORDS.relative_to(ROOT)).read_text())
            matches = [r for r in prior["targets"] if r["run"] == row["run"]]
            require(prior["schemaVersion"] == 1 and len(matches) == 1, "Missing prior independent review")
            record = matches[0]
        else:
            row, record = extract(pin, archive)
        result["targets"].append(row)
        records["targets"].append(record)
    validate(result, records)
    if args.check:
        require(result == json.loads(OUTPUT.read_text()) and records == json.loads(RECORDS.read_text()),
                "Archive replay differs from retained evidence")
    else:
        RECORDS.write_text(json.dumps(records, indent=2) + "\n")
        OUTPUT.write_text(json.dumps(result, indent=2) + "\n")
    summary(result, records)
