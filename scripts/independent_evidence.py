"""Check retained Platform evidence offline. Never dispatch or authorize release."""
import hashlib
from email.parser import Parser
import json
from pathlib import Path
import re

RECORDS = Path(__file__).resolve().parents[1] / "evidence/independent-verification.json"
PHASES = ("baseline", "patched")


def is_digest(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{64}", value))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_verdicts(reports, phase, version, cves):
    require(len(reports) == 2 and len({r["verificationId"] for r in reports if r["verificationId"]}) == 2,
            "Missing independent scanner confirmation")
    for result in reports:
        require(result["phase"] == phase and result["installedVersion"] == result["expectedVersion"] == version
                and result["passed"] is True and cves
                and {c["cve"] for c in result["checks"] if "cve" in c} == cves
                # The runner owns each baseline expectation, including expected timeouts.
                and all(c["passed"] is True for c in result["checks"]),
                "Incomplete installed security evidence")


# Exact Debian binary rebuilds in Package CI artifacts 16658146145 and 16657419925.
# Keep source identities unchanged. A new baseline requires a fresh reviewed pin.
def installed_baseline(row):
    if row.get("source") != "python-msgpack":
        return row["baseVersion"]
    versions = {("debian-bookworm-amd64", "1.0.3-2"): "1.0.3-2+b1",
                ("debian-trixie-amd64", "1.0.3-3"): "1.0.3-3+b4"}
    key = row["target"], row["baseVersion"]
    require(key in versions, "Unreviewed msgpack binary baseline")
    return versions[key]


def check_msgpack_identity(check, version):
    """Validate retained package identity only. The runner owns behavioral verdicts."""
    output = check.get("stdout")
    require(check.get("testId") == "python-msgpack-unpacker-error-reuse"
            and check.get("cve") == "CVE-2026-57585" and check.get("timedOut") is False
            and check.get("installedPackage") == "python3-msgpack"
            and check.get("installedPackageVersion") == version and isinstance(output, str),
            "Invalid msgpack installed identity")
    for key, value in (("module_path", "/usr/lib/python3/dist-packages/msgpack/__init__.py"),
                       ("module_owner", "python3-msgpack"), ("debian_package", "python3-msgpack"),
                       ("debian_package_version", version)):
        require([line for line in output.splitlines() if line.startswith(key+"=")] == [key+"="+value],
                "Missing or conflicting msgpack module identity")


def confirm_pair(row, policy, images, primary, scanner):
    """Two independent invocations, each covering the same two immutable images."""
    require(images["baseline"] != images["patched"] and all(
        re.fullmatch("sha256:[0-9a-f]{64}", image) for image in images.values()),
        "Missing distinct baseline and candidate images")
    runner = primary["baseline"]["runnerSha256"]
    require(re.fullmatch("[0-9a-f]{64}", runner), "Missing runner identity")
    for pair in (primary, scanner):
        invocation = pair["baseline"]["verificationId"]
        require(re.fullmatch("[0-9a-f]{32}", invocation) and pair["patched"]["verificationId"] == invocation,
                "Baseline and candidate belong to different executions")
    for phase, version in (("baseline", installed_baseline(row)), ("patched", row["version"])):
        reports = [primary[phase], scanner[phase]]
        check_verdicts(reports, phase, version, set(row["checkedCves"]))
        for report in reports:
            require(report["source"] == row["source"] and report["targetId"] == row["target"]
                    and report["runner"] == "getpatched-platform-regression/1"
                    and report["runnerSha256"] == runner and report["imageId"] == images[phase]
                    and all(report[k] == policy[k] for k in ("architecture", "distribution", "release")),
                    "Mismatched installed execution identity")
            require(sum("cve" in c for c in report["checks"]) == len(row["checkedCves"]),
                    "Ambiguous CVE results")
            if row["source"] == "python-msgpack":
                for check in report["checks"]:
                    if "cve" in check:
                        check_msgpack_identity(check, version)
        def cases(report):
            return [(c.get("cve"), c.get("testId")) for c in report["checks"]]
        require(cases(primary[phase]) == cases(scanner[phase]), "Scanner checked different cases")
    # Legacy cases omit testId in both phases. Candidate-only compatibility
    # checks have no CVE and are still required to pass above.
    def cve_cases(report):
        return {c["cve"]: c.get("testId") for c in report["checks"] if "cve" in c}

    require(cve_cases(primary["baseline"]) == cve_cases(primary["patched"]),
            "Original and candidate checked different CVE cases")


def check_curl_inventory(raw, target, version):
    """Reconcile the archived dpkg records independently of the scan summary."""
    require(len(raw) <= 16 * 1024 * 1024, "Oversized curl inventory")
    expected = set(target["advisoryPackages"])
    require({"curl", "libcurl4t64"} <= expected, "Incomplete curl advisory scope")
    seen = set()
    for stanza in re.split(r"\n(?:[ \t]*\n)+", raw.decode().replace("\r\n", "\n").strip()):
        record = Parser().parsestr(stanza, headersonly=True)
        names = record.get_all("Package", [])
        if not expected.intersection(names):
            continue
        require(not record.defects and len(names) == 1 and names[0] not in seen
                and record.get_all("Architecture") == [target["architecture"]]
                and record.get_all("Status") == ["install ok installed"]
                and record.get_all("Version") == [version],
                "Ambiguous or mismatched curl binary inventory")
        seen.add(names[0])
    require(seen == expected, "Missing installed curl binary")


def confirm_scans(row, policy_hash, target, images, hashes, links, scans, feed, statuses):
    """The final scanner pass retains both installed reports for the same image pair."""
    targets = set(target["targetCves"])
    required = {(cve, name) for cve, names in target["advisoryPackagesByCve"].items() for name in names}
    for step, phase in (("before", "baseline"), ("after", "patched")):
        link = links[step]
        scan = json.loads(scans[step])
        require(feed and statuses[step]
                and digest(feed) == scan["advisoryFeedSha256"] == links["verificationFeedSha256"] == links["feedSha256"]
                and digest(statuses[step]) == scan["statusFileSha256"] == link["statusSha256"],
                "Scanner inputs differ from the archived feed or package inventory")
        version = row["baseVersion"] if step == "before" else row["version"]
        if (row["source"], row["target"]) == ("curl", "debian-trixie-amd64"):
            check_curl_inventory(statuses[step], target, version)
        versions = scan.get("scannedPackageVersions")
        findings = scan.get("findings")
        require(scan.get("scanner") == "getpatched-dpkg-osv/1"
                and scan.get("advisoryFeedMode") == "candidate-verification-only"
                and isinstance(versions, dict)
                and all(versions.get(name) == version for name in target["advisoryPackages"])
                and isinstance(findings, list)
                and all(isinstance(item, dict) and isinstance(item.get("id"), str)
                        and isinstance(item.get("package"), str) for item in findings),
                "Missing installed package identity or detailed findings")
        ids = {item["id"] for item in findings}
        pairs = {(item["id"], item["package"]) for item in findings if item.get("version") == version}
        expected = sorted(targets) if step == "before" else []
        require(scan.get("findingsById") == sorted(ids) and sorted(ids & targets) == expected
                and (step != "before" or required <= pairs)
                and link["reportSha256"] == digest(scans[step]) and sorted(link["targetFindingIds"]) == expected
                and scan["release"] == target["release"] and scan["architecture"] == target["architecture"]
                and scan["imageId"] == link["imageId"] == images[phase]
                and scan["packagePolicySha256"] == policy_hash
                and scan["targetId"] == row["target"]
                and scan["regressionImageIds"] == images
                and scan["regressionVerifiedCandidate"] == [{"source": row["source"], "targetId": row["target"]}],
                "Unbound scan or mismatched target findings")
        # Each scan invokes both phases. Only the last invocation's report files survive.
        if step == "after":
            require(scan["regressionReportSha256"] == hashes, "Scanner confirmation digest mismatch")


def row_hash(row):
    return digest(json.dumps(row, sort_keys=True, separators=(",", ":")).encode())


def scope_hash(target):
    fields = ("baselineVersion", "packageVersion", "architecture", "distribution", "release",
              "binaryPackages", "targetCves", "advisoryPackages", "advisoryPackagesByCve", "followUpAssessments")
    return row_hash({field: target.get(field) for field in fields})


def collect(row, archive, source, policy, target, pin):
    """Call only after verification_status checks the pinned archive and workflow result."""
    def raw(name):
        return archive.read(name + ".json")

    def read(name):
        return json.loads(raw(name))

    if "build-provenance.json" in archive.namelist():
        require("verificationScope" not in read("build-provenance"), "Partial build evidence")
    original = read("baseline-regression")
    policy_hash = source["platformPolicySha256"]
    require(row["baseVersion"] == target["baselineVersion"] and row["version"] == target["packageVersion"]
            and all(policy[k] == target[k] for k in ("distribution", "release", "architecture",
                                                     "targetCves", "binaryPackages", "advisoryPackages",
                                                     "advisoryPackagesByCve"))
            and original["installedVersion"] == original["expectedVersion"] == installed_baseline(row)
            and original["phase"] == "baseline" and original["runner"] == "getpatched-platform-regression/1"
            and all(original[k] == policy[k] for k in ("architecture", "distribution", "release")),
            "Unmatched baseline or policy")
    for cve, assessment in target.get("followUpAssessments", {}).items():
        require([c.get("testId") for c in original["checks"] if c.get("cve") == cve]
                == [assessment["regressionTestId"]], "Missing mandatory follow-up test")
    record = dict(source=row["source"], target=row["target"], run=row["run"], rowSha256=row_hash(row),
                  platformCommit=pin["platformCommit"], attempt=pin["attempt"], scopeSha256=scope_hash(target),
                  policySha256=policy_hash, runnerSha256=original["runnerSha256"])
    if row["conclusion"] == "failure":
        require(not any(name in archive.namelist() for name in (
            "patched-regression.json", "baseline-regression-verified-by-scanner.json",
            "patched-regression-verified-by-scanner.json", "advisory-comparison.json")),
            "Unexpected reports for a baseline-only decision")
        return dict(record, decision="incomplete", inconclusiveBaseline=row["pending"],
                    primary=dict(id=original["verificationId"], baseline=digest(raw("baseline-regression")), patched=None),
                    scanner=None, images=None, scans=None)

    build = read("build-provenance")
    require(build["source"] == row["source"] and build["targetId"] == row["target"]
            and build["sourceCommit"] == row["commit"] and build["version"] == row["version"]
            and build["sourceDescriptor"]["sha256"] == source["sourceDescriptor"]["sha256"]
            and all(build[k] == source[k] for k in ("platformPolicySha256", "recipeManifestSha256", "patches")),
            "Build and recipe provenance differ")
    identity = read("scan-images")
    images = {phase: identity[phase + "ImageId"] for phase in PHASES}
    primary, scanner = [
        {phase: raw(phase + "-regression" + suffix) for phase in PHASES}
        for suffix in ("", "-verified-by-scanner")]
    parsed = [{phase: json.loads(data) for phase, data in pair.items()} for pair in (primary, scanner)]
    confirm_pair(row, policy, images, *parsed)
    for pair in parsed:
        for cve, assessment in target.get("followUpAssessments", {}).items():
            require([c.get("testId") for c in pair["patched"]["checks"] if c.get("cve") == cve]
                    == [assessment["regressionTestId"]], "Missing installed candidate follow-up")
    scans = {step: raw(row["source"] + "-getpatched-scan-" + step) for step in ("before", "after")}
    links = read("advisory-comparison")["aptToAdvisoryIntegration"]

    def hashes(files):
        return {key: digest(data) for key, data in files.items()}

    feed = raw(row["source"] + "-verification-advisory-osv")
    statuses = {step: archive.read(f"{row['source']}-getpatched-status-{step}.txt") for step in scans}
    confirm_scans(row, policy_hash, target, images, hashes(scanner), links, scans, feed, statuses)
    return dict(record, decision="confirmed", images=images,
                primary=dict(id=original["verificationId"], **hashes(primary)),
                scanner=dict(id=parsed[1]["baseline"]["verificationId"], **hashes(scanner)), scans=hashes(scans))


def validate_record(row, record, pin):
    """Check reviewed summaries offline. Only raw archives can establish new results."""
    require(all(record[k] == row[k] for k in ("source", "target", "run"))
            and all(record[k] == pin[k] for k in ("platformCommit", "attempt", "runnerSha256", "policySha256"))
            and re.fullmatch("[a-f0-9]{40}", record["platformCommit"])
            and type(record["attempt"]) is int and record["attempt"] > 0
            and record["rowSha256"] == row_hash(row)
            and all(is_digest(record[k]) for k in ("runnerSha256", "policySha256")),
            "Independent evidence belongs to another review")
    primary, scanner = record["primary"], record["scanner"]
    require(isinstance(primary, dict) and "id" in primary and (
        (row["conclusion"] == "failure" and primary["id"] is None)
        or (isinstance(primary["id"], str) and re.fullmatch("[0-9a-f]{32}", primary["id"]))),
        "Missing or malformed primary execution identity")
    if row["conclusion"] == "failure":
        require(record["decision"] == "incomplete" and record["inconclusiveBaseline"] == row["pending"]
                and is_digest(primary["baseline"]) and primary["patched"] is None
                and scanner is None and record["scans"] is None and record["images"] is None,
                "Incomplete security evidence cannot be promoted")
        return
    require(record["decision"] == "confirmed" and primary and scanner and record["images"] and record["scans"]
            and primary["id"] != scanner["id"]
            and all(isinstance(pair["id"], str) and re.fullmatch("[a-f0-9]{32}", pair["id"])
                    for pair in (primary, scanner))
            and all(is_digest(pair[phase]) for phase in PHASES for pair in (primary, scanner))
            and len({pair[phase] for phase in PHASES for pair in (primary, scanner)}) == 4
            and all(is_digest(record["scans"][k]) for k in ("before", "after"))
            and record["scans"]["before"] != record["scans"]["after"]
            and all(re.fullmatch("sha256:[0-9a-f]{64}", record["images"][k]) for k in PHASES)
            and record["images"]["baseline"] != record["images"]["patched"],
            "Incomplete independent confirmation")
