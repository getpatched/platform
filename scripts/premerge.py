"""Manual evidence review for a proposed package tree. No checkout, dispatch or publication."""
import argparse
from email.parser import Parser
import http.client
import importlib.util
import io
import json
from pathlib import Path
import re
import sys
from urllib.parse import quote
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_getpatched_advisory_feed import SUMMARIES, build_feed
from independent_evidence import (PHASES, confirm_pair, confirm_scans, digest, installed_baseline, is_digest,
                                  require, row_hash)
from installed_runtime import tooling_ref
from package_recipe import validate_source_asset
from platform_policy import (channel_access, package_archive_profile, package_ecosystem, scanner_config,
                             target_profile, target_source_branch)
from recipe_handoff import PACKAGE_CI, PACKAGE_CI_REVISIONS, PREVIOUS_TOOLING, one
from verification_hold import ROOT, require_fresh_attempt
from verification_status import reviewed_target, verify_success

MB = 1024 * 1024
INPUT_ERRORS = (OSError, http.client.HTTPException, zipfile.BadZipFile, zlib.error, KeyError, TypeError,
                ValueError, IndexError, AttributeError, RuntimeError, EOFError, OverflowError)
REPORTS = ("build-provenance", "scan-images", "binary-manifest", "release-candidates",
           "installed-hooks", "upstream-evidence", "repository-smoke", "release-eligibility",
           "source-provenance", "package-policy", "advisory-comparison",
           *(phase + "-regression" + suffix for phase in PHASES
             for suffix in ("", "-verified-by-scanner")))


def parse(data):
    def unique(items):
        mapping = dict(items)
        require(len(mapping) == len(items), "Duplicate JSON key")
        return mapping
    return json.loads(data, object_pairs_hook=unique)


def read(path, limit):
    require(not path.is_symlink() and path.is_file(), "Expected a regular input file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, "Empty or oversized input")
    return data


def github(path):
    # No credentials, writable endpoints, redirects or URL from a package.
    connection = http.client.HTTPSConnection("api.github.com", timeout=12)
    try:
        connection.request("GET", "/repos/getpatched/packaging-" + path,
                           headers={"User-Agent": "getpatched-premerge"})
        response = connection.getresponse()
        require(response.status == 200, "GitHub unavailable or read quota exhausted")
        data = response.read(4 * MB + 1)
        require(len(data) <= 4 * MB, "Oversized GitHub response")
        return parse(data)
    finally:
        connection.close()


def live(ci, branch, api):
    source, target = ci["package"], ci["target"]
    repo = "getpatched/packaging-" + source
    require(re.fullmatch(r"[a-z0-9][a-z0-9.+-]+", source)
            and all(type(ci[k]) is int and ci[k] > 0 for k in ("pr", "run", "attempt", "artifact"))
            and all(re.fullmatch("[0-9a-f]{40}", ci[k]) for k in ("head", "merge", "base", "tree", "pin"))
            and re.fullmatch("sha256:[0-9a-f]{64}", ci["digest"]), "Invalid draft pins")
    for revision in (ci["head"], ci["merge"]):
        require_fresh_attempt(source, target, revision)

    def get(endpoint):
        return api(source + "/" + endpoint)

    def current():
        pr = get(f"pulls/{ci['pr']}")
        require(pr["number"] == ci["pr"] and pr["state"] == "open" and pr["draft"] is True
                and pr["mergeable"] is True and pr["auto_merge"] is None
                and pr["merge_commit_sha"] == ci["merge"] and pr["base"]["ref"] == ci["branch"]
                and all(pr[k]["sha"] == ci[k] and pr[k]["repo"]["full_name"] == repo
                        and pr[k]["repo"]["private"] is False for k in ("base", "head")),
                "Draft, repository or proposed merge changed")
        run = get(endpoint)
        require(run["id"] == ci["run"] and run["run_attempt"] == ci["attempt"]
                and run["status"] == "completed" and run["conclusion"] == "success"
                and run["event"] == "pull_request" and run["head_sha"] == ci["head"]
                and run["path"] == ".github/workflows/package-ci.yml"
                and all(run[k]["full_name"] == repo and run[k]["private"] is False
                        for k in ("repository", "head_repository"))
                and len(run["pull_requests"]) == 1 and run["pull_requests"][0]["number"] == ci["pr"]
                and run["pull_requests"][0]["base"]["ref"] == ci["branch"]
                and run["pull_requests"][0]["head"]["ref"] == pr["head"]["ref"] == run["head_branch"]
                and all(run["pull_requests"][0][k]["sha"] == ci[k] for k in ("base", "head"))
                and any(w["path"] == PACKAGE_CI + ci["pin"] and w["sha"] == ci["pin"]
                        for w in run["referenced_workflows"]), "CI run, attempt or workflow changed")

        page = get(endpoint + "/artifacts?per_page=100")
        require(page["total_count"] == len(page["artifacts"]), "Incomplete CI artifact inventory")
        artifact = one(page["artifacts"], f"package-build-inputs-{target}-{ci['attempt']}")
        require(artifact["id"] == ci["artifact"] and artifact["expired"] is False
                and artifact["digest"] == ci["digest"] and artifact["workflow_run"]["id"] == ci["run"]
                and artifact["workflow_run"]["head_sha"] == ci["head"], "Stale package CI evidence")
        for name in sorted({branch, ci["branch"]}):
            info = get("branches/" + quote(name, safe=""))
            require(info["name"] == name and info["protected"] is True
                    and info["commit"]["sha"] == ci["base"], "Protected branch changed")

    endpoint = f"actions/runs/{ci['run']}"
    current()
    commit = get("git/commits/" + ci["merge"])
    require(commit["sha"] == ci["merge"] and commit["tree"]["sha"] == ci["tree"]
            and [parent["sha"] for parent in commit["parents"]] == [ci["base"], ci["head"]],
            "Proposed tree or parents differ")
    jobs = get(endpoint + f"/attempts/{ci['attempt']}/jobs?per_page=100")
    require(jobs["total_count"] == len(jobs["jobs"]), "Incomplete CI job inventory")
    for name in ("Recipe validation", "Package CI", f"Build and test ({target})"):
        job = one(jobs["jobs"], "package / " + name)
        require(job["conclusion"] == "success" and job["head_sha"] == ci["head"]
                and job["run_attempt"] == ci["attempt"] and job["run_id"] == ci["run"],
                "Wrong package CI job")
    for step in ("Build, test and install", f"Require upstream and installed test evidence ({ci['pin']})",
                 "Validate required build evidence", "Upload verified build inputs"):
        require(one(job["steps"], step)["conclusion"] == "success", "Incomplete package CI build")
    current()


def check_packages(reports, docs, binding, target, ci):
    manifest = reports["binary-manifest"]
    require(manifest["sourceVersion"] == target["baselineVersion"]
            and manifest["version"] == binding["version"]
            and manifest["architecture"] == target["architecture"], "Different binary manifest")
    packages = set(target["binaryPackages"]) | set(target["regressionPackages"])
    selected = {}
    seen = set()
    for entry in manifest["packages"]:
        name = entry["name"]
        require(name not in seen and is_digest(entry["sha256"])
                and type(entry.get("bytes")) is int and entry["bytes"] > 0, "Invalid binary entry")
        seen.add(name)
        control = Parser().parsestr(entry["control"])
        require(all(len(control.get_all(k, [])) == 1 for k in ("Package", "Architecture", "Version")),
                "Ambiguous binary identity")
        package, arch, version = (control[k] for k in ("Package", "Architecture", "Version"))
        require(name == f"{package}_{version.split(':')[-1]}_{arch}.deb", "Binary filename mismatch")
        if package in packages:
            require(package not in selected and arch in (target["architecture"], "all")
                    and version == binding["version"], "Duplicate or mismatched candidate binary")
            selected[package] = dict(package=package, version=version, architecture=arch,
                                     name=name, bytes=entry["bytes"], sha256=entry["sha256"])
    hashes = {item["name"]: item["sha256"] for item in selected.values()}
    require(set(selected) == packages and hashes == binding["binaries"] == reports["installed-hooks"]["sha256"],
            "Candidate binary hashes differ from the trial")
    candidate = reports["release-candidates"]
    sizes = {e["name"]: e["bytes"] for e in reports["source-provenance"]["sourceFiles"]}
    sizes.update({k + ".json": len(docs[k]) for k in ("source-provenance", "build-provenance")})
    for group in ("packages", "sourceFiles", "provenanceFiles"):
        for item in candidate[group]:
            require(type(item.get("bytes")) is int and item["bytes"] > 0
                    and (item["name"] not in sizes or sizes[item["name"]] == item["bytes"]),
                    "Missing or inconsistent candidate byte count")
    expected = [selected[name] for name in target["binaryPackages"]]
    fields = ("package", "name", "version", "architecture", "sha256", "bytes")
    actual = [{k: entry[k] for k in fields} for entry in candidate["packages"]]
    require(candidate["sourceVersion"] == binding["version"] and candidate["sourceCommit"] == ci["merge"]
            and candidate["publication"] == "not published; runner-local candidates for a protected staging job"
            and candidate["architecture"] == target["architecture"] and candidate["distribution"] == target["release"]
            and candidate["platformPolicySha256"] == reports["source-provenance"]["platformPolicySha256"]
            and sorted(actual, key=row_hash) == sorted(expected, key=row_hash),
            "Candidate inventory differs from installed packages")
    for entries, pins in ((candidate["sourceFiles"], binding["sourceBundle"]),
                          (candidate["provenanceFiles"], {n + ".json": digest(docs[n])
                                                          for n in ("source-provenance", "build-provenance")})):
        require(len(entries) == len(pins) and {e["name"]: e["sha256"] for e in entries} == pins,
                "Candidate source or provenance inventory mismatch")
    apt = reports["repository-smoke"]
    require(apt["architecture"] == target["architecture"] and apt["suite"] == target["release"]
            and apt["supportScope"] == ci["target"] and apt["component"] == "main"
            and sorted(apt["binaryPackages"]) == sorted(target["binaryPackages"]),
            "Different repository smoke test target")
    return {name: item["architecture"] for name, item in selected.items()}


def check_sources(recipe, build, target, binding):
    def assets(items):
        require(isinstance(items, list) and all(type(i["bytes"]) is int and i["bytes"] > 0
                and is_digest(i["sha256"]) and isinstance(i["name"], str) and i["name"] for i in items),
                "Invalid source inventory")
        result = {i["name"]: {"sha256": i["sha256"], "bytes": i["bytes"]} for i in items}
        require(len(result) == len(items), "Duplicate source asset")
        return result

    descriptor = recipe["sourceDescriptor"]
    try:
        validate_source_asset(descriptor, binding["source"], target["baselineVersion"],
                              distribution=target["distribution"], descriptor=True)
        for item in recipe["sourceFiles"]:
            validate_source_asset(item, binding["source"], target["baselineVersion"],
                                  distribution=target["distribution"])
    except RuntimeError as error:
        raise ValueError("Source asset does not match the reviewed package or baseline") from error
    require(all(build["sourceDescriptor"][k] == descriptor[k] for k in ("name", "sha256")),
            "Source descriptor differs from the build")
    declared = assets([descriptor, *recipe["sourceFiles"]])
    require(declared == assets(recipe["downloadedSources"]) == assets(build["downloadedSourceAssets"])
            and declared == target.get("vendorSourceAssets", declared), "Source asset mismatch")
    originals = {k: v["sha256"] for k, v in declared.items() if ".orig.tar." in k or ".orig-" in k}
    prefix = f"{binding['source']}_{binding['version'].split(':')[-1]}"
    bundle = binding["sourceBundle"]
    extra = set(bundle) - set(originals) - {prefix + ".dsc"}
    require(any(".debian.tar." in name for name in declared) and
            any(".orig.tar." in name and not name.endswith(".asc") for name in originals) and
            all(bundle.get(k) == v for k, v in originals.items()) and prefix + ".dsc" in bundle and
            len(extra) == 1 and re.fullmatch(re.escape(prefix) + r"\.debian\.tar\.(gz|xz|bz2|lzma)", extra.pop()),
            "Incomplete or different retained source bundle")


def check_patch_order(recipe, policy):
    require(is_digest(recipe["recipeManifestSha256"]) and is_digest(recipe["patchMetadataSha256"]),
            "Missing recipe digests")
    security, build = policy["patches"], policy["buildPatches"]
    require(isinstance(security, list) and security and isinstance(build, list), "Missing ordered patch IDs")
    ids = security + build
    require(len(set(ids)) == len(ids) and all(isinstance(k, str) and k for k in ids)
            and ids == [item["id"] for item in recipe["patches"]], "Different policy patch order")
    for item in recipe["patches"]:
        selected = item["id"] in security
        require(item["sourceVersion"] == policy["baseVersion"]
                and item["kind"] == ("security" if selected else "build-compatibility")
                and isinstance(item["cves"], list) and bool(item["cves"]) == selected,
                "Different patch scope")


def check_inventory(raw, versions, expected):
    """Reconcile the required dpkg records with the scan and candidate architectures."""
    require(len(raw) <= 16 * MB, "Oversized installed inventory")
    seen = set()
    for stanza in re.split(r"\n(?:[ \t]*\n)+", raw.decode().replace("\r\n", "\n").strip()):
        record = Parser().parsestr(stanza, headersonly=True)
        names = record.get_all("Package", [])
        if not any(name in expected for name in names):
            continue
        name = names[0]
        require(not record.defects and len(names) == 1 and name not in seen
                and record.get_all("Architecture") == [expected[name]]
                and record.get_all("Status") == ["install ok installed"]
                and record.get_all("Version") == [versions[name]],
                "Conflicting installed inventory")
        seen.add(name)
    require(seen == set(expected), "Missing installed inventory")


def matching_version(entry, version):
    """Accept an exact Debian version or its separate epoch and revision fields."""
    if not {"Version", "Epoch", "Release"}.intersection(entry):
        return True
    value = entry.get("Version")
    epoch = entry.get("Epoch", 0)
    release = entry.get("Release", "")
    if not (isinstance(value, str) and value and isinstance(release, str)
            and re.fullmatch(r"0|[1-9][0-9]*", str(epoch))):
        return False
    if str(epoch) != "0":
        value = f"{epoch}:{value}"
    if release:
        value += "-" + release
    return value == version


def check_report_packages(raw, packages, version, image, summary, targets):
    """Compare inventory only. Assessment of scanner findings stays separate."""
    report = parse(raw)
    require(report.get("Metadata", {}).get("ImageID", image) == image, "Different Trivy image identity")
    inventory = [item for result in report["Results"] for item in result.get("Packages") or []]
    entries = [item for item in inventory if item["Name"] in packages]
    require(len(entries) == len(packages) and {e["Name"] for e in entries} == set(packages)
            and all(e["ID"] == e["Name"] + "@" + version and matching_version(e, version)
                    and e.get("Arch") == packages[e["Name"]] for e in entries),
            "Different or incomplete Trivy package inventory")
    records = [item for result in report["Results"] for item in result.get("Vulnerabilities") or []]
    require(all(item["InstalledVersion"] == version for item in records if item["PkgName"] in packages)
            and summary["packageCount"] == len(inventory) and summary["findingCount"] == len(records)
            and summary["targetFindings"] == [item for item in records if item["VulnerabilityID"] in targets],
            "Conflicting scanner versions or summary")
    return {item["VulnerabilityID"] for item in records}


def check_installed_scope(target, arches, scan, status, version):
    names = set(target["advisoryPackages"]).union(*target["advisoryPackagesByCve"].values())
    versions = scan["scannedPackageVersions"]
    require(names <= versions.keys()
            and all(versions[name] == version for name in versions.keys() & arches.keys())
            and all(item["package"] in versions and item["version"] == versions[item["package"]]
                    for item in scan["findings"]),
            "Missing or conflicting installed advisory package version")
    check_inventory(status, dict.fromkeys(arches, version), arches)


def check_scan_scope(target, scan):
    approved = [{"id": cve, **item} for cve, item in target.get("followUpAssessments", {}).items()]
    require(sorted(scan["assessedFollowUpCves"], key=row_hash) == sorted(approved, key=row_hash),
            "Different follow-up assessment scope")
    findings = scan["findings"]
    require(scan["summary"] == dict(scannedPackages=len(scan["scannedPackageVersions"]),
                                    vulnerablePackages=len({item["package"] for item in findings}),
                                    findingCount=len(findings)), "Conflicting installed summary")


def check_eligibility(gate, policy, commit, profile):
    """Recreate the verification-only declaration using the trusted Platform producer."""
    spec = importlib.util.spec_from_file_location("platform_build", ROOT / "scripts/build-package.py")
    producer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(producer)
    expected = producer.release_eligibility(
        policy, commit, verification_checks_passed=True,
        publication_enabled=profile["repository"]["enabled"], stage_on_success=False)
    require(row_hash(gate) == row_hash(expected), "Different verification-only eligibility record")


def compare(inputs, target, data, platform):
    receipt, binding = inputs["receipt"], inputs["binding"]
    ci = receipt["ci"]
    source, key = ci["package"], ci["target"]
    scanner = scanner_config(platform)
    profile = package_archive_profile(target_profile(platform, key), target)
    require(row_hash(binding) == receipt["trial"] and binding["source"] == source
            and binding["target"] == key and binding["version"] == target["packageVersion"]
            and binding["sourceBundle"] and all(is_digest(h) for h in binding["sourceBundle"].values()),
            "Unmatched trial or retained sources")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        require(len({i.filename for i in entries}) == len(entries) <= 512
                and sum(i.file_size for i in entries) <= 128 * MB
                and all(not i.flag_bits & 1 and i.compress_type in (0, 8) for i in entries),
                "Duplicate or unsupported evidence archive")
        require("package-ci-proof.json" not in archive.namelist(), "Staging evidence in verification-only archive")
        required_files = [k + ".json" for k in REPORTS] + [f"{source}-verification-advisory-osv.json"]
        for step in ("before", "after"):
            required_files.extend([f"{source}-getpatched-scan-{step}.json", f"{source}-getpatched-status-{step}.txt",
                                   f"{source}-trivy-{step}.json", f"{source}-trivy-{step}-metadata.json"])
        missing = set(required_files) - set(archive.namelist())
        if missing:
            raise ValueError(f"Missing reports: {sorted(missing)[0]} ({len(missing)} missing)")
        docs = {k: archive.read(k + ".json") for k in REPORTS}
        scans = {s: archive.read(f"{source}-getpatched-scan-{s}.json") for s in ("before", "after")}
        statuses = {s: archive.read(f"{source}-getpatched-status-{s}.txt") for s in scans}
        trivy = {s: archive.read(f"{source}-trivy-{s}.json") for s in scans}
        sidecars = {s: parse(archive.read(f"{source}-trivy-{s}-metadata.json")) for s in scans}
        feed = archive.read(f"{source}-verification-advisory-osv.json")
    for k in ("source-provenance", "package-policy"):
        require(digest(docs[k]) == receipt["files"][k + ".json"], "Draft input digest changed")
    reports = {k: parse(raw) for k, raw in docs.items()}
    for name in REPORTS:
        if "-regression" in name:
            report = reports[name]
            checks = report.get("checks") if isinstance(report, dict) else None
            require(isinstance(checks, list) and checks
                    and all(isinstance(item, dict) and "passed" in item
                            and ("cve" not in item or "testId" in item) for item in checks),
                    f"Incomplete installed test coverage in {name}.json")
    require(all(report.get("architecture", target["architecture"]) == target["architecture"]
                for report in reports.values()), "Conflicting report architecture")
    for k in ("source-provenance", "package-policy", "build-provenance", "binary-manifest", "advisory-comparison",
              "release-candidates", "upstream-evidence", "repository-smoke", "release-eligibility"):
        require(reports[k]["source"] == source and reports[k]["targetId"] == key, "Different package or target")
    recipe, policy, build = (reports[k] for k in ("source-provenance", "package-policy", "build-provenance"))
    archive_fields = ("archiveSnapshot", "archiveSnapshots", "archiveInReleaseSha256")
    require("verificationScope" not in build, "Partial build cannot supply full verification")
    require(build["baseImage"] == reports["repository-smoke"]["clientBaseImage"] == profile["baseImage"]
            and {k: build[k] for k in archive_fields if k in build}
            == {k: profile[k] for k in archive_fields if k in profile}
            and policy["releaseVersion"] == profile["releaseVersion"], "Different build or client environment")
    serial = target["releaseSerial"]
    require(type(serial) is int and serial > 0 and
            target["packageVersion"] == f"{target['baselineVersion']}+getpatched{serial}" and
            all(type(item["releaseSerial"]) is int and item["releaseSerial"] == serial
                for item in (recipe, policy, build, reports["release-eligibility"])), "Release serial mismatch")
    check_sources(recipe, build, target, binding)
    check_patch_order(recipe, policy)
    comparison = reports["advisory-comparison"]
    require(all(comparison[k] == target[k] for k in ("distribution", "release", "architecture")),
            "Advisory comparison uses a different target profile")
    access = target["releaseAccess"]
    delay = access["sponsorDelayHours"]
    early = platform["licenses"]["earlyBinary"]["licenseId"] if delay and not channel_access(access) else None
    require(policy["sponsorDelayHours"] == delay and policy["earlyBinaryLicenseId"] == early
            and policy["publicContributionsSpdx"] == platform["licenses"]["publicContributions"]["spdx"]
            and policy["advisoryEcosystem"] == profile["advisoryEcosystem"]
            and policy["packageEcosystem"] == package_ecosystem(platform, source, key),
            "Different package ecosystem or release policy")
    require(recipe["recipeCommit"] == build["sourceCommit"] == ci["merge"]
            and build["version"] == policy["version"] == recipe["packageVersion"] == binding["version"]
            and recipe["baseVersion"] == policy["baseVersion"] == target["baselineVersion"]
            and recipe["platformPolicySha256"] == inputs["policySha256"]
            and all(build[k] == recipe[k] for k in ("recipeManifestSha256", "platformPolicySha256", "patches"))
            and all(policy[k] == target[k] for k in ("architecture", "distribution", "release", "targetCve", "targetCves",
                    "candidateStatus", "releaseAccess", "builderPackages",
                    "binaryPackages", "regressionPackages", "advisoryPackages", "advisoryPackagesByCve")),
            "Build provenance or policy mismatch")
    patches = [p["sha256"] for p in recipe["patches"]]
    require(("patch" in binding) != ("patches" in binding) and
            ("advisory" in binding) != ("advisories" in binding), "Ambiguous trial scope")
    advisories = binding["advisories"] if "advisories" in binding else [binding["advisory"]]
    require(patches and all(is_digest(pin) for pin in patches)
            and patches == (binding["patches"] if "patches" in binding else [binding["patch"]])
            and sorted(advisories) == sorted(target["targetCves"]) == sorted(comparison["regression"]["targetCves"])
            and {c for p in recipe["patches"] for c in p["cves"]} == set(target["targetCves"]),
            "Wrong ordered patch set or advisory scope")
    arches = check_packages(reports, docs, binding, target, ci)
    row = dict(source=source, target=key, commit=ci["merge"], baseVersion=policy["baseVersion"], version=policy["version"],
               checkedCves=sorted(inputs["tests"]))
    hooks = reports["installed-hooks"]["passed"]
    require(hooks in (["smoke", "compatibility"], ["smoke", "compatibility", "autopkgtest"]),
            "Incomplete installed hook results")
    # Match distro_results in the pinned getpatched/actions evidence parser.
    rows = reports["installed-hooks"].get("distroTests")
    require(isinstance(rows, list) and bool(rows) == ("autopkgtest" in hooks)
            and all(isinstance(line, str) and len(line.splitlines()) == 1
                    and re.fullmatch(r"\S+\s+PASS(?:\s+\(superficial\))?", line.strip()) for line in rows),
            "Missing or failed installed distro results")
    verify_success(lambda name, **_: reports[name], row, set(row["checkedCves"]))
    gate = reports["release-eligibility"]
    apt = reports["repository-smoke"]
    require(build["publication"] == "none; binary outputs remained inside the disposable container"
            and apt["publication"] == "none; repository and temporary signing key were discarded after the isolated target client test"
            and all(item["ubuntuProEsmCompatibility"] == target.get("ubuntuProEsmCompatibility", "not-applicable")
                    for item in (policy, gate, apt)), "Conflicting publication or compatibility record")
    check_eligibility(gate, policy, ci["merge"], profile)
    images = {p: reports["scan-images"][p + "ImageId"] for p in PHASES}
    meta = comparison["scanner"]
    require(build["scannerImage"] == scanner["image"] and
            all(meta[k] == scanner[k] for k in ("image", "databaseReference", "databaseSha256")),
            "Different scanner identity")
    recorded = set()
    targets = set(target["targetCves"])
    links = comparison["aptToAdvisoryIntegration"]
    for step, phase in (("before", "baseline"), ("after", "patched")):
        sidecar = sidecars[step]
        require(sidecar["phase"] == step and sidecar["scannerImage"] == scanner["image"]
                and sidecar["databaseReference"] == scanner["databaseReference"]
                and sidecar["imageId"] == meta[step]["imageId"] == images[phase]
                and sidecar["databaseSha256"] == meta[step]["databaseSha256"] == scanner["databaseSha256"]
                and sidecar["reportSha256"] == meta[step]["reportSha256"]
                == digest(trivy[step]) == comparison["trivy"][step]["sha256"],
                "Different image or report in scanner metadata")
        version = row["baseVersion"] if step == "before" else row["version"]
        ids = check_report_packages(trivy[step], arches, version, images[phase], comparison["trivy"][step], targets)
        require(links[f"rawTrivy{phase.title()}TargetFindingIds"] == sorted(ids & targets),
                "Conflicting scanner target summary")
        recorded.update(ids)
    require(comparison["trivy"]["unrelatedFindings"] == sorted(recorded - targets),
            "Conflicting scanner summary")
    assessment = comparison["assessment"]
    require(assessment["rawTrivyTargetFindingsAfter"] == links["rawTrivyPatchedTargetFindingIds"]
            and assessment["unrelatedTrivyFindingsPreserved"] is True
            and sorted(item["id"] for item in links["findings"]) == sorted(targets)
            and all(item["evidence"]["sourceCommit"] == ci["merge"] for item in links["findings"]),
            "Conflicting integrated advisory scope or commit")
    pairs = [{p: reports[p + "-regression" + suffix] for p in PHASES}
             for suffix in ("", "-verified-by-scanner")]
    confirm_pair(row, policy, images, *pairs)
    runner = digest((ROOT / "verification/regression.py").read_bytes())
    for pair in pairs:
        for report in pair.values():
            require(report["runnerSha256"] == runner and
                    {c["cve"]: c["testId"] for c in report["checks"] if "cve" in c} == inputs["tests"],
                    "Runner or approved test coverage changed")
    hashes = {p: digest(docs[p + "-regression-verified-by-scanner"]) for p in PHASES}
    parsed = {k: parse(v) for k, v in scans.items()}
    require(parse(feed) == build_feed(platform, frozenset({(source, key)})), "Different advisory feed")
    confirm_scans(row, inputs["policySha256"], target, images, hashes, links, scans, feed, statuses)
    for step, scan in parsed.items():
        check_scan_scope(target, scan)
        check_installed_scope(target, arches, scan, statuses[step],
                              row["baseVersion"] if step == "before" else row["version"])
    other = {k: sorted(set(v["findingsById"]) - set(target["targetCves"])) for k, v in parsed.items()}
    require(links["baselineTargetFindingIds"] == links["before"]["targetFindingIds"]
            and links["patchedTargetFindingIds"] == links["after"]["targetFindingIds"]
            and all(links[k]["unrelatedFindingIds"] == v for k, v in other.items())
            and links["unrelatedFindingIds"] == sorted(set(other["before"] + other["after"])),
            "Advisory summary differs from installed results")
    return other


def diagnostic(error, fallback):
    # Never include raw package content, network responses or private file paths.
    if type(error) is ValueError and str(error).startswith("Verification on hold for "):
        return "Verification on hold. Review verification/holds.json before retrying."
    if type(error) is ValueError and re.fullmatch(r"[a-zA-Z0-9 ,._:+/()-]{1,250}", str(error)):
        return str(error)
    return fallback


def compare_build(inputs, directory, checksum_pin):
    """Compare only pinned partial build metadata. Never consume a release report here."""
    require(not directory.is_symlink() and not (directory/"output").is_symlink(), "Unexpected build link")
    checksums = read(directory/"CHECKSUMS", MB)
    require(digest(checksums) == checksum_pin, "Build inventory changed")
    files = {}
    for line in checksums.decode().splitlines():
        pin, sep, name = line.partition("  ")
        require(sep and is_digest(pin) and name and name not in files, "Invalid build inventory")
        files[name] = pin

    def document(name):
        key = "output/" + name + ".json"
        data = read(directory/key, 4*MB)
        require(digest(data) == files[key], "Build metadata changed")
        return parse(data)

    hold, build, manifest = map(document, ("build-only-hold", "build-provenance", "binary-manifest"))
    binding, receipt = inputs["binding"], inputs["receipt"]
    ci = receipt["ci"]
    require(receipt["originalSourceCompared"] is True and row_hash(binding) == receipt["trial"]
            and ci["package"] == binding["source"] and ci["target"] == binding["target"]
            and all(row["source"] == binding["source"] and row["targetId"] == binding["target"]
                    for row in (hold, build, manifest))
            and build["sourceCommit"] == hold["sourceCommit"] == ci["merge"]
            and build["version"] == manifest["version"] == hold["sourceVersion"] == binding["version"]
            and build["platformPolicySha256"] == inputs["policySha256"]
            and ("patch" in binding) != ("patches" in binding)
            and [item["sha256"] for item in build["patches"]] ==
                (binding["patches"] if "patches" in binding else [binding["patch"]]), "Build trial mismatch")
    require(hold["status"] == "hold" and hold["mode"] == build["verificationScope"] == "build-only"
            and all(hold[key] is False for key in ("releaseEligible", "releaseAuthorized", "verificationChecksPassed")),
            "Expected partial build hold")
    rows = manifest["packages"]
    hashes = {item["name"]: item["sha256"] for item in rows}
    require(hashes and len(rows) == len(hashes) and all(is_digest(v) for v in hashes.values())
            and hashes == binding["binaries"], "Rebuild differs from trial package inventory")
    return dict(scope="build-only", matchedBinaries=len(hashes), inventorySha256=checksum_pin)


def review(raw, pin, policy_path, archive_path, api=None, *, build_dir=None, build_pin=None):
    require(digest(raw) == pin, "Review input differs from operator pin")
    inputs = parse(raw)
    # A standalone CI receipt can diagnose a hold but can never pass the review.
    if "receipt" not in inputs:
        inputs = {"receipt": inputs}
    receipt = inputs["receipt"]
    require(receipt["status"] == "hold" and receipt["releaseAuthorized"] is False
            and receipt["advisoryVerified"] is False and receipt["mode"] == "pre-merge inputs only"
            and is_digest(receipt["trial"]), "Expected a held draft receipt")
    ci = receipt["ci"]
    source, key = ci["package"], ci["target"]
    default_policy = read(ROOT / "packages.json", 4 * MB)
    platform = parse(default_policy)
    branch = target_source_branch(platform, key)
    scanner = scanner_config(platform)
    gaps = []
    if receipt.get("originalSourceCompared") is not True:
        gaps.append("Retain and compare the corresponding source from both builds")
    if not inputs.get("binding"):
        gaps.append("Supply the independently pinned trial binding and binary hashes")
    runtime = tooling_ref(source, key)
    if runtime:
        gaps.append("Separate installed-runtime proof and candidate binary comparison required")
    expected = runtime or PACKAGE_CI_REVISIONS.get((source, key), PREVIOUS_TOOLING)
    if ci["pin"] != expected:
        gaps.append("Package CI tooling needs target-specific review")
    if policy_path:
        policy = read(policy_path, 4 * MB)
        require(digest(policy) == inputs["policySha256"], "Proposed policy changed")
        proposed = parse(policy)
        if key in platform["packages"].get(source, {}).get("targets", {}):
            require(policy == default_policy, "Use the trusted catalogue for an enrolled target")
        require(proposed["targets"][key] == platform["targets"][key], "Trusted target profile changed")
        require(scanner_config(proposed) == scanner, "Trusted scanner settings changed")
        platform = proposed
    elif inputs.get("policySha256") != digest(default_policy):
        gaps.append("Supply the approved policy with its exact digest")
    cases = inputs.get("tests")
    if not cases:
        gaps.append("No approved installed test coverage")
    advisories = set()
    if key not in platform["packages"].get(source, {}).get("targets", {}):
        gaps.append("Package target missing from reviewed policy")
        binding = inputs.get("binding")
        if binding and row_hash(binding) == receipt["trial"]:
            advisories = set(binding.get("advisories", [binding.get("advisory")]))
    else:
        target = reviewed_target(dict(source=source, target=key), platform)
        base = target["baselineVersion"]
        if installed_baseline(dict(source=source, target=key, baseVersion=base)) != base:
            gaps.append("Separate binary rebuild baseline requires compatible installed evidence")
        advisories = set(target["targetCves"])
        followups = target.get("followUpAssessments", {})
        scope = set(target["targetCves"]) | set(followups)
        if cases and (not isinstance(cases, dict) or set(cases) != scope
                      or not all(isinstance(v, str) and v.strip() for v in cases.values())
                      or any(cases[cve] != item["regressionTestId"] for cve, item in followups.items())):
            gaps.append("Approved tests must cover all advisories and mandatory follow-ups")
    if advisories - SUMMARIES.keys():
        gaps.append("Reviewed advisory summary missing from the Platform feed generator")
    if not archive_path or not is_digest(inputs.get("evidenceSha256")):
        gaps.append("Supply an independently authenticated Platform reports ZIP and digest")
    result = dict(source=source, target=key, pr=ci["pr"], tree=ci["tree"], merge=ci["merge"],
                  run=ci["run"], attempt=ci["attempt"], reviewSha256=pin, trial=receipt["trial"])
    if build_dir is not None or build_pin is not None:
        require(build_dir is not None and build_pin and archive_path is None and policy_path is not None,
                "Partial comparison needs policy, build directory and pin without archive")
        gaps.append("Partial build cannot supply installed or release verification")
        try:
            result["partialBuild"] = compare_build(inputs, build_dir, build_pin)
        except INPUT_ERRORS as error:
            gaps.append(diagnostic(error, "Check pinned build records"))
    if not gaps:
        data = read(archive_path, 64 * MB)
        require(digest(data) == inputs["evidenceSha256"], "Independent archive changed")
        result["otherFindings"] = compare(inputs, target, data, platform)
        result["evidenceSha256"] = inputs["evidenceSha256"]
    # Reconcile GitHub last, bracketing the tree and jobs with two reads of mutable state.
    try:
        live(ci, branch, api or github)
    except INPUT_ERRORS as error:
        message = diagnostic(error, "Unable to confirm draft and CI metadata with GitHub")
        if not gaps:
            raise ValueError(message) from error
        gaps.append(message)
    return dict(result, status="hold" if gaps else "evidence-consistent", gaps=gaps)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", required=True, help="Reviewed metadata JSON path, or - for stdin")
    parser.add_argument("--sha256", required=True, help="Independent operator pin for the exact request bytes")
    parser.add_argument("--policy", type=Path, help="Reviewed proposed policy, otherwise the trusted catalogue")
    parser.add_argument("--archive", type=Path, help="Independently reviewed Platform evidence ZIP")
    parser.add_argument("--partial-build", type=Path, help="Private build directory containing CHECKSUMS and output")
    parser.add_argument("--build-sha256", help="Independent pin for partial build CHECKSUMS")
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.buffer.read(4 * MB + 1) if args.request == "-" else read(Path(args.request), 4 * MB)
        require(len(raw) <= 4 * MB, "Oversized request")
        result = review(raw, args.sha256, args.policy, args.archive,
                        build_dir=args.partial_build, build_pin=args.build_sha256)
    except INPUT_ERRORS as error:
        message = diagnostic(error, "Check draft pins, approved coverage and archive contents")
        result = dict(status="hold", gaps=[message])
    print(json.dumps(dict(result, mergeAuthorized=False, releaseAuthorized=False), sort_keys=True))
    return 0 if result["status"] == "evidence-consistent" else 1


if __name__ == "__main__":
    sys.exit(main())
