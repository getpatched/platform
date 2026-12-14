"""Prepare and validate a release-only Platform PR. No signing or dispatch here."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
from urllib.parse import quote

from platform_policy import package_target_policy
from recipe_handoff import github, SHA
from verification_hold import ROOT, require_fresh_attempt
from verification_status import OUTPUT, validate
from assessment import review

PLATFORM = "repos/getpatched/platform"
POLICY_FILE = ROOT / "packages.json"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def readiness(policy, proof, *, today=None):
    source, target, commit = (proof[k] for k in ("package", "target_id", "source_commit"))
    require_fresh_attempt(source, target, commit)
    config = package_target_policy(policy, source, target)
    require(config["candidateStatus"] == "development-verified-production-release-pending"
            and policy["targets"][target]["repository"]["enabled"] is True, "Publication disabled")
    snapshot = json.loads(OUTPUT.read_text())
    validate(snapshot, policy=policy)
    rows = [r for r in snapshot["targets"] if (r["source"], r["target"], r["commit"]) == (source, target, commit)]
    require(len(rows) == 1 and rows[0]["level"] == "security-verified"
            and rows[0]["version"] == config["packageVersion"], "Missing exact independent verification")
    raw_policy = POLICY_FILE.read_bytes()
    require(json.loads(raw_policy) == policy, "Release policy differs from checkout")
    assessment = review(rows[0], policy, today=today)
    return dict(schemaVersion=1, proof=proof, version=config["packageVersion"], access=config["releaseAccess"],
                assessmentSha256=hashlib.sha256(encode(assessment)).hexdigest(),
                verificationRun=rows[0]["run"], verificationSha256=rows[0]["sha256"],
                policySha256=hashlib.sha256(raw_policy).hexdigest())


def path_for(proof):
    source, target, commit = (proof[k] for k in ("package", "target_id", "source_commit"))
    require(re.fullmatch(r"[a-z0-9][a-z0-9.+-]+", source) and re.fullmatch(r"[a-z0-9-]+", target)
            and SHA.fullmatch(commit), "Invalid release coordinates")
    return f"promotions/{source}/{target}/{commit}.json"


def check_change(changes):
    if not any(path == "promotions" or path.startswith("promotions/") for _, path in changes):
        return None
    require(len(changes) == 1 and changes[0][0] == "A", "A release PR adds exactly one new promotion")
    return changes[0][1]


def require_unpublished(doc, api):
    """Include immutable versions published before Platform tracked promotions."""
    proof = doc["proof"]
    repo = "repos/getpatched/packaging-" + proof["package"]
    suffix = proof["target_id"] + "/" + doc["version"]
    reserved = {"getpatched/" + suffix, "getpatched-source/" + suffix}
    for page in range(1, 101):
        releases = api(f"{repo}/releases?per_page=100&page={page}")
        require(isinstance(releases, list), "Missing release inventory")
        require(not any(r["tag_name"] in reserved for r in releases), "Release version already reserved on GitHub")
        if len(releases) < 100:
            return
    raise ValueError("Incomplete release inventory")


def unique_version(doc):
    proposed = ROOT / path_for(doc["proof"])
    for existing in proposed.parent.glob("*.json"):
        if existing != proposed:
            require(json.loads(existing.read_bytes())["version"] != doc["version"],
                    "Another promotion already reserved this version")


def check_receipt(policy, raw, path, api, *, base=None, proof=None, today=None):
    require(len(raw) <= 16384, "Oversized release record")
    doc = json.loads(raw)
    number, attempt, revision = doc["run"], doc["attempt"], doc["base"]
    require(type(number) is int and number > 0 and type(attempt) is int and attempt > 0
            and SHA.fullmatch(revision) and (base is None or base == revision),
            "Stale or invalid preflight")
    if proof is not None:
        require(encode(proof) == encode(doc["proof"]), "Current release proof changed")
    current = today if today is not None else datetime.now(timezone.utc).date()
    expected = dict(readiness(policy, doc["proof"], today=current), run=number, attempt=attempt, base=revision)
    require(path == path_for(doc["proof"]) and encode(expected) == raw, "Release record differs from review")
    unique_version(doc)
    endpoint = f"{PLATFORM}/actions/runs/{number}"
    run = api(endpoint)
    require(run["id"] == number and run["run_attempt"] == attempt and run["head_sha"] == revision
            and run["event"] == "workflow_dispatch" and run["head_branch"] == "main"
            and run["repository"]["full_name"] == run["head_repository"]["full_name"] == "getpatched/platform"
            and run["path"] == ".github/workflows/prepare-release.yml"
            and run["status"] == "completed" and run["conclusion"] == "success", "Untrusted release preflight")
    name = "release-ready-" + hashlib.sha256(raw).hexdigest()
    artifacts = api(endpoint + "/artifacts?per_page=100")["artifacts"]
    matches = [a for a in artifacts if a["name"] == name]
    require(len(matches) == 1 and matches[0]["expired"] is False
            and matches[0]["workflow_run"]["id"] == number and matches[0]["workflow_run"]["head_sha"] == revision,
            "Missing exact preflight artifact")
    return doc


def merged_pr(path, raw, base, api):
    history = api(f"{PLATFORM}/commits?sha=main&path={quote(path, safe='')}&per_page=2")
    require(len(history) == 1, "Release record must be append-only")
    sha = history[0]["sha"]
    change = api(f"{PLATFORM}/commits/{sha}")
    require(change["sha"] == sha and change["parents"][0]["sha"] == base and len(change["files"]) == 1,
            "Release must be the only change on the approved base")
    entry = change["files"][0]
    blob = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
    require(entry["filename"] == path and entry["status"] == "added" and entry["sha"] == blob,
            "Merged release file differs from approval")
    pulls = api(f"{PLATFORM}/commits/{sha}/pulls")
    require(len([pr for pr in pulls if pr["merged_at"] and pr["merge_commit_sha"] == sha
                 and pr["base"]["ref"] == "main" and pr["base"]["repo"]["full_name"] == "getpatched/platform"]) == 1,
            "Expected one merged Platform release PR")


def require_deployed(doc):
    from maintenance_feeds import curl
    from vex import check_deployed
    check_deployed(doc["verificationRun"], curl)


def require_promotion(policy, proof, api):
    path = path_for(proof)
    require((ROOT / path).is_file(), "Missing merged release PR")
    raw = (ROOT / path).read_bytes()
    record = check_receipt(policy, raw, path, api, proof=proof)
    verification_run(record, api)
    merged_pr(path, raw, record["base"], api)
    require_deployed(record)
    return hashlib.sha256(raw).hexdigest()


def prepare_record(policy, proof, base, run, attempt, seen):
    record = readiness(policy, proof)
    unique_version(record)
    title = "Verify {package} on {target_id} at {source_commit}".format(**proof)
    require(title not in seen and not (ROOT / path_for(proof)).exists(),
            "Release already prepared or dispatched. Inspect the original run.")
    return dict(record, run=run, attempt=attempt, base=base)


def verification_run(doc, api):
    proof = doc["proof"]
    number = doc["verificationRun"]
    pins = json.loads((ROOT / "verification/reviews.json").read_text())
    pin, = [p for p in pins if p["run"] == number]
    run = api(f"{PLATFORM}/actions/runs/{number}")
    expected = "Verification only {package} on {target_id} at {source_commit}".format(**proof)
    require(run["id"] == number and run["head_sha"] == pin["platformCommit"]
            and run["run_attempt"] == pin["attempt"] and run["event"] == "workflow_dispatch"
            and run["head_branch"] == "main" and run["path"] == ".github/workflows/package-verification.yml"
            and run["repository"]["full_name"] == run["head_repository"]["full_name"] == "getpatched/platform"
            and run["status"] == "completed" and run["conclusion"] == "success"
            and re.fullmatch(re.escape(expected) + r"( request [0-9]+-[0-9]+)?", run["display_title"]),
            "Verification run no longer matches review")
    artifact = api(f"{PLATFORM}/actions/artifacts/{pin['artifact']}")
    name = f"verification-{pin['source']}-{pin['target']}-{number}-{pin['attempt']}"
    require(artifact["id"] == pin["artifact"] and artifact["expired"] is False
            and artifact["name"] == name and artifact["digest"] == "sha256:" + doc["verificationSha256"]
            and artifact["workflow_run"]["id"] == number and artifact["workflow_run"]["head_sha"] == pin["platformCommit"],
            "Missing exact verification artifact")


def outcome_path(path, root):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return root / "evidence/release-outcomes" / (digest + ".json")


def has_reviewed_outcome(path, root):
    """A retained operator decision retires monitoring only for superseded policy."""
    outcome = outcome_path(path, root)
    if not outcome.is_file():
        return False
    data = json.loads(outcome.read_bytes())
    kind = {"published": "actions/runs", "withdrawn": "pull"}.get(data["decision"])
    require(not outcome.is_symlink() and data["promotionSha256"] == outcome.stem and kind
            and re.fullmatch(r"https://github\.com/getpatched/platform/" + kind + "/[1-9][0-9]*", data["evidence"])
            and isinstance(data["reason"], str) and data["reason"].strip(), "Invalid release outcome")
    return True


def check_policy_transition(policy, base):
    for path in (ROOT / "promotions").glob("*/*/*.json"):
        doc = json.loads(path.read_bytes())
        source, target = doc["proof"]["package"], doc["proof"]["target_id"]
        config = policy["packages"].get(source, {}).get("targets", {}).get(target, {})
        enabled = policy["targets"].get(target, {}).get("repository", {}).get("enabled")
        if enabled is not True or config.get("packageVersion") != doc["version"]:
            require(has_reviewed_outcome(path, ROOT), "Resolve the previous promotion before replacing policy")
            outcome = outcome_path(path, ROOT)
            original = subprocess.check_output(["git", "show", f"{base}:{outcome.relative_to(ROOT)}"], cwd=ROOT)
            require(original == outcome.read_bytes(), "Review release outcomes before changing policy")


def current_promotions(checks, root):
    observed = {(c["source"], c["target"], c["version"]): c["listed"] for c in checks}
    seen = set()
    for path in (root / "promotions").glob("*/*/*.json"):
        doc = json.loads(path.read_bytes())
        proof = doc["proof"]
        require(path == root / path_for(proof), "Mismatched promotion record")
        key = proof["package"], proof["target_id"]
        if (*key, doc["version"]) in observed:
            require(key not in seen, "Ambiguous promotions for the same public version")
            seen.add(key)
            yield doc, observed[(*key, doc["version"])]
        elif not has_reviewed_outcome(path, root):
            yield doc, False


def public_clients(checks, root=ROOT):
    """Only public binary and source listings qualify, including after a sponsor window."""
    clients = []
    for doc, listed in current_promotions(checks, root):
        if listed is True:
            proof = doc["proof"]
            clients.append(dict(source=proof["package"], target=proof["target_id"], commit=proof["source_commit"],
                                policy=doc["policySha256"],
                                promotion=doc["access"]["policy"] == "sponsor-first"))
    return sorted(clients, key=lambda c: (c["source"], c["target"]))


def pending_promotions(checks, root=ROOT):
    return sorted(path_for(doc["proof"]) for doc, listed in current_promotions(checks, root) if listed is not True)


def availability_status(doc, merged, now, deadline):
    """Alert thresholds only. Neither deadline grants release eligibility."""
    from datetime import timedelta
    if doc["access"]["policy"] == "sponsor-first":
        if deadline:
            return now >= deadline + timedelta(hours=4), f"Public listing pending. Recorded deadline {deadline}"
        return now >= merged + timedelta(hours=8), "No healthy early observation or public listing"
    return now >= merged + timedelta(hours=8), "Public listing pending"


def monitor():
    from datetime import datetime, timezone
    from sponsor_receipt import read_window, timestamp, MissingWindow
    failures = []
    now = datetime.now(timezone.utc)
    for path in json.loads(os.environ["PENDING"]):
        require(re.fullmatch(r"promotions/[a-z0-9][a-z0-9.+-]+/[a-z0-9-]+/[a-f0-9]{40}\.json", path),
                "Unexpected pending path")
        doc = json.loads((ROOT / path).read_bytes())
        require(path_for(doc["proof"]) == path, "Unexpected promotion")
        entry, = github(f"{PLATFORM}/commits?sha=main&path={quote(path, safe='')}&per_page=2")
        merged = timestamp(entry["commit"]["committer"]["date"])
        deadline = None
        if doc["access"]["policy"] == "sponsor-first":
            try:
                deadline = timestamp(read_window(doc)["publicAfter"])
            except MissingWindow:
                pass
        overdue, message = availability_status(doc, merged, now, deadline)
        print(f"::{'error' if overdue else 'notice'}::{path} merged {merged}. {message}")
        if overdue:
            failures.append(path)
    require(not failures, f"Inspect release, staging and snapshot runs for {failures}")


def vendor_check(policy, proof, output, audit):
    rows = audit["configured_rows"](policy, proof["target_id"], proof["package"])
    digest = hashlib.sha256((ROOT / "packages.json").read_bytes()).hexdigest()
    require(audit["audit_target"](policy, proof["target_id"], output, digest, rows),
            "Not all binaries are newer than their public vendor counterparts")
    return rows


def prepare(policy):
    from datetime import datetime, timezone
    from package_requests import branch, history, release_proof
    source, target, commit = (os.environ[k] for k in ("SOURCE", "TARGET", "COMMIT"))
    path = path_for(dict(package=source, target_id=target, source_commit=commit))
    require_fresh_attempt(source, target, commit)
    base = os.environ["GITHUB_SHA"]
    require(branch(PLATFORM, "main", github) == base, "Preflight requires current protected main")
    proof = release_proof(policy, source, target, commit, prepare=True)
    doc = prepare_record(policy, proof, base, int(os.environ["GITHUB_RUN_ID"]),
                         int(os.environ["GITHUB_RUN_ATTEMPT"]), history(datetime.now(timezone.utc), github))
    require_unpublished(doc, github)
    verification_run(doc, github)
    subprocess.run(["python3", "-B", "scripts/assessment.py", "replay",
                    "--run", str(doc["verificationRun"])], check=True)
    require_deployed(doc)
    vendor_check(policy, proof, Path(os.environ["RUNNER_TEMP"]) / "vendor",
                 runpy.run_path(str(ROOT / "scripts/check-vendor-apt-versions.py")))
    raw = encode(doc)
    output = Path(os.environ["RUNNER_TEMP"]) / "ready" / path
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as file:
        file.write(raw)
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("digest=" + hashlib.sha256(raw).hexdigest(), file=out)
    print("Preflight only. Submit the unmodified artifact as a single-file Platform PR:", path)


def check_pr(policy):
    from datetime import datetime, timezone
    from package_requests import branch, read_json, MAX_AGE, history
    from recipe_handoff import resolve, RUN_URL
    base = os.environ["BASE_SHA"]
    require(SHA.fullmatch(base), "Missing PR base")
    changes = subprocess.check_output(["git", "diff", "--no-renames", "--name-status", "-z", base, "HEAD"],
                                      cwd=ROOT).decode().split("\0")[:-1]
    files = list(zip(changes[::2], changes[1::2], strict=True))
    path = check_change(files)
    if any(name == "packages.json" for _, name in files):
        check_policy_transition(policy, base)
    if path is None:
        return
    require(os.environ["BASE_REF"] == "main", "Promotions require a main PR")
    file = ROOT / path
    require(file.is_file() and not file.is_symlink() and file.stat().st_size <= 16384, "Invalid release file")
    doc = check_receipt(policy, file.read_bytes(), path, github, base=base)
    require_deployed(doc)
    require_unpublished(doc, github)
    verification_run(doc, github)
    proof = doc["proof"]
    target, source = proof["target_id"], proof["package"]
    repo = "repos/getpatched/packaging-" + source
    default = github(repo)["default_branch"]
    tip = branch(repo, default, github)
    request = read_json(repo, tip, f"requests/{target}.json", github)
    require(request == dict(operation="release", commit=proof["source_commit"], version=doc["version"],
                            run=proof["run_url"]), "Package release request changed")
    from platform_policy import target_source_branch
    require(branch(repo, target_source_branch(policy, target), github) == proof["sourceTip"],
            "Maintained recipe changed after approval")
    tag = quote(f"getpatched/{target}/{doc['version']}", safe="/")
    ref = github(f"{repo}/git/ref/tags/{tag}")["object"]
    require(ref["type"] == "tag" and ref["sha"] == proof["tag"], "Approved tag changed")
    current = resolve(policy, proof["run_url"], target)
    run_id = RUN_URL.fullmatch(proof["run_url"])[2]
    created = datetime.fromisoformat(github(f"{repo}/actions/runs/{run_id}")["created_at"].replace("Z", "+00:00"))
    now = datetime.now(timezone.utc)
    require(now - MAX_AGE <= created <= now, "Stale package CI")
    title = "Verify {package} on {target_id} at {source_commit}".format(**proof)
    require(title not in history(now, github), "Release was already dispatched")
    require(dict(current, tag=proof["tag"], sourceTip=proof["sourceTip"]) == proof,
            "Package CI proof changed")
    print("Approved promotion matches verification and package input:", path)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("prepare", "check-pr", "monitor"))
    args = cli.parse_args()
    policy = json.loads((ROOT / "packages.json").read_text())
    if args.action == "monitor":
        monitor()
    else:
        (prepare if args.action == "prepare" else check_pr)(policy)
