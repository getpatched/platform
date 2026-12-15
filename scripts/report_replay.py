"""Read-only replay of one Platform verification archive. No dispatch or approval."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from independent_evidence import RECORDS, require, validate_record
from recipe_handoff import github
from verification_hold import ROOT, require_fresh_attempt
from verification_status import OUTPUT, PINS, extract, reviewed_target

API = "repos/getpatched/platform/actions"
LIMIT = 128 * 1024 * 1024


def identify(number, run, artifacts, recipes):
    attempt = run["run_attempt"]
    require(type(number) is int and number > 0 and run["id"] == number
            and type(attempt) is int and attempt > 0
            and run["repository"]["full_name"] == run["head_repository"]["full_name"] == "getpatched/platform"
            and run["path"] == ".github/workflows/package-verification.yml"
            and run["event"] == "workflow_dispatch" and run["head_branch"] == "main"
            and re.fullmatch("[a-f0-9]{40}", run["head_sha"])
            and run["status"] == "completed" and run["conclusion"] == "success",
            "Expected a successful Platform verification on main")
    match = re.fullmatch(r"Verification only ([a-z0-9.+-]+) on ([a-z0-9-]+) at ([a-f0-9]{40})(?: request [0-9]+-[0-9]+)?",
                         run["display_title"])
    require(match, "Expected verification-only inputs")
    source, target, commit = match.groups()
    candidates = [r for r in recipes if r["state"] == "recipe" and (r["source"], r["target"]) == (source, target)]
    require(len(candidates) == 1 and candidates[0]["commit"] == commit, "Missing or stale catalogue recipe")
    require_fresh_attempt(source, target, commit)
    name = f"verification-{source}-{target}-{number}-{attempt}"
    matches = [a for a in artifacts if a["name"] == name]
    require(len(matches) == 1, "Expected one report archive for this attempt")
    art = matches[0]
    require(type(art["id"]) is int and art["id"] > 0 and art["expired"] is False
            and art["workflow_run"]["id"] == number and art["workflow_run"]["head_sha"] == run["head_sha"]
            and re.fullmatch("sha256:[a-f0-9]{64}", art.get("digest") or ""),
            "Invalid or expired verification archive")
    return dict(source=source, target=target, commit=commit, run=number, attempt=attempt,
                artifact=art["id"], platformCommit=run["head_sha"], conclusion="success",
                sha256=art["digest"][7:]), candidates[0]


def previous_pins(base):
    require(re.fullmatch("[a-f0-9]{40}", base), "Invalid comparison commit")
    return json.loads(subprocess.check_output(["git", "show", base + ":verification/reviews.json"], cwd=ROOT))


def changed(old, new):
    return [p["run"] for p in new if p["conclusion"] == "success" and p not in old]


def compare(row, recipe, targets, followups):
    require(targets and {c for p in recipe["patches"] for c in p["cves"]} == targets
            and set(row["checkedCves"]) == targets | followups, "Missing cumulative advisory coverage")
    require(row["level"] == "security-verified" and recipe["patches"]
            and row["patches"] == [p["sha256"] for p in recipe["patches"]]
            and all(row[k] == recipe[k] for k in ("source", "target", "commit", "baseVersion", "version")),
            "Archive differs from current candidate or ordered patch list")


def replay(number, *, reviewed=False, expected_attempt=None):
    require(type(number) is int and number > 0, "Invalid run ID")
    run = github(f"{API}/runs/{number}")
    require(expected_attempt is None or run["run_attempt"] == expected_attempt,
            "Verification attempt changed after the replay was queued")
    listing = github(f"{API}/runs/{number}/artifacts?per_page=100")
    require(listing["total_count"] == len(listing["artifacts"]), "Incomplete artifact listing")
    pin, recipe = identify(number, run, listing["artifacts"], json.loads((ROOT / "site/recipes.json").read_bytes()))
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "reports.zip"
        with path.open("xb") as out:
            subprocess.run(["gh", "api", "--hostname", "github.com", f"{API}/artifacts/{pin['artifact']}/zip"],
                           stdout=out, check=True)
        require(path.stat().st_size <= LIMIT, "Oversized verification archive")
        with zipfile.ZipFile(path) as archive:
            require(sum(item.file_size for item in archive.infolist()) <= LIMIT, "Oversized verification reports")
        row, record = extract(pin, path)
    policy = reviewed_target(pin)
    compare(row, recipe, set(policy["targetCves"]), set(policy.get("followUpAssessments", {})))
    pin.update({k: record[k] for k in ("runnerSha256", "policySha256", "scopeSha256")})
    validate_record(row, record, pin)
    if reviewed:
        require(pin in json.loads(PINS.read_bytes()) and row in json.loads(OUTPUT.read_bytes())["targets"]
                and record in json.loads(RECORDS.read_bytes())["targets"], "Review differs from archived result")
    print(f"{pin['source']}/{pin['target']} {pin['commit']} run {number} attempt {pin['attempt']} "
          f"artifact {pin['artifact']} sha256 {pin['sha256']} "
          f"{len(row['patches'])} patches, {len(row['checkedCves'])} advisory results. Replay only.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run", type=int)
    mode.add_argument("--changed", metavar="BASE_SHA")
    parser.add_argument("--attempt", type=int)
    args = parser.parse_args()
    if args.attempt is not None and args.run is None:
        parser.error("--attempt requires --run")
    if args.changed is not None:
        previous = previous_pins(args.changed)
        for run_id in changed(previous, json.loads(PINS.read_bytes())):
            replay(run_id, reviewed=True)
    else:
        replay(args.run, expected_attempt=args.attempt)
