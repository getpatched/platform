"""Resolve a public recipe CI URL into a verification-only Platform dispatch."""
import argparse
import json
from pathlib import Path
import re
import subprocess

from platform_policy import package_target_policy, target_source_branch
from installed_runtime import tooling_ref
from verification_hold import require_fresh_attempt

ROOT = Path(__file__).resolve().parents[1]
RUN_URL = re.compile(r"https://github\.com/getpatched/packaging-([a-z0-9][a-z0-9.+-]+)/actions/runs/([1-9][0-9]{0,18})"
                     r"(?:/attempts/([1-9][0-9]{0,8}))?")
PACKAGE_CI = "getpatched/actions/.github/workflows/package-ci.yml@"
# New baseline recipes only. Enrollment requires a separate target-specific review.
BASELINE_TOOLING = "20dc96a00b1464032d004d745e774549a4730728"
TOOLING = "48d581a498b3b174ac10feb9079562f602d015db"
PREVIOUS_TOOLING = "e2f2ea3c995fb909b73d7bb643177315bf058798"
DEBIAN_TOOLING = "67bb1a2e9f477b62c13b9e3fd1fc34951593c473"
PACKAGE_CI_REVISIONS = {
    ("curl", "debian-trixie-amd64"): "aa8b09d75f7f3fe58a7ee41d4ddda20fca8c29e4",
    ("expat", "debian-bookworm-amd64"): DEBIAN_TOOLING,
    ("expat", "debian-trixie-amd64"): DEBIAN_TOOLING,
    ("libxml2", "debian-trixie-amd64"): DEBIAN_TOOLING,
    ("python-msgpack", "debian-bookworm-amd64"): DEBIAN_TOOLING,
    ("python-msgpack", "debian-trixie-amd64"): DEBIAN_TOOLING,
    ("poppler", "debian-bookworm-amd64"): TOOLING,
    ("poppler", "debian-trixie-amd64"): TOOLING,
}
SHA = re.compile(r"[0-9a-f]{40}")


def github(endpoint):
    return json.loads(subprocess.check_output(["gh", "api", "--hostname", "github.com", endpoint]))


def one(records, name):
    matches = [item for item in records if item["name"] == name]
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one {name}")
    return matches[0]


def resolve(policy, url, target, api=github):
    match = RUN_URL.fullmatch(url)
    if not match:
        raise ValueError("Expected a public GetPatched package run URL")
    source, run_id, requested_attempt = match.groups()
    package_target_policy(policy, source, target)
    branch = target_source_branch(policy, target)
    repository = f"getpatched/packaging-{source}"
    endpoint = f"repos/{repository}/actions/runs/{run_id}"
    run = api(endpoint)
    attempt = run["run_attempt"]
    commit = run["head_sha"]
    if (run["id"] != int(run_id) or run["event"] != "push" or run["head_branch"] != branch
            or run["path"] != ".github/workflows/package-ci.yml"
            or run["status"] != "completed" or run["conclusion"] != "success"
            or type(attempt) is not int or attempt < 1 or not SHA.fullmatch(commit)
            or any(run[key]["full_name"] != repository or run[key]["private"] is not False
                   for key in ("repository", "head_repository"))):
        raise ValueError("Expected successful public Package CI push on the configured source branch")
    if requested_attempt and int(requested_attempt) != attempt:
        raise ValueError("Requested CI attempt is no longer current")
    tooling = tooling_ref(source, target) or PACKAGE_CI_REVISIONS.get((source, target), PREVIOUS_TOOLING)
    if not any(w.get("path") == PACKAGE_CI + tooling and w.get("sha") == tooling
               for w in run.get("referenced_workflows") or []):
        raise ValueError("Expected reviewed shared Package CI workflow revision")
    jobs = api(f"{endpoint}/attempts/{attempt}/jobs?per_page=100")["jobs"]
    build = f"Build and test ({target})"
    for name in ("Recipe validation", "Package CI", build):
        job = one(jobs, "package / " + name)
        if (job["conclusion"] != "success" or job["run_attempt"] != attempt
                or job["run_id"] != int(run_id) or job["head_sha"] != commit):
            raise ValueError(f"Wrong attempt, commit or conclusion for {name}")
        if name == build:
            for step in ("Build, test and install", f"Require upstream and installed test evidence ({tooling})",
                         "Validate required build evidence", "Upload verified build inputs"):
                if one(job["steps"], step)["conclusion"] != "success":
                    raise ValueError(f"Required step did not pass: {step}")
    artifacts = api(endpoint + "/artifacts?per_page=100")["artifacts"]
    artifact = one(artifacts, f"package-build-inputs-{target}-{attempt}")
    if (artifact["expired"] is not False or artifact["workflow_run"]["id"] != int(run_id)
            or artifact["workflow_run"]["head_sha"] != commit
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact.get("digest") or "")):
        raise ValueError("Build input artifact missing, expired or for a different commit")
    return dict(package=source, source_commit=commit, target_id=target,
                run_url=url, attempt=attempt, artifact_digest=artifact["digest"])


def dispatch_args(candidate):
    require_fresh_attempt(candidate["package"], candidate["target_id"], candidate["source_commit"])
    return ["gh", "workflow", "run", "package-verification.yml", "--repo", "getpatched/platform",
            "--ref", "main", "-f", "package=" + candidate["package"], "-f", "target_id=" + candidate["target_id"],
            "-f", "source_commit=" + candidate["source_commit"], "-f", "stage_on_success=false"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--verify", action="store_true", help="dispatch Platform verification without staging")
    args = parser.parse_args()
    candidate = resolve(json.loads((ROOT / "packages.json").read_text()), args.run_url, args.target)
    print(json.dumps(candidate, sort_keys=True), flush=True)
    if args.verify:
        subprocess.run(dispatch_args(candidate), check=True)
