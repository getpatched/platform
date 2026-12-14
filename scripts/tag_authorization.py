"""Approve just the selected package signing run or its verified remote tag.

Run from a trusted checkout of Platform main on the release operator's host.
No private key or GitHub write credential is passed into a workflow.
"""
import argparse
import hashlib
import io
import json
import re
import subprocess
import zipfile
from urllib.parse import quote

from package_requests import PLATFORM, branch
from package_tag import prepare, tag_payload
from recipe_handoff import ROOT, SHA, github
from release_merge import require

ENV = "getpatched-package-tags"
INDEX = PLATFORM + "/environments/getpatched-index-build/variables"
VARIABLE = "GETPATCHED_APPROVED_TAG_OBJECT"
OPERATOR = "marktopper"


def check_run(run, number, base, url, target, commit, phase):
    title = f"Package signing tag · {target} · {commit} · {url}"
    require(run["id"] == number and run["run_attempt"] == 1 and run["event"] == "workflow_dispatch"
            and run["head_sha"] == base and run["head_branch"] == "main" and run["display_title"] == title
            and run["repository"]["full_name"] == run["head_repository"]["full_name"] == "getpatched/platform"
            and run["path"] == ".github/workflows/package-tag.yml"
            and run["actor"]["login"] == run["triggering_actor"]["login"] == OPERATOR,
            "Unexpected signing workflow, actor, revision or release inputs")
    require((phase == "sign" and run["status"] == "waiting") or
            (phase == "record" and run["status"] == "completed" and run["conclusion"] == "success"),
            "Signing run is not in the required state")


def main_only(name, env, branches):
    require(env["name"] == name and
            env["deployment_branch_policy"] == dict(custom_branch_policies=True, protected_branches=False),
            "Environment protection changed")
    require(branches["total_count"] == 1 and
            [(r["type"], r["name"]) for r in branches["branch_policies"]] == [("branch", "main")],
            "Environment must allow only main")


def deployment(env, branches, pending):
    main_only(ENV, env, branches)
    require(env["can_admins_bypass"] is False, "Signing environment must block admin bypass")
    require(len(pending) == 1, "Expected exactly one pending signing job")
    job = pending[0]
    require(job["current_user_can_approve"] is True and job["environment"]["id"] == env["id"]
            and job["environment"]["name"] == ENV and
            [(r["type"], r["reviewer"]["login"]) for r in job["reviewers"]] == [("User", OPERATOR)],
            "Unexpected signing environment or reviewer")
    return env["id"]


def record(value, read, create):
    prior = read()
    require(prior is None or prior == value, "Another tag already holds the release slot")
    if prior is None:
        create(VARIABLE, value)  # POST only. Never replace a racing claim.
    require(read() == value, "Approval changed during readback")


def match_object(meta, raw, ref, annotated, identity):
    # The protected signer already verified the full GPG fingerprint before upload.
    timestamp = re.search(rb"\ntagger [^\n]+ ([0-9]+) \+0000\n", raw)
    require(timestamp and raw.startswith(tag_payload(meta, int(timestamp[1])) + b"-----BEGIN PGP SIGNATURE-----"),
            "Unexpected tag payload")
    oid = hashlib.sha1(f"tag {len(raw)}\0".encode()+raw).hexdigest()
    require(ref["ref"] == "refs/tags/"+meta["tag"] and ref["object"]["type"] == "tag"
            and ref["object"]["sha"] == annotated["sha"] == identity["oid"] == oid
            and annotated["tag"] == identity["name"] == meta["tag"]
            and annotated["object"]["type"] == "commit" and annotated["object"]["sha"] == meta["commit"]
            and annotated["verification"]["verified"] is True and annotated["verification"]["reason"] == "valid"
            and identity["tagger"]["user"]["login"] == OPERATOR
            and identity["tagger"]["email"] == annotated["tagger"]["email"],
            "GitHub tag, signer, target or artifact mismatch")
    return meta["repository"]+"@"+oid


def signed_artifact(path, number, base):
    listing = github(path+"/artifacts?per_page=100")
    require(listing["total_count"] == 1, "Expected one signed artifact")
    item, = listing["artifacts"]
    require(item["name"] == f"package-tag-{number}" and item["expired"] is False
            and item["workflow_run"]["id"] == number and item["workflow_run"]["head_sha"] == base
            and 0 < item["size_in_bytes"] <= 65536, "Stale or mismatched signing artifact")
    blob = subprocess.check_output(["gh", "api", "--hostname", "github.com",
                                    f"{PLATFORM}/actions/artifacts/{int(item['id'])}/zip"])
    require("sha256:"+hashlib.sha256(blob).hexdigest() == item["digest"], "Artifact digest mismatch")
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        entry, = archive.infolist()
        require(entry.filename == "release.tag" and 0 < entry.file_size <= 32768, "Unexpected artifact")
        return archive.read(entry)


def tag_value(meta, raw):
    owner, package = meta["repository"].split("/")
    repo = "repos/"+meta["repository"]
    ref = github(repo+"/git/ref/tags/"+quote(meta["tag"], safe="/"))
    oid = ref["object"]["sha"]
    require(SHA.fullmatch(oid), "Missing remote tag")
    annotated = github(repo+"/git/tags/"+oid)
    query = """query($owner:String!, $name:String!, $oid:GitObjectID!) {
      repository(owner:$owner, name:$name) { object(oid:$oid) {
        ... on Tag { oid name tagger { email user { login } } }
      } }
    }"""
    data = json.loads(subprocess.check_output([
        "gh", "api", "--hostname", "github.com", "graphql", "-f", "query="+query,
        "-f", "owner="+owner, "-f", "name="+package, "-f", "oid="+oid]))
    require(not data.get("errors"), "Failed to verify tagger")
    return match_object(meta, raw, ref, annotated, data["data"]["repository"]["object"])


def slot():
    listing = github(INDEX+"?per_page=100")
    require(len(listing["variables"]) == listing["total_count"], "Incomplete environment variable listing")
    return next((v["value"] for v in listing["variables"] if v["name"] == VARIABLE), None)


def post(path, payload):
    subprocess.run(["gh", "api", "--hostname", "github.com", "-X", "POST", path,
                    "--input", "-", "--silent"], input=json.dumps(payload).encode(), check=True)


def record_protected(value):
    path = INDEX.removesuffix("/variables")
    main_only("getpatched-index-build", github(path), github(path+"/deployment-branch-policies"))
    record(value, slot, lambda key, val: post(INDEX, dict(name=key, value=val)))


def authorize(phase, number, url, target, commit):
    require(number > 0 and github("user")["login"] == OPERATOR, "Expected delegated release operator")
    base = branch(PLATFORM, "main", github)
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() == base
            and not subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT),
            "Use a clean detached checkout of current Platform main")
    path = f"{PLATFORM}/actions/runs/{number}"
    check_run(github(path), number, base, url, target, commit, phase)
    meta = prepare(url, target, commit, existing=phase == "record")
    env_path = PLATFORM+"/environments/"+ENV
    if phase == "sign":
        require(slot() is None, "A release is already in progress")
        env_id = deployment(github(env_path), github(env_path+"/deployment-branch-policies"),
                            github(path+"/pending_deployments"))
    else:
        value = tag_value(meta, signed_artifact(path, number, base))
    require(branch(PLATFORM, "main", github) == base, "Platform moved, review again")
    check_run(github(path), number, base, url, target, commit, phase)
    if phase == "sign":
        post(path+"/pending_deployments", dict(environment_ids=[env_id], state="approved",
             comment=f"Automated under delegated release policy for {meta['repository']} {target} {commit}"))
    else:
        record_protected(value)
    print("Delegated", phase, number, meta)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["sign", "record"])
    parser.add_argument("run", type=int, help="Platform package-tag.yml run ID")
    parser.add_argument("package_run", help="Package CI URL including /attempts/N")
    parser.add_argument("target")
    parser.add_argument("commit")
    args = parser.parse_args()
    authorize(args.phase, args.run, args.package_run, args.target, args.commit)
