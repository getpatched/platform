"""Reconcile package-owned requests from protected public default branches."""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import json
import os
import re
import subprocess
from urllib.parse import quote

from platform_policy import package_target_policy, target_source_branch
from recipe_handoff import ROOT, RUN_URL, SHA, dispatch_args, github, resolve
from release_merge import path_for, require_promotion

PLATFORM = "repos/getpatched/platform"
MAX_AGE = timedelta(days=14)


def branch(repo, name, api):
    ref = api(f"{repo}/branches/{quote(name, safe='')}")
    if ref["name"] != name or ref["protected"] is not True or not SHA.fullmatch(ref["commit"]["sha"]):
        raise ValueError("expected protected package branch")
    return ref["commit"]["sha"]


def entries(repo, sha, api):
    tree = api(f"{repo}/git/trees/{sha}")
    if tree["truncated"]:
        raise ValueError("truncated Git tree")
    return tree["tree"]


def unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("ambiguous duplicate JSON keys")
    return result


def read_json(repo, commit, path, api):
    data = api(f"{repo}/contents/{path}?ref={commit}")
    if data["type"] != "file" or data["encoding"] != "base64" or data["size"] > 65536 or data["path"] != path:
        raise ValueError("expected a bounded JSON file")
    record = json.loads(base64.b64decode(data["content"]), object_pairs_hook=unique_object)
    if not isinstance(record, dict):
        raise ValueError("expected a JSON object")
    return record


def history(now, api, *, original=None):
    # Cover the full acceptance window, including a day of clock skew.
    since = (now - MAX_AGE - timedelta(days=1)).date().isoformat()
    window = "%3E%3D" + since
    if original is not None:
        window = f"{original.date()}..{(original + MAX_AGE + timedelta(days=1)).date()}"
    query = f"branch=main&event=workflow_dispatch&created={window}&per_page=100"
    seen = set()
    ids = set()
    total = None
    for page in range(1, 11):
        data = api(f"{PLATFORM}/actions/workflows/package-verification.yml/runs?{query}&page={page}")
        if total is None:
            total = data["total_count"]
        runs = data["workflow_runs"]
        if (type(total) is not int or total < 0 or total > 1000 or total != data["total_count"]
                or len(runs) != min(100, total - len(ids))):
            raise ValueError("incomplete dispatch history")
        for run in runs:
            if type(run["id"]) is not int or run["id"] in ids:
                raise ValueError("ambiguous dispatch history")
            ids.add(run["id"])
            seen.add(run["display_title"])
        if len(ids) == total:
            return seen
    raise ValueError("incomplete dispatch history")


def release_tag(repo, target, request, config, api):
    if (config["candidateStatus"] != "development-verified-production-release-pending"
            or os.environ.get("REPOSITORY_ENABLED") != "true"):
        raise ValueError("production release gate is closed")
    tag = f"getpatched/{target}/{request['version']}"
    ref = api(f"{repo}/git/ref/tags/{quote(tag, safe='/')}")
    sha = ref["object"]["sha"]
    if (ref["ref"] != "refs/tags/" + tag or ref["object"]["type"] != "tag"
            or not SHA.fullmatch(sha) or f"{repo[6:]}@{sha}" != os.environ.get("APPROVED_TAG_OBJECT")):
        raise ValueError("exact signed tag object requires explicit Platform approval")
    annotated = api(f"{repo}/git/tags/{sha}")
    if (annotated["sha"] != sha or annotated["tag"] != tag or annotated["object"]["type"] != "commit"
            or annotated["object"]["sha"] != request["commit"] or annotated["verification"]["verified"] is not True
            or annotated["verification"]["reason"] != "valid"):
        raise ValueError("release tag is not verified for this request")
    return sha


def current_source(repo, default, source_branch, tip, commit, api):
    current = branch(repo, source_branch, api)
    if current == commit:
        return current
    if default == source_branch and current == tip:
        # A request on the source branch must itself create a new commit. Compare
        # complete top-level tree entries rather than a paginated changed-file list.
        comparison = api(f"{repo}/compare/{commit}...{tip}?per_page=1")

        def inputs(sha):
            return [(f["path"], f["mode"], f["sha"]) for f in entries(repo, sha, api) if f["path"] != "requests"]

        if (comparison["status"] == "ahead" and comparison["merge_base_commit"]["sha"] == commit
                and inputs(commit) == inputs(tip)):
            return current
    raise ValueError("requested revision is not the maintained branch tip")


def process(policy, source, target, request, default, tip, now, seen, dispatch, api=github,
            *, recheck=False, prepare=False):
    if prepare and not recheck:
        raise ValueError("preparation is read-only")
    if recheck and dispatch:
        raise ValueError("release recheck cannot dispatch")
    config = package_target_policy(policy, source, target)
    repo = f"repos/getpatched/packaging-{source}"
    profile = policy["targets"][target]
    if (set(request) != {"operation", "version", "commit", "run"}
            or request["operation"] not in ("verify", "release") or not SHA.fullmatch(request["commit"])
            or request["version"] != config["packageVersion"]):
        raise ValueError("incorrect request or policy version")
    match = RUN_URL.fullmatch(request["run"])
    if not match or match[1] != source or not match[3]:
        raise ValueError("pin a CI run and attempt from this repository")
    release = request["operation"] == "release"
    title = ("Verify" if release else "Verification only") + f" {source} on {target} at {request['commit']}"
    request_id = match[2] + "-" + match[3]
    if not release:
        title += " request " + request_id
    if title in seen:
        print(source, target, "already dispatched", request_id, flush=True)
        return
    run_path = f"{repo}/actions/runs/{match[2]}"
    created = datetime.fromisoformat(api(run_path)["created_at"].replace("Z", "+00:00"))
    if now - created > MAX_AGE:
        if release:
            if not recheck and title in history(now, api, original=created):
                print(source, target, "previously dispatched. Retire the package request.", flush=True)
                return
            raise ValueError("Undispatched release request expired. Review fresh package CI.")
        print(source, target, "expired request", request_id, flush=True)
        return
    if now < created:
        raise ValueError("unexpected future run")
    source_tip = current_source(repo, default, target_source_branch(policy, target), tip, request["commit"], api)
    path = f"targets/{profile['distribution'].lower()}/{profile['codename']}-{profile['architecture']}.json"
    manifest = read_json(repo, request["commit"], "package-manifest.json", api)
    if (manifest["schemaVersion"] != 3 or manifest["package"]["source"] != source
            or manifest["project"]["repository"] != repo[6:] or not isinstance(manifest["targets"], list)
            or [item["file"] for item in manifest["targets"] if item["id"] == target] != [path]):
        raise ValueError("package manifest does not select this target exactly once")
    recipe = read_json(repo, request["commit"], path, api)
    if (recipe["schemaVersion"] != 2 or recipe["id"] != target
            or not isinstance(recipe["status"], str) or not recipe["status"] or recipe["status"] == "ci-baseline"
            or recipe["packageVersion"] != request["version"] or recipe["binaryPackages"] != config["binaryPackages"]
            or recipe["source"]["version"] != config["baselineVersion"] or recipe["releaseSerial"] != config["releaseSerial"]
            or not isinstance(recipe["patches"], list) or not recipe["patches"]
            or recipe["releaseAccess"] != config["releaseAccess"]):
        raise ValueError("recipe version, patches or release policy mismatch")
    candidate = resolve(policy, request["run"], target, api)
    if candidate["source_commit"] != request["commit"]:
        raise ValueError("CI did not test the requested commit")
    run = api(run_path)
    if run["run_attempt"] != candidate["attempt"] or run["conclusion"] != "success":
        raise ValueError("CI changed during reconciliation")
    args = dispatch_args(candidate)
    env = os.environ.copy()
    token = env.pop("RELEASE_DISPATCH_TOKEN", "")
    if release:
        if profile["repository"]["enabled"] is not True:
            raise ValueError("target publication is disabled")
        tag = release_tag(repo, target, request, config, api)
        proof = dict(candidate, tag=tag, sourceTip=source_tip)
        if prepare:
            return proof
        if not recheck and not token:
            raise ValueError("missing dedicated Platform release dispatch credential")
        proof["promotion"] = require_promotion(policy, proof, api)
        if recheck:
            return proof
        env["GH_TOKEN"] = token
        args[-1] = "stage_on_success=true"
    else:
        args.extend(["-f", "request_id=" + request_id])
    print("Validated", json.dumps(candidate), request["operation"], flush=True)
    if dispatch:
        if (branch(repo, default, api) != tip or branch(repo, target_source_branch(policy, target), api) != source_tip
                or branch(PLATFORM, "main", api) != os.environ["GITHUB_SHA"]):
            raise ValueError("branch changed before dispatch")
        subprocess.run(args, env=env, check=True)
        seen.add(title)


def release_proof(policy, source, target, commit, api=github, *, prepare=False):
    """Revalidate the public request and exact tested inputs without a dispatch token."""
    package_target_policy(policy, source, target)
    repo = f"repos/getpatched/packaging-{source}"
    meta = api(repo)
    if meta["private"] is not False or meta["full_name"] != repo[6:] or meta["archived"]:
        raise ValueError("expected maintained public package")
    default = meta["default_branch"]
    tip = branch(repo, default, api)
    folder, = [f for f in entries(repo, tip, api) if f["path"] == "requests" and f["type"] == "tree"]
    filename = target + ".json"
    record, = [f for f in entries(repo, folder["sha"], api) if f["path"] == filename]
    if record["mode"] != "100644":
        raise ValueError("expected a regular release request")
    request = read_json(repo, tip, "requests/" + filename, api)
    if request["operation"] != "release" or request["commit"] != commit:
        raise ValueError("no release request for this exact revision")
    proof = process(policy, source, target, request, default, tip, datetime.now(timezone.utc), set(),
                    False, api, recheck=True, prepare=prepare)
    if not proof or branch(repo, default, api) != tip or branch(
            repo, target_source_branch(policy, target), api) != proof["sourceTip"]:
        raise ValueError("expired release evidence or branch changed during verification")
    return proof


def merged_path(api):
    sha = os.environ["GITHUB_SHA"]
    if (os.environ["GITHUB_EVENT_NAME"] != "push" or os.environ["GITHUB_REF"] != "refs/heads/main"
            or not SHA.fullmatch(sha)):
        raise ValueError("Expected a main push")
    entry, = api(f"{PLATFORM}/commits/{sha}")["files"]
    if entry["status"] != "added" or not entry["filename"].startswith("promotions/"):
        raise ValueError("Expected a new release record")
    return entry["filename"]


def reconcile(policy, dispatch=False, api=github, *, merged_only=False):
    selected = merged_path(api) if merged_only else None
    matched = False
    now = datetime.now(timezone.utc)
    seen = history(now, api)
    failures = []
    for source in sorted(policy["packages"]):
        if selected and not selected.startswith(f"promotions/{source}/"):
            continue
        try:
            repo = f"repos/getpatched/packaging-{source}"
            meta = api(repo)
            if meta["private"] is not False or meta["full_name"] != repo[6:] or meta["archived"]:
                raise ValueError("expected maintained public package")
            default = meta["default_branch"]
            tip = branch(repo, default, api)
            folder = next((f for f in entries(repo, tip, api) if f["path"] == "requests"), None)
            if not folder:
                continue
            if folder["type"] != "tree":
                raise ValueError("expected requests directory")
            files = entries(repo, folder["sha"], api)
            targets = policy["packages"][source]["targets"]
            by_name = {item["path"]: item for item in files}
            expected = {target + ".json" for target in targets}
            if by_name.keys() - expected:
                failures.append((source, "unexpected files in requests directory"))
            for target in sorted(targets):
                if selected and not selected.startswith(f"promotions/{source}/{target}/"):
                    continue
                file = by_name.get(target + ".json")
                if not file:
                    continue
                try:
                    if file["mode"] != "100644":
                        raise ValueError("expected a regular target request")
                    request = read_json(repo, tip, "requests/" + file["path"], api)
                    if selected and request["operation"] != "release":
                        raise ValueError("Expected an active release request")
                    if request["operation"] == "release":
                        path = path_for(dict(package=source, target_id=target, source_commit=request["commit"]))
                        if selected and selected != path:
                            raise ValueError("Release request changed after merge")
                        if not (ROOT / path).is_file():
                            print(source, target, "awaiting final release PR", flush=True)
                            continue
                        matched = True
                    process(policy, source, target, request, default, tip, now, seen, dispatch, api)
                except (KeyError, TypeError, ValueError, RecursionError, subprocess.CalledProcessError) as error:
                    failures.append((source, target, str(error)))
        except (KeyError, TypeError, ValueError, RecursionError, subprocess.CalledProcessError) as error:
            failures.append((source, str(error)))
    if selected and not matched:
        failures.append((selected, "no matching package release request"))
    if failures:
        raise SystemExit("Package request errors: " + json.dumps(failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dispatch", action="store_true")
    parser.add_argument("--merged-only", action="store_true")
    options = parser.parse_args()
    reconcile(json.loads((ROOT / "packages.json").read_text()), options.dispatch, merged_only=options.merged_only)
