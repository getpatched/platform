"""Generate a read-only website inventory from public Git trees, without running recipe code."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from debian_versions import debian_version_parts
from package_recipe import patch_applies_to_version

ROOT = Path(__file__).resolve().parents[1]
# Maintained refs can outlive a superseded recipe. Preserve its history only.
RETIRED = {("c-ares", "debian-trixie-amd64")}
# Debian shipped both fixes by +deb13u15. A newer backport must be reviewed independently.
RETIRED_VERSIONS = {
    ("imagemagick", "debian-trixie-amd64", "8:7.1.1.43+dfsg1-1+deb13u13+getpatched2"),
    ("expat", "debian-bookworm-amd64", "2.5.0-1+deb12u5+getpatched2"),
}


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def patch_summary(p, read):
    if (not re.fullmatch(r"[a-zA-Z0-9._+-]+\.patch", p["file"])
            or hashlib.sha256(read("patches/" + p["file"])).hexdigest() != p["sha256"]):
        raise ValueError(f'Invalid patch file for {p["id"]}')
    cves = p.get("cves", [])
    if (p["kind"] not in ("security", "build-compatibility") or not isinstance(cves, list)
            or (p["kind"] == "security") != bool(cves)
            or not all(isinstance(c, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", c) for c in cves)):
        raise ValueError(f'Invalid CVEs for {p["id"]}')
    return {k: p[k] for k in ("id", "file", "title", "kind", "sha256")} | {"cves": cves}


def check_source_version(base):
    epoch, upstream, revision = debian_version_parts(base)
    if (not base.isascii() or epoch > 2147483647 or not re.fullmatch(r"[0-9][0-9A-Za-z.+~:-]*", upstream)
            or not re.fullmatch(r"[0-9A-Za-z.+~]+", revision)):
        raise ValueError("Invalid source version")


def check_version(base, version):
    check_source_version(base)
    check_source_version(version)
    if (not isinstance(version, str)
            or not re.fullmatch(re.escape(base) + r"\+getpatched[1-9][0-9]*", version)):
        raise ValueError("Invalid package version or release serial")


def check_scope(entries, *, investigated=False):
    if not isinstance(entries, list):
        raise ValueError("Invalid patch scope list")
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("target"), str) or not entry["target"]:
            raise ValueError("Invalid patch scope target")
        if "sourceVersion" in entry:
            check_source_version(entry["sourceVersion"])
        elif investigated or not isinstance(entry.get("sourceVersionRange"), dict):
            raise ValueError("Missing version in patch scope")
        else:
            bounds = entry["sourceVersionRange"]
            for field in ("minimum", "maximum"):
                if field in bounds:
                    check_source_version(bounds[field])
        patch_applies_to_version(entry, entry["target"], "1")


def collect_target(source, profile, branch, commit, target, metadata, read):
    key = target["id"]
    base = target["base"]
    version = target["source"]["version"]
    check_version(version, target["packageVersion"])
    supported = target.get("supportedSourceVersions")
    selections = (target["patches"], target.get("buildPatches", []))
    if (not isinstance(supported, list) or not all(isinstance(item, str) and item for item in supported)
            or len(set(supported)) != len(supported) or version not in supported
            or any(not isinstance(items, list) or not all(isinstance(i, str) and i for i in items)
                   for items in selections)):
        raise ValueError(f"{source} {key}: invalid supported versions or patch lists")
    for item in supported:
        check_source_version(item)
    if (type(target["releaseSerial"]) is not int or target["releaseSerial"] < 1
            or any(base[k] != profile[k] for k in ("distribution", "codename", "architecture"))
            or base["release"] != profile["releaseVersion"]
            or target["packageVersion"] != f'{version}+getpatched{target["releaseSerial"]}'):
        raise ValueError(f"{source} {key}: inconsistent target")
    selected = target["patches"] + target.get("buildPatches", [])
    baseline = target.get("status") == "ci-baseline"
    if (baseline != (metadata.get("status") == "ci-baseline")
            or (baseline and (selected or metadata["patches"] or "releaseAccess" in target))
            or (not baseline and not target["patches"]) or len(set(selected)) != len(selected)):
        raise ValueError(f"{source} {key}: inconsistent patch selection")
    records = {p["id"]: p for p in metadata["patches"]}
    if len(records) != len(metadata["patches"]):
        raise ValueError("Ambiguous patch IDs")
    patches = []
    for name in selected:
        p = records[name]
        check_scope(p["appliesTo"])
        kind = "security" if name in target["patches"] else "build-compatibility"
        if p["kind"] != kind or sum(patch_applies_to_version(a, key, version) for a in p["appliesTo"]) != 1:
            raise ValueError(f"{source} {key}: invalid patch {name}")
        patches.append(patch_summary(p, read))
    retired = (source, key) in RETIRED or (source, key, target["packageVersion"]) in RETIRED_VERSIONS
    return dict(source=source, branch=branch, commit=commit, target=key,
                baseVersion=version, version=target["packageVersion"], patches=patches,
                state="retired" if retired else "baseline" if baseline else "recipe")


def inventory(repo, default, profiles, removed=()):
    source = repo.name.removeprefix("packaging-")
    branches = set(git(repo, "branch", "--format=%(refname:short)").decode().splitlines())
    targets = {}
    files = {}
    declared = set()
    for branch in sorted({default} | (branches & {p["sourceBranch"] for p in profiles.values()})):
        commit = git(repo, "rev-parse", "--verify", f"refs/heads/{branch}^{{commit}}").decode().strip()

        def read(path):
            return git(repo, "show", f"{commit}:{path}")

        manifest = json.loads(read("package-manifest.json"))
        if (manifest["schemaVersion"] != 3 or manifest["package"]["source"] != source
                or manifest["project"]["repository"] != f"getpatched/{repo.name}"
                or manifest["patchMetadata"] != "patches/metadata.json"):
            raise ValueError(f"Unexpected manifest for {source}")
        metadata = json.loads(read("patches/metadata.json"))
        if (type(metadata.get("schemaVersion")) is not int or metadata["schemaVersion"] not in (1, 2, 3)
                or not isinstance(metadata.get("patches"), list)):
            raise ValueError(f"Unexpected patch schema for {source}")
        read(".github/workflows/package-ci.yml")
        for patch in metadata["patches"]:
            summary = patch_summary(patch, read)
            scope = patch.get("appliesTo", [])
            check_scope(scope)
            check_scope(patch.get("investigatedTargets", []), investigated=True)
            investigated = [dict(target=t["target"], sourceVersion=t["sourceVersion"])
                            for t in patch.get("investigatedTargets", [])]
            files.setdefault(summary["sha256"], dict(**summary, commit=commit,
                                                      appliesTo=scope, investigated=investigated))
        for ref in manifest["targets"]:
            key = ref["id"]
            declared.add(key)
            profile = profiles[key]
            preferred = profile["sourceBranch"]
            if branch != (preferred if preferred in branches else default):
                continue
            path = f'targets/{profile["distribution"].lower()}/{profile["codename"]}-{profile["architecture"]}.json'
            target = json.loads(read(path))
            if target.get("schemaVersion") != 2 or ref["file"] != path or target["id"] != key or key in targets:
                raise ValueError(f"Ambiguous target {source} {key}")
            targets[key] = collect_target(source, profile, branch, commit, target, metadata, read)
    if not declared or any(f"{source}/{key}" not in removed for key in declared - set(targets)):
        raise ValueError(f"No targets found for {source}")
    rows = [targets[k] for k in sorted(targets)]
    selected = {patch["sha256"] for row in rows for patch in row["patches"]}
    other = [files[digest] for digest in sorted(set(files) - selected)]
    if other:
        rows.append(dict(source=source, target=None, state="unselected", patches=other))
    return rows


def unconfigured_copy(repo, default, profiles):
    """Recognize only a single-branch starter with no real recipe."""
    branches = set(git(repo, "branch", "--format=%(refname:short)").decode().splitlines())
    if default not in branches or any(p["sourceBranch"] in branches - {default} for p in profiles.values()):
        return False
    ref = f"refs/heads/{default}"
    paths = git(repo, "ls-tree", "--name-only", ref).splitlines()
    return (b"package-manifest.json" not in paths and b".getpatched-template" in paths and
            git(repo, "show", f"{ref}:.getpatched-template") == b"getpatched/packaging-template/v1\n")


def generate(directory, repositories, fetch):
    policy = json.loads((ROOT / "packages.json").read_text())
    profiles = policy["targets"]
    known = set(policy["packages"]) | {
        row["source"] for row in json.loads((ROOT / "site/recipes.json").read_text())
    }
    removed = json.loads((ROOT / "site/recipe-removals.json").read_text())
    rows = []
    for line in sorted(repositories.splitlines()):
        name, default = line.split()
        if not re.fullmatch(r"packaging-[a-z0-9][a-z0-9.+-]+", name):
            raise ValueError("Unexpected repository name")
        if name == "packaging-template":
            continue
        repo = directory / name
        if fetch:
            subprocess.run(["git", "init", "-q", "--bare", str(repo)], check=True)
            refs = {default} | {p["sourceBranch"] for p in profiles.values()}
            remote = f"https://github.com/getpatched/{name}.git"
            available = git(repo, "ls-remote", "--heads", remote).decode().splitlines()
            specs = [f"{ref}:{ref}" for _, ref in (line.split() for line in available)
                     if ref.removeprefix("refs/heads/") in refs]
            git(repo, "fetch", "-q", "--depth=1", "--no-tags", remote, *specs)
        if name.removeprefix("packaging-") not in known and unconfigured_copy(repo, default, profiles):
            continue
        rows.extend(inventory(repo, default, profiles, removed))
    if not rows:
        raise ValueError("Empty public inventory")
    return json.dumps(rows, indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail on drift without writing")
    args = parser.parse_args()
    repos = subprocess.check_output([
        "gh", "api", "--paginate", "orgs/getpatched/repos?type=public&per_page=100",
        "--jq", '.[] | select(.name | startswith("packaging-")) | [.name,.default_branch] | @tsv',
    ], text=True)
    with tempfile.TemporaryDirectory() as tmp:
        result = generate(Path(tmp), repos, True)
    output = ROOT / "site/recipes.json"
    if args.check:
        if result != output.read_text():
            raise SystemExit("Public recipes changed. Regenerate and review site/recipes.json.")
    else:
        output.write_text(result)
