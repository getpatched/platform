"""Read advisory and version metadata. No package installation, builds or release access."""
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
from urllib.parse import quote, urlencode

from recipe_directory import ROOT, check_source_version
from recipe_handoff import github

UBUNTU = "https://security-metadata.canonical.com/osv/osv-all.tar.xz"
DEBIAN = "https://security-tracker.debian.org/tracker/data/json"
SOURCE = re.compile(r"[a-z0-9][a-z0-9.+-]{1,99}")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
SHA = re.compile("[0-9a-f]{40}")


def curl(url, dest, limit):
    subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
                    "--max-redirs", "3", "--max-filesize", str(limit), "--retry", "2",
                    "--max-time", "180", "--output", str(dest), url], check=True, timeout=600)
    if not 0 < dest.stat().st_size <= limit:
        raise ValueError("Invalid metadata length")


def upstream(config):
    origin = config["origin"]
    pattern = config["pattern"]
    if origin in ("https://poppler.freedesktop.org/releases.html", "https://download.osgeo.org/libtiff/"):
        with tempfile.TemporaryDirectory() as tmp:
            index = Path(tmp) / "index"
            curl(origin, index, 8_000_000)
            values = re.findall(pattern, index.read_text())
    else:
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+", origin):
            raise ValueError("Expected reviewed public tag repository")
        tags = subprocess.check_output(["git", "ls-remote", "--refs", "--tags",
                                        f"https://github.com/{origin}.git"], text=True, timeout=60)
        values = re.findall("refs/tags/" + pattern + "$", tags, re.M)
    versions = {re.sub("[^0-9]+", ".", value) for value in values}
    if not versions or any(not re.fullmatch(r"\d+(?:\.\d+){1,4}", v) for v in versions):
        raise ValueError("No matching upstream versions")
    ordered = sorted(versions, key=lambda version: tuple(map(int, version.split("."))))
    lines = {".".join(v.split(".")[:2]): v for v in ordered}
    return {"latest": ordered[-1], "series": {line: lines.get(line) for line in config["series"]}}


def archive(profile, names):
    distro, suite, arch = profile["distribution"].lower(), profile["codename"], profile["architecture"]
    image = profile["baseImage"]
    if (not re.fullmatch(r"(ubuntu|debian):[a-zA-Z0-9.-]+@sha256:[a-f0-9]{64}", image)
            or not all(SOURCE.fullmatch(s) for s in names)):
        raise ValueError("Invalid pinned archive inputs")
    output = subprocess.check_output([
        "docker", "run", "--rm", "--pull", "always", "--platform", profile["build"]["containerPlatform"],
        "--mount", "type=bind,source=/etc/ssl/certs/ca-certificates.crt,target=/tmp/ca.crt,readonly",
        "--mount", f"type=bind,source={ROOT}/scripts/maintenance-apt.sh,target=/tmp/index.sh,readonly",
        "--entrypoint", "/bin/bash", image, "/tmp/index.sh", distro, suite, arch, *sorted(names)
    ], text=True, timeout=600)
    indexes, versions = {}, {}
    for line in output.splitlines():
        kind, key, value = line.split("\t")
        if kind == "INDEX" and re.fullmatch("[0-9a-f]{64}", value):
            indexes[key] = value
        elif kind == "SOURCE" and key in names:
            if value != "missing":
                check_source_version(value)
            versions[key] = value
        else:
            raise ValueError("Unexpected archive output")
    if set(versions) != set(names) or set(indexes) != {suite, suite + "-updates", suite + "-security"}:
        raise ValueError("Incomplete signed source indexes")
    return {"indexes": indexes, "versions": versions}


def checks(row, event="push"):
    """A scheduled drift run and a push build are independent observations."""
    repo = "getpatched/packaging-" + row["source"]
    query = urlencode(dict(branch=row["branch"], head_sha=row["commit"], event=event, per_page=100))
    path = f"repos/{repo}/actions/workflows/package-ci.yml/runs?{query}"
    for run in github(path)["workflow_runs"]:
        if (run["event"] != event or run["head_sha"] != row["commit"]
                or run["head_branch"] != row["branch"] or run["head_repository"]["full_name"] != repo):
            continue
        if run["status"] == "completed":
            return {"run": int(run["id"]), "outcome": run["conclusion"]}
    return {"run": None, "outcome": "unobserved" if event == "schedule" else "unknown"}


def default_head(source, branch):
    sha = github(f"repos/getpatched/packaging-{source}/commits/{quote(branch, safe='')}")["sha"]
    if not SHA.fullmatch(sha):
        raise ValueError("Invalid default branch revision")
    return sha


def ubuntu_records(path, names):
    records = defaultdict(list)
    with tarfile.open(path, "r|xz") as stream:
        for entry in stream:
            if not entry.isfile() or not re.fullmatch(r"osv/cve/\d{4}/UBUNTU-CVE-\d{4}-\d+\.json", entry.name):
                continue
            if entry.size > 16 * 1024**2:
                raise ValueError("Oversized OSV record")
            raw = stream.extractfile(entry).read()
            if not any(name.encode() in raw for name in names):
                continue
            obj = json.loads(raw)
            cve = obj["id"].removeprefix("UBUNTU-")
            if obj.get("withdrawn") or not CVE.fullmatch(cve) or not entry.name.endswith("/UBUNTU-" + cve + ".json"):
                continue
            for affected in obj.get("affected", []):
                package = affected["package"]
                name, ecosystem = package["name"], package["ecosystem"]
                if name not in names or not re.fullmatch(r"Ubuntu:(Pro:)?\d\d\.\d\d:LTS", ecosystem):
                    continue
                fixes = [event["fixed"] for group in affected.get("ranges", []) if group["type"] == "ECOSYSTEM"
                         for event in group["events"] if "fixed" in event]
                records[name, ecosystem].append((cve, set(affected.get("versions", [])), fixes))
    if not records:
        raise ValueError("Empty Canonical OSV input")
    return records


def advisories(distro, names):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "feed"
        curl(UBUNTU if distro == "Ubuntu" else DEBIAN, path, 256 * 1024**2)
        with path.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        if distro == "Ubuntu":
            return digest, ubuntu_records(path, names)
        data = json.loads(path.read_bytes())
        return digest, {n: data[n] for n in names if n in data}
