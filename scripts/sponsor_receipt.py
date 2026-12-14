"""Preserve only public hashes and timing for later sponsor promotion checks."""
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.request import urlopen
import zipfile

from refresh_catalogue import load
from release_merge import PLATFORM, ROOT, encode, github, path_for, require

snapshot = load("build-apt-snapshot")


class MissingWindow(ValueError):
    """No early observation available for this promotion."""


def timestamp(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.utcoffset() == timedelta(0), "Expected UTC sponsor time")
    return parsed


def identity(doc):
    proof = doc["proof"]
    return dict(source=proof["package"], target=proof["target_id"], commit=proof["source_commit"],
                sourceVersion=doc["version"], promotion=hashlib.sha256(encode(doc)).hexdigest())


def validate_window(doc, report):
    require(all(report.get(k) == v for k, v in identity(doc).items()), "Sponsor identity mismatch")
    start, end = timestamp(report["sponsorPublishedAt"]), timestamp(report["publicAfter"])
    require(doc["access"]["policy"] == "sponsor-first" and doc["access"]["sponsorDelayHours"] == 168
            and end - start == timedelta(hours=168) and start <= timestamp(report["observed"]) < end,
            "Invalid sponsor window")
    for field in ("privateBinaryExpectedHashes", "verifiedSourceHashes"):
        require(report[field] and all(re.fullmatch("[a-f0-9]{64}", digest) for digest in report[field].values()),
                "Missing sponsor asset hashes")
    return report


def capture(doc, inventory, observations, now):
    key = identity(doc)
    _, suite, arch = key["target"].split("-")
    active = snapshot.healthy_snapshot_release_ids(inventory["active_snapshot"], "early", suite, arch)
    matches = [r for r in inventory["releases"] if r["state"] == "sponsor-period"
               and r["repository"] == "getpatched/packaging-" + key["source"]
               and r["tag"] == f"getpatched/{key['target']}/{key['sourceVersion']}"
               and r["source_commit"] == key["commit"]]
    if not active or not matches:
        return None
    record, = matches
    snapshot.validate_release(record, suite, arch)
    if record["id"] not in active or not record.get("public_after"):
        return None
    # The Worker exposes 'until' only after checking BOTH stored timestamps,
    # healthy early availability and a completed 168-hour clock registration.
    until = record["public_after"]
    public = [r for r in observations if r["channel"] == "early"
              and all(r[k] == key[k] for k in ("commit", "source", "target"))
              and r["version"] == key["sourceVersion"] and r["until"] == until]
    if len(public) != 1 or timestamp(until) <= now:
        return None
    return validate_window(doc, dict(key, observed=now.isoformat(), publicAfter=until,
        sponsorPublishedAt=(timestamp(until) - timedelta(hours=168)).isoformat(),
        privateBinaryExpectedHashes={a["name"]: a["sha256"] for a in record["required_assets"]},
        verifiedSourceHashes={a["name"]: a["sha256"] for a in record["source_assets"]}))


def collect():
    snapshot.PUBLISH.validate_identity()
    records = []
    docs = [json.loads(p.read_bytes()) for p in (ROOT / "promotions").glob("*/*/*.json")]
    sponsors = [d for d in docs if d["access"]["policy"] == "sponsor-first"]
    if sponsors:
        with urlopen("https://getpatched.dev/api/community-evidence", timeout=30) as response:
            observations = json.load(response)["releases"]
        inventories = {}
        for doc in sponsors:
            _, suite, arch = doc["proof"]["target_id"].split("-")
            if (suite, arch) not in inventories:
                inventories[suite, arch] = snapshot.fetch_inventory("https://repo.getpatched.dev", "early", suite, arch)
            report = capture(doc, inventories[suite, arch], observations, datetime.now(timezone.utc))
            if report:
                records.append(report)
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("windows=" + json.dumps(records), file=out)


def read_window(doc, api=github):
    key = identity(doc)["promotion"]
    retained = ROOT / "evidence" / "sponsor-windows" / (key + ".json")
    if retained.is_file():
        return validate_window(doc, json.loads(retained.read_bytes()))
    name = "sponsor-window-" + key
    artifacts = api(f"{PLATFORM}/actions/artifacts?name={name}&per_page=100")["artifacts"]
    for item in artifacts:
        meta = item.get("workflow_run") or {}
        if item["name"] != name or item["expired"] or meta.get("head_branch") != "main":
            continue
        run = api(f"{PLATFORM}/actions/runs/{meta['id']}")
        if (run["path"] != ".github/workflows/repository-snapshot.yml" or run["head_branch"] != "main"
                or run["head_sha"] != meta["head_sha"] or run["event"] != "schedule"
                or run["head_repository"]["full_name"] != "getpatched/platform"
                or run["repository"]["full_name"] != "getpatched/platform"
                or run["status"] != "completed" or run["conclusion"] != "success"):
            continue
        require(0 < item["size_in_bytes"] <= 131072, "Invalid sponsor artifact size")
        data = subprocess.check_output(["gh", "api", "--hostname", "github.com",
                                        f"{PLATFORM}/actions/artifacts/{int(item['id'])}/zip"])
        require("sha256:" + hashlib.sha256(data).hexdigest() == item["digest"], "Sponsor artifact digest mismatch")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            receipt, = archive.infolist()
            require(receipt.filename == "window.json" and receipt.file_size <= 131072, "Invalid sponsor receipt")
            return validate_window(doc, json.loads(archive.read(receipt)))
    raise MissingWindow(f"No reviewed or protected sponsor receipt for {key}")


def materialize():
    proof = dict(package=os.environ["SOURCE"], target_id=os.environ["TARGET_ID"],
                 source_commit=os.environ["PROMOTION_COMMIT"])
    doc = json.loads((ROOT / path_for(proof)).read_bytes())
    require(all(doc["proof"][k] == v for k, v in proof.items()), "Wrong promotion file")
    output = Path(os.environ["RUNNER_TEMP"]) / "window.json"
    output.write_bytes(encode(read_window(doc)))


if __name__ == "__main__":
    import sys
    {"collect": collect, "materialize": materialize}[sys.argv[1]]()
