"""Generate and validate the reviewed OpenVEX set. Signing only runs on protected main."""
import argparse
from datetime import date, datetime, timezone
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import quote

from assessment import encode, review
from independent_evidence import digest, require
from verification_hold import ROOT
from verification_status import OUTPUT, reviewed_target, validate

SITE = ROOT / "site/vex"
REPOSITORY = "getpatched/platform"
WORKFLOW = REPOSITORY + "/.github/workflows/worker-deploy.yml"


def document(doc, profile):
    evidence = doc["observation"]
    row = evidence["review"]
    run = row["run"]
    repo = "https://github.com/" + REPOSITORY

    def product(name):
        binary = evidence["binaries"][name]
        identifier = (f"pkg:deb/{profile['distribution'].lower()}/{quote(name, safe='')}@"
                      f"{quote(row['version'], safe='')}?arch={binary['architecture']}"
                      f"&checksum=sha256%3A{binary['sha256']}&distro={profile['release']}")
        return {"@id": identifier}

    statements = []
    for cve, names in sorted(evidence["scope"].items()):
        statements.append(dict(vulnerability={"name": cve, "@id": "https://www.cve.org/CVERecord?id=" + cve},
                               products=[product(n) for n in sorted(names)], status="fixed",
                               status_notes=(f"{doc['basis']} Evidence {repo}/actions/runs/{run} "
                                             f"(archive SHA-256 {row['sha256']}). "
                                             f"Recipe {row['commit']}. Review by {doc['reviewBy']}.")))
    body = {"@context": "https://openvex.dev/ns/v0.2.0",
            "author": "https://github.com/getpatched", "role": "Document Creator", "version": 1,
            "timestamp": doc["reviewed"] + "T00:00:00Z", "statements": statements}
    body["@id"] = f"https://getpatched.dev/vex/{run}.json#sha256-{digest(encode(body))}"
    return body


def documents(today=None):
    policy = json.loads((ROOT / "packages.json").read_bytes())
    snapshot = json.loads(OUTPUT.read_bytes())
    validate(snapshot, policy=policy)
    files, targets = {}, []
    for row in snapshot["targets"]:
        if row["level"] != "security-verified":
            continue
        doc = review(row, policy)
        if today and not date.fromisoformat(doc["reviewed"]) <= today < date.fromisoformat(doc["reviewBy"]):
            continue
        obs = doc["observation"]
        content = encode(document(doc, reviewed_target(row, policy)))
        files[str(row["run"]) + ".json"] = content
        targets.append(dict(**row, decision=doc["decision"], basis=doc["basis"],
                            reviewed=doc["reviewed"], reviewBy=doc["reviewBy"],
                            assessmentSha256=digest(encode(doc)), vexSha256=digest(content),
                            binaries=obs["binaries"], rawBefore=obs["before"], rawAfter=obs["after"]))
    files["index.json"] = encode(dict(schemaVersion=1, targets=targets))
    return files


def check_files(path):
    expected = documents()
    require({p.name for p in path.iterdir()} == set(expected)
            and all(not (path / f).is_symlink() and (path / f).read_bytes() == data
                    for f, data in expected.items()), "VEX files diverge from reviewed evidence")


def verify(path, bundle, revision=None):
    cmd = ["gh", "attestation", "verify", str(path), "--repo", REPOSITORY,
           "--bundle", str(bundle), "--signer-workflow", WORKFLOW,
           "--source-ref", "refs/heads/main", "--deny-self-hosted-runners"]
    if revision:
        cmd.extend(["--source-digest", revision])
    # Release proof callers reserve stdout for canonical JSON.
    subprocess.run(cmd, check=True, timeout=90, stdout=subprocess.DEVNULL)


def check_index(index, expected):
    # A previous deployment can still include a now-expired historical row.
    # Every active row must match. Never accept extra, changed or duplicate rows.
    data = json.loads(index.read_bytes())
    require(isinstance(data, dict) and isinstance(data.get("targets"), list),
            "Invalid deployed OpenVEX inventory")
    items = data["targets"]
    approved = json.loads(documents()["index.json"])["targets"]
    active = json.loads(expected["index.json"])["targets"]
    require(data["schemaVersion"] == 1 and len({i["run"] for i in items}) == len(items)
            and all(i in items for i in active) and all(i in approved for i in items),
            "Different deployed OpenVEX evidence")
    return items


def check_deployed(run, fetch):
    with tempfile.TemporaryDirectory() as work:
        expected = documents(datetime.now(timezone.utc).date())
        require(f"{run}.json" in expected, "No current deployed assessment")
        bundle = Path(work) / "bundle.json"
        fetch("https://getpatched.dev/vex/bundle.json", bundle, 4000000)
        for name in ("index.json", f"{run}.json"):
            path = Path(work) / name
            fetch("https://getpatched.dev/vex/" + name, path, 4000000)
            if name == "index.json":
                check_index(path, expected)
            else:
                require(path.read_bytes() == expected[name], "Different deployed OpenVEX evidence")
            verify(path, bundle)


def public_index(work, fetch, github, verifier=verify):
    """Audit the signed index, each deployed document and immutable public binary set."""
    origin = "https://getpatched.dev"
    for name in ("index.json", "bundle.json"):
        fetch(f"{origin}/vex/{name}", work / name, 4000000)
    index = work / "index.json"
    verifier(index, work / "bundle.json")
    items = check_index(index, documents(datetime.now(timezone.utc).date()))
    fetch(origin + "/api/public-releases", work / "public", 4000000)
    public = json.loads((work / "public").read_bytes())["releases"]
    for item in items:
        name = f"{item['run']}.json"
        source, target, version = (item[k] for k in ("source", "target", "version"))
        try:
            fetch(f"{origin}/vex/{name}", work / name, 1000000)
            require(digest((work / name).read_bytes()) == item["vexSha256"], "Changed OpenVEX")
            verifier(work / name, work / "bundle.json")
        except (OSError, ValueError, subprocess.SubprocessError):
            item["problem"] = "signature"
            continue
        matches = [r for r in public if (r["source"], r["target"], r["version"]) == (source, target, version)]
        item["public"] = bool(matches)
        if not matches:
            continue
        try:
            tag = f"getpatched/{target}/{version}"
            release = github(f"repos/getpatched/packaging-{source}/releases/tags/{quote(tag, safe='/')}")
            expected = {f"{p}_{version}_{b['architecture']}.deb": "sha256:" + b["sha256"]
                        for p, b in item["binaries"].items()}
            require(len(matches) == 1
                    and release["immutable"] is True and not release["draft"] and release["tag_name"] == tag
                    and len(release["assets"]) == len(expected)
                    and {a["name"]: a["digest"] for a in release["assets"]} == expected,
                    "Published release and assessment differ")
        except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError):
            item["problem"] = "assets"
    covered = {(i["source"], i["target"], i["version"]) for i in items}
    for release in public:
        key = (release["source"], release["target"], release["version"])
        if key not in covered:
            items.append(dict(source=key[0], target=key[1], version=key[2],
                              commit=None, public=True, problem="coverage"))
            covered.add(key)
    return items


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--write", action="store_true")
    cli.add_argument("--stage-current", action="store_true", help="Only in a disposable deployment checkout")
    cli.add_argument("--bundle", type=Path)
    cli.add_argument("--revision")
    args = cli.parse_args()
    if args.write:
        SITE.mkdir(exist_ok=True)
        for name, data in documents().items():
            (SITE / name).write_bytes(data)
    check_files(SITE)
    if args.stage_current:
        current = documents(datetime.now(timezone.utc).date())
        for path in SITE.glob("*.json"):
            if path.name not in current:
                path.unlink()
        (SITE / "index.json").write_bytes(current["index.json"])
    if args.bundle:
        for path in sorted(SITE.glob("*.json")):
            verify(path, args.bundle, args.revision)
    print("Verified OpenVEX inputs for", len(list(SITE.glob("*.json"))) - 1, "targets")
