"""Refresh the recipe directory and check public availability against signed APT."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

from recipe_directory import ROOT, check_version
from package_recipe import patch_applies_to_version


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


apt = load("verify-live-public-apt")
gateway = load("publish-apt-snapshot")


def listed(indexes, arch, source, target):
    version = target["packageVersion"]
    names = set(target["binaryPackages"])
    binaries = [r for r in apt.paragraphs(indexes[f"main/binary-{arch}/Packages.xz"])
                if (apt.source_name(r) == source or r["package"] in names)
                and apt.matches_configured_version(r, version)]
    sources = [r for r in apt.paragraphs(indexes["main/source/Sources.xz"])
               if r["package"] == source and apt.matches_configured_version(r, version)]
    if not binaries and not sources:
        return False
    if (len(sources) != 1 or sources[0]["version"] != version
            or len(binaries) != len(names) or {r["package"] for r in binaries} != names
            or any(apt.source_name(r) != source or r["architecture"] not in (arch, "all") for r in binaries)):
        raise ValueError(f"Incomplete public indexes for {source} {version}")
    apt.configured_binary_version(binaries, version)
    apt.validate_source_binaries(sources[0], names)
    return True


def availability(policy, directory):
    key, ring = directory / "key.asc", directory / "key.gpg"
    apt.fetch(apt.KEY_URL, key)
    pin = (ROOT / "site/keys/getpatched-archive-key-fingerprint.txt").read_text().strip().upper()
    apt.archive_key_fingerprint(apt.run(["gpg", "--batch", "--with-colons", "--show-keys", str(key)]).stdout, pin)
    apt.run(["gpg", "--batch", "--yes", "--dearmor", "--output", str(ring), str(key)])
    results = []
    for target_id, profile in policy["targets"].items():
        if not profile["repository"]["enabled"]:
            continue
        dest = directory / target_id
        dest.mkdir()
        suite, arch = profile["codename"], profile["architecture"]
        release, proof = apt.verify_release_metadata(suite, ring, dest)
        indexes, _ = apt.verify_signed_indexes(suite, arch, release, dest)
        for source, package in policy["packages"].items():
            target = package["targets"].get(target_id)
            if target:
                results.append(dict(source=source, target=target_id, version=target["packageVersion"],
                                    listed=listed(indexes, arch, source, target),
                                    inRelease=proof["inReleaseSha256"]))
    return results


def validate(rows, catalogue, previous, removed=()):
    keys = {(r["source"], r["target"]) for r in rows}
    if len(keys) != len(rows) or not keys or any(r["target"] not in catalogue["targets"]
                                                 for r in rows if r["state"] != "unselected"):
        raise ValueError("Invalid directory targets")
    if any((r["source"], r["target"]) not in keys and r["source"] + "/" + r["target"] not in removed for r in previous if r["target"]):
        raise ValueError("A bundled recipe disappeared. Review retirement before refreshing.")
    for row in rows:
        if (row["state"] not in ("recipe", "baseline", "retired", "unselected")
                or (row["state"] == "baseline") != (not row["patches"])):
            raise ValueError("Invalid directory state or patch count")
        if row["state"] != "unselected" and not all(
                isinstance(row[k], str) and row[k] for k in ("baseVersion", "version", "commit", "target")):
            raise ValueError("Invalid recipe identity or version")
        if row["state"] != "unselected":
            check_version(row["baseVersion"], row["version"])
        for patch in row["patches"]:
            if not all(isinstance(patch[k], str) and patch[k] for k in ("title", "id", "file")):
                raise ValueError("Invalid patch metadata")
            for key in ("appliesTo", "investigated"):
                if not isinstance(patch.get(key, []), list) or any(
                        not isinstance(a, dict) or not isinstance(a.get("target"), str)
                        or not isinstance(a.get("sourceVersion", ""), str) for a in patch.get(key, [])):
                    raise ValueError("Invalid patch scope")
                for entry in patch.get(key, []):
                    if not entry["target"] or (key == "investigated" and "sourceVersion" not in entry):
                        raise ValueError("Missing investigated target or version")
                    patch_applies_to_version(entry, entry["target"], "1")
                    versions = ([entry["sourceVersion"]] if "sourceVersion" in entry else
                                [entry["sourceVersionRange"][k] for k in ("minimum", "maximum")
                                 if k in entry["sourceVersionRange"]])
                    for version in versions:
                        check_version(version, f"{version}+getpatched1")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish-directory", action="store_true")
    args = parser.parse_args()
    rows = json.loads((ROOT / "site/recipes.json").read_text())
    previous = json.loads(subprocess.check_output(["git", "show", "HEAD:site/recipes.json"], cwd=ROOT))
    removed = json.loads((ROOT / "site/recipe-removals.json").read_text())
    validate(rows, json.loads((ROOT / "site/catalogue.json").read_text()), previous, removed)
    with tempfile.TemporaryDirectory() as tmp:
        checks = availability(json.loads((ROOT / "packages.json").read_text()), Path(tmp))
    print(len(rows), "recipe records", json.dumps(checks), flush=True)
    if args.publish_directory:
        status, result = gateway.call("https://getpatched.dev/internal/recipe-directory", "POST",
                                      body={"rows": rows, "checks": checks,
                                            "policy": hashlib.sha256((ROOT / "packages.json").read_bytes()).hexdigest()})
        if status != 200 or result.get("rows") != len(rows):
            raise SystemExit("Directory update was not confirmed")
        print(result)
