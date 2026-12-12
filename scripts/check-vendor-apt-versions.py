"""Compare configured package versions with current signed stock APT archives."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile

from platform_policy import package_target_policy, target_profile


ROOT = Path(__file__).resolve().parents[1]
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]*")
VERSION = re.compile(r"[0-9][0-9A-Za-z.+:~_-]*")
IMAGE = re.compile(r"(?:ubuntu|debian):[a-zA-Z0-9._-]+@sha256:[0-9a-f]{64}")
RUNNERS = {"amd64": "ubuntu-24.04", "arm64": "ubuntu-24.04-arm"}


def configured_rows(config, target_id, package_filter=None):
    rows = []
    for source, package in config["packages"].items():
        if (package_filter is not None and source != package_filter) or target_id not in package["targets"]:
            continue
        candidate = package_target_policy(config, source, target_id)
        version = candidate["packageVersion"]
        for binary in candidate["binaryPackages"]:
            if not NAME.fullmatch(source) or not NAME.fullmatch(binary) or not VERSION.fullmatch(version):
                raise ValueError(f"invalid package identity in {target_id} policy")
            rows.append((source, binary, version))
    if not rows:
        raise ValueError(f"no packages in {target_id} policy")
    return rows


def candidate_assets(manifest, *groups):
    return [{"name": item["name"], "sha256": item["sha256"]}
            for group in groups for item in manifest[group]]


def candidate_rows(config, manifest, policy_hash):
    target_id = manifest["targetId"]
    package = manifest["source"]
    profile = target_profile(config, target_id)
    if (manifest["platformPolicySha256"] != policy_hash
            or manifest["distribution"] != profile["codename"]
            or manifest["architecture"] != profile["architecture"]
            or not re.fullmatch(r"[a-f0-9]{40}", manifest["sourceCommit"])):
        raise ValueError("candidate identity does not match the verified Platform policy")
    expected = configured_rows(config, target_id, package)
    actual = [(package, item["package"], item["version"]) for item in manifest["packages"]]
    if sorted(actual) != sorted(expected) or manifest["sourceVersion"] != expected[0][2]:
        raise ValueError("candidate binaries or version do not match the verified Platform policy")
    return expected


def parse_client_output(output, expected_rows):
    indexes = {}
    comparisons = []
    for line in output.splitlines():
        kind, *fields = line.split("\t")
        if kind == "INDEX" and len(fields) == 2:
            name, digest = fields
            if name in indexes or not re.fullmatch(r"[A-Za-z0-9._%+-]+_InRelease", name) or not re.fullmatch(r"[a-f0-9]{64}", digest):
                raise ValueError("invalid or duplicate APT index evidence")
            indexes[name] = digest
        elif kind == "PACKAGE" and len(fields) == 6:
            source, binary, version, candidate, highest, ordering = fields
            if (not all(value == "(none)" or VERSION.fullmatch(value) for value in (candidate, highest))
                    or ordering not in {"newer", "equal", "older", "missing"}
                    or (highest == "(none)") != (ordering == "missing")):
                raise ValueError("invalid vendor version comparison")
            comparisons.append({"source": source, "binary": binary, "configuredVersion": version,
                                "vendorCandidate": candidate, "highestVendorVersion": highest, "ordering": ordering})
        else:
            raise ValueError("invalid stock APT client output")
    actual_rows = [(row["source"], row["binary"], row["configuredVersion"]) for row in comparisons]
    if not indexes or actual_rows != expected_rows:
        raise ValueError("stock APT client did not report every configured binary and signed index evidence")
    return indexes, comparisons


def audit_target(config, target_id, output_dir, policy_hash, rows, release_identity=None):
    profile = target_profile(config, target_id)
    image = profile["baseImage"]
    if not IMAGE.fullmatch(image) or not image.startswith(profile["distribution"].lower() + ":"):
        raise ValueError(f"invalid vendor image for {target_id}")
    with tempfile.TemporaryDirectory(prefix="getpatched-vendor-apt-") as temp_dir:
        inputs = Path(temp_dir, "inputs.tsv")
        inputs.write_text("".join("\t".join(row) + "\n" for row in rows))
        client = ROOT / "scripts" / "check-vendor-apt-versions.sh"
        output = subprocess.run([
            "docker", "run", "--rm", "--pull", "always", "--platform", profile["build"]["containerPlatform"],
            "--mount", f"type=bind,source={inputs},target=/audit/inputs.tsv,readonly",
            "--mount", f"type=bind,source={client},target=/audit/check.sh,readonly",
            "--entrypoint", "/bin/bash", image, "/audit/check.sh", profile["distribution"].lower(),
            profile["codename"], profile["architecture"],
        ], check=True, text=True, stdout=subprocess.PIPE).stdout
    indexes, comparisons = parse_client_output(output, rows)
    summary = dict(Counter(row["ordering"] for row in comparisons))
    report = {"observedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "targetId": target_id, "baseImage": image, "platformPolicySha256": policy_hash,
              "vendorInReleaseSha256": indexes, "comparisons": comparisons, "summary": summary}
    if release_identity is not None:
        report["candidate"] = release_identity
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / f"{target_id}.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{target_id}: {json.dumps(summary, sort_keys=True)}")
    for row in comparisons:
        if row["ordering"] != "newer":
            print(f"{row['binary']}: {row['configuredVersion']} is {row['ordering']} against {row['highestVendorVersion']}")
    return summary.get("newer", 0) == len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--list-targets", action="store_true", help="print the configured CI matrix")
    modes.add_argument("--target", help="configured target to check")
    modes.add_argument("--candidate-manifest", type=Path, help="check only the exact staging candidate")
    parser.add_argument("--policy", type=Path, default=ROOT / "packages.json")
    parser.add_argument("--output", type=Path, default=Path("vendor-apt-evidence"))
    args = parser.parse_args()
    policy = args.policy.read_bytes()
    config = json.loads(policy)
    if args.list_targets:
        target_ids = sorted({target for package in config["packages"].values() for target in package["targets"]})
        if not target_ids:
            raise ValueError("no package targets are configured")
        matrix = []
        for target in target_ids:
            profile = target_profile(config, target)
            runner = RUNNERS[profile["architecture"]]
            if profile["build"]["runner"] != runner:
                raise ValueError(f"unsupported stock APT runner for {target}")
            matrix.append({"target": target, "runner": runner})
        print(json.dumps({"include": matrix}))
        return 0
    policy_hash = sha256(policy).hexdigest()
    if args.candidate_manifest:
        candidate_bytes = args.candidate_manifest.read_bytes()
        manifest = json.loads(candidate_bytes)
        rows = candidate_rows(config, manifest, policy_hash)
        identity = {"source": manifest["source"], "version": manifest["sourceVersion"],
                    "sourceCommit": manifest["sourceCommit"], "manifestSha256": sha256(candidate_bytes).hexdigest(),
                    "binaryAssets": candidate_assets(manifest, "packages"),
                    "sourceAssets": candidate_assets(manifest, "sourceFiles", "provenanceFiles")}
        return 0 if audit_target(config, manifest["targetId"], args.output, policy_hash, rows, identity) else 1
    rows = configured_rows(config, args.target)
    return 0 if audit_target(config, args.target, args.output, policy_hash, rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
