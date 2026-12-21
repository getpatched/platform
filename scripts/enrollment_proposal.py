"""Reproduce one proposed channel policy for private review. Never update the live catalogue."""
import argparse
import hashlib
import json
import os
from pathlib import Path

from channel_draft import draft
from platform_policy import CHANNEL_ACCESS, package_target_policy


def render(proposal):
    policy, _ = draft()
    source, key = proposal["source"], proposal["target"]
    record = proposal["record"]
    if key not in policy["targets"]:
        raise ValueError("Unknown target profile")
    targets = policy["packages"].setdefault(source, {"targets": {}})["targets"]
    if key in targets:
        raise ValueError("Cannot replace an enrolled target")
    if (record.get("candidateStatus") != "unverified-development-candidate"
            or record.get("releaseAccess") != CHANNEL_ACCESS):
        raise ValueError("Expected unverified channel proposal")
    targets[key] = record
    package_target_policy(policy, source, key)
    data = (json.dumps(policy, indent=2, sort_keys=True) + "\n").encode()
    if hashlib.sha256(data).hexdigest() != proposal["policySha256"]:
        raise ValueError("Proposed catalogue changed. Reconcile the independent policy pin")
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proposal", type=Path)
    parser.add_argument("output", type=Path, help="New private file for premerge.py --policy")
    args = parser.parse_args()
    data = render(json.loads(args.proposal.read_bytes()))
    with open(args.output, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        stream.write(data)
