"""Prevent repeat dispatches for a reviewed source revision. Never supplies a pass."""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def holds():
    records = {}
    for entry in json.loads((ROOT / "verification/holds.json").read_text()):
        key = entry["source"], entry["target"], entry["commit"]
        runs = entry["runs"]
        if (key in records or not re.fullmatch("[a-f0-9]{40}", key[2])
                or not entry["reason"].strip() or not isinstance(runs, list)
                or len(set(runs)) < 2 or any(type(run) is not int or run < 1 for run in runs)):
            raise ValueError("Invalid or duplicate verification hold")
        records[key] = entry
    return records


def require_fresh_attempt(source, target, commit):
    entry = holds().get((source, target, commit.lower()))
    if entry:
        raise ValueError(
            f"Verification on hold for {source} {target} at {commit}. {entry['reason']} "
            f"See https://github.com/getpatched/platform/actions/runs/{entry['runs'][-1]} "
            "and docs/verification-status.md. Review changed evidence before retrying.")


if __name__ == "__main__":
    try:
        require_fresh_attempt(*sys.argv[1:])
    except ValueError as exc:
        sys.exit(str(exc))
