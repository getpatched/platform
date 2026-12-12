#!/usr/bin/env python3
"""Run the protected, bounded retention policy for immutable APT snapshots."""
import argparse
import http.client
import importlib.util
import os
from pathlib import Path
import sys
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("ubuntu-focal-amd64", "ubuntu-jammy-amd64", "debian-bookworm-amd64", "debian-trixie-amd64")
SPEC = importlib.util.spec_from_file_location("getpatched_snapshot_publisher", ROOT / "scripts" / "publish-apt-snapshot.py")
PUBLISH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PUBLISH)


def retain(endpoint, channels, target_id=None):
    if not isinstance(channels, (list, tuple)) or not channels or len(channels) > 2 or len(set(channels)) != len(channels) or any(channel not in {"public", "early"} for channel in channels):
        raise ValueError("retention channels must be unique public and/or early values")
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme != "https" or parsed.hostname != "repo.getpatched.dev" or parsed.path not in ("", "/") or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("snapshot retention endpoint must be the configured HTTPS repo.getpatched.dev gateway")
    body = {"channels": list(channels)}
    route = "/internal/repository-snapshots/retention"
    if target_id is not None:
        if target_id not in TARGETS or len(channels) != 1:
            raise ValueError("targeted retention requires one channel and a supported target ID")
        body["target_id"] = target_id
        route = "/internal/repository-snapshots/target/retention"
    options = {"timeout": 45} if target_id is not None else {}
    try:
        status, result = PUBLISH.call(endpoint.rstrip("/") + route, "POST", body=body, **options)
    except ValueError as error:
        raise RuntimeError("Worker returned an unreadable retention response") from error
    results = result.get("channels") if isinstance(result, dict) else None
    if status != 200 or not isinstance(results, dict) or set(results) != set(channels):
        raise RuntimeError("Worker did not confirm retention for every requested channel")
    if target_id is not None and result.get("target_id") != target_id:
        raise RuntimeError("Worker did not confirm the requested retention target")
    for channel in channels:
        counts = results[channel]
        count_names = ("retained_snapshots", "deleted_snapshots", "pending_snapshots", "retained_builds",
                       "deleted_builds", "pending_builds", "deleted_objects")
        if (not isinstance(counts, dict) or any(type(counts.get(name)) is not int or counts[name] < 0 for name in count_names)):
            raise RuntimeError(f"Worker returned invalid retention counts for {channel}")
        orphan_counts = ("swept_orphan_prefixes", "pending_orphan_prefixes")
        if (target_id is not None or any(name in counts for name in orphan_counts)) and any(
                type(counts.get(name)) is not int or counts[name] < 0 for name in orphan_counts):
            raise RuntimeError(f"Worker returned invalid orphan cleanup counts for {channel}")
        if target_id is not None and (type(counts.get("pending_scan_targets")) is not int or counts["pending_scan_targets"] not in (0, 1)):
            raise RuntimeError(f"Worker returned invalid retention scan progress for {target_id} {channel}")
    if result.get("rollback_snapshots_kept_per_channel") != 5:
        raise RuntimeError("Worker returned an unexpected rollback retention policy")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default=os.environ.get("GETPATCHED_RELEASE_ENDPOINT", "https://repo.getpatched.dev"))
    parser.add_argument("--channel", choices=("public", "early", "both"), default="both")
    args = parser.parse_args()
    PUBLISH.validate_identity()
    channels = ["public", "early"] if args.channel == "both" else [args.channel]
    failed_targets = []
    for channel in channels:
        for target in TARGETS:
            try:
                counts = retain(args.endpoint, [channel], target)["channels"][channel]
            except (OSError, RuntimeError, http.client.HTTPException) as error:
                print(f"{target} {channel}: retention failed: {error}", file=sys.stderr)
                failed_targets.append(f"{target} {channel}")
                continue
            print(f"{target} {channel}: retained {counts['retained_snapshots']} snapshots and {counts['retained_builds']} builds in this pass; removed {counts['deleted_snapshots']} snapshots and {counts['deleted_builds']} stale builds; pending in inspected pages {counts['pending_snapshots']} snapshots and {counts['pending_builds']} builds")
            print(f"{target} {channel}: swept {counts['swept_orphan_prefixes']} orphaned prefixes; pending {counts['pending_orphan_prefixes']}; incomplete inventory scans {counts['pending_scan_targets']}")
    if failed_targets:
        raise SystemExit("Snapshot retention failed for " + ", ".join(failed_targets))


if __name__ == "__main__":
    main()
