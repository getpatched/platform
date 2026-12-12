#!/usr/bin/env python3
"""Verify unsigned index snapshots, sign metadata, and activate the APT channels."""
import argparse
import base64
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
MAX_FILE_BYTES = 64 * 1024 * 1024
PUBLISH_SPEC = importlib.util.spec_from_file_location("getpatched_snapshot_publisher", ROOT / "scripts" / "publish-apt-snapshot.py")
PUBLISH = importlib.util.module_from_spec(PUBLISH_SPEC)
PUBLISH_SPEC.loader.exec_module(PUBLISH)
GENERATOR_SPEC = importlib.util.spec_from_file_location("getpatched_index_generator", ROOT / "scripts" / "generate-apt-index.py")
GENERATOR = importlib.util.module_from_spec(GENERATOR_SPEC)
GENERATOR_SPEC.loader.exec_module(GENERATOR)


def request_json(url):
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + PUBLISH.request_token()})
    with PUBLISH.open_without_redirect(request, timeout=60) as response:
        return json.load(response)


def read_signing_state(url):
    # Main can start a signer before the independent Worker deployment finishes.
    for delay in (5, 10, 20, 40, 60):
        try:
            return request_json(url)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
            error.close()
            time.sleep(delay)
    return request_json(url)


def read_build(endpoint, channel, snapshot_id, repository, suite="focal", architecture="amd64"):
    base = f"{endpoint}/internal/repository-snapshot-builds/{channel}/{snapshot_id}"
    manifest = request_json(base)
    if (manifest.get("id") != snapshot_id or manifest.get("channel") != channel or manifest.get("suite") != suite or
            manifest.get("architecture") != architecture or not isinstance(manifest.get("release_ids"), list) or
            not manifest["release_ids"] or len(set(manifest["release_ids"])) != len(manifest["release_ids"])):
        raise RuntimeError("snapshot builder returned an invalid manifest identity")
    files = manifest.get("files")
    if not isinstance(files, list) or not files or len(files) > 256:
        raise RuntimeError("snapshot builder returned an empty or oversized file list")
    seen = set()
    for item in files:
        path = item.get("path", "") if isinstance(item, dict) else ""
        if (not re.fullmatch(rf"dists/{re.escape(suite)}/(?:[A-Za-z0-9][A-Za-z0-9._+~-]*/)*[A-Za-z0-9][A-Za-z0-9._+~-]*", path) or
                path in {f"dists/{suite}/InRelease", f"dists/{suite}/Release.gpg"} or path in seen or
                not isinstance(item.get("size"), int) or item["size"] <= 0 or item["size"] > MAX_FILE_BYTES or
                not re.fullmatch(r"[a-f0-9]{64}", str(item.get("sha256", "")))):
            raise RuntimeError("snapshot builder returned an invalid metadata file entry")
        seen.add(path)
        target = repository / path
        target.parent.mkdir(parents=True, exist_ok=True)
        request = urllib.request.Request(f"{base}/files/{urllib.parse.quote(path, safe='/')}", headers={"Authorization": "Bearer " + PUBLISH.request_token()})
        digest = hashlib.sha256()
        total = 0
        with PUBLISH.open_without_redirect(request, timeout=120) as response, target.open("xb") as output:
            declared = response.headers.get("Content-Length")
            if declared is not None and (not declared.isdigit() or int(declared) != item["size"]):
                raise RuntimeError("snapshot metadata length differs from its private manifest")
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > item["size"]:
                    raise RuntimeError("snapshot metadata exceeded its private manifest size")
                digest.update(chunk)
                output.write(chunk)
        if total != item["size"] or digest.hexdigest() != item["sha256"]:
            raise RuntimeError(f"snapshot metadata failed private manifest verification: {path}")
    return manifest


def sign_and_publish_channel(endpoint, channel, snapshot_id, suite, architecture, key_home, fingerprint, root):
    try:
        return publish_channel_attempt(endpoint, channel, snapshot_id, suite, architecture, key_home, fingerprint, root)
    except PUBLISH.SnapshotRegistrationConflict:
        # A previous request may have committed between our state read and registration.
        with tempfile.TemporaryDirectory(dir=root) as retry_root:
            return publish_channel_attempt(endpoint, channel, snapshot_id, suite, architecture, key_home, fingerprint,
                                           Path(retry_root), require_registered=True)


def completed_signing_target(base, result, status, state_url):
    snapshot_id = result["snapshot"]
    if not isinstance(status, dict) or status.get("id") != snapshot_id:
        raise RuntimeError("repository Worker returned the wrong signing state")
    state = status.get("state")
    if state == "superseded":
        return {**result, "already_activated": True, "superseded": True}
    if state != "active":
        return None
    for attempt in range(3):
        etag = status.get("active_pointer_etag")
        if not isinstance(etag, str) or not re.fullmatch(r"[!-~]{1,256}", etag):
            raise RuntimeError("repository Worker returned an invalid active pointer ETag")
        try:
            PUBLISH.activate(base, result["channel"], snapshot_id, active_etag=etag)
            return {**result, "already_activated": True}
        except PUBLISH.SnapshotActivationConflict:
            status = read_signing_state(state_url)
            if not isinstance(status, dict) or status.get("id") != snapshot_id:
                raise
            if status.get("state") == "superseded":
                return {**result, "already_activated": True, "superseded": True}
            if status.get("state") != "active" or status.get("active_pointer_etag") == etag or attempt == 2:
                raise


def publish_channel_attempt(endpoint, channel, snapshot_id, suite, architecture, key_home, fingerprint, root, *, require_registered=False):
    base = f"{endpoint}/internal/repository-snapshots/{channel}"
    state_url = f"{base}/{snapshot_id}/signing-state"
    status = read_signing_state(state_url)
    result = {"snapshot": snapshot_id, "channel": channel, "suite": suite, "architecture": architecture}
    completed = completed_signing_target(base, result, status, state_url)
    if completed:
        return completed
    state = status.get("state")
    if state not in {"unregistered", "registered"}:
        raise RuntimeError("repository Worker returned an unknown signing state")
    if require_registered and state == "unregistered":
        raise PUBLISH.SnapshotRegistrationConflict("snapshot registration conflicted without a recoverable record; check inventory before retrying")

    repository = root / f"{suite}-{architecture}-{channel}"
    repository.mkdir(mode=0o700)
    try:
        manifest = read_build(endpoint, channel, snapshot_id, repository, suite, architecture)
    except urllib.error.HTTPError as error:
        if error.code not in (404, 502):
            raise
        error.close()
        completed = completed_signing_target(base, result, read_signing_state(state_url), state_url)
        if completed:
            return completed
        raise
    if "active_pointer_etag" not in manifest:
        raise RuntimeError("staged build predates inventory binding; start a fresh snapshot publication")
    PUBLISH.verify_release_indexes(repository, suite)
    paths = (f"dists/{suite}/InRelease", f"dists/{suite}/Release.gpg", "getpatched-archive-keyring.gpg")
    if state == "registered":
        signature_files = status.get("signature_files")
        if not isinstance(signature_files, dict) or signature_files.keys() != set(paths):
            raise RuntimeError("signed manifest has no complete recovery files; start a fresh snapshot publication")
        for path in paths:
            data = base64.b64decode(signature_files[path], validate=True)
            with (repository / path).open("xb") as output:
                output.write(data)
    else:
        GENERATOR.sign_release(repository / "dists" / suite, key_home, fingerprint)
        signature_files = {path: base64.b64encode((repository / path).read_bytes()).decode("ascii") for path in paths}
    count = PUBLISH.publish(endpoint, channel, snapshot_id, manifest["release_ids"], repository, fingerprint, suite, architecture,
                            build_manifest=manifest, signature_files=signature_files)
    return {**result,
            "release_count": len(manifest["release_ids"]), "published_file_count": count}


def validate_snapshot_ids(value):
    if not isinstance(value, list) or not value:
        raise ValueError("snapshot IDs must be a non-empty list of target-specific builds")
    targets = {"focal": {"amd64"}, "jammy": {"amd64"}, "bookworm": {"amd64"}, "trixie": {"amd64"}}
    seen = set()
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("snapshot ID entry must be an object")
        suite, architecture, channel, snapshot_id = (item.get(key) for key in ("suite", "architecture", "channel", "snapshot_build"))
        if channel not in {"public", "early"} or architecture not in targets.get(suite, set()):
            raise ValueError("snapshot ID entry names an unsupported target or channel")
        prefix = "focal-" if (suite, architecture) == ("focal", "amd64") else f"{suite}-{architecture}-"
        match = re.fullmatch(re.escape(prefix) + r"[0-9]{8}T[0-9]{6}-r[0-9]{1,20}-(public|early)", snapshot_id) if isinstance(snapshot_id, str) else None
        identity = (suite, architecture, channel)
        if not match or match.group(1) != channel or identity in seen:
            raise ValueError("snapshot ID does not match its target and channel")
        seen.add(identity)
    return value


def publish_selected_channels(endpoint, channel, snapshot_ids, key_home, fingerprint, root):
    failed = []
    for item in snapshot_ids:
        if channel != "both" and item["channel"] != channel:
            continue
        snapshot_id = item["snapshot_build"]
        try:
            result = sign_and_publish_channel(endpoint, item["channel"], snapshot_id, item["suite"],
                                              item["architecture"], key_home, fingerprint, root)
        except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError, http.client.HTTPException) as error:
            failed.append(snapshot_id)
            failure = {"snapshot": snapshot_id, "status": "failed", "error_type": type(error).__name__}
            if isinstance(error, RuntimeError):
                failure["reason"] = str(error)
            elif isinstance(error, urllib.error.HTTPError):
                failure["http_status"] = error.code
            print(json.dumps(failure), flush=True)
            continue
        print(json.dumps(result, sort_keys=True), flush=True)
    if failed:
        raise SystemExit("signing or publication failed for: " + ", ".join(failed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default=os.environ.get("GETPATCHED_RELEASE_ENDPOINT", "https://repo.getpatched.dev"))
    parser.add_argument("--channel", choices=("public", "early", "both"), default="both")
    parser.add_argument("--signing-fingerprint", default=os.environ.get("GETPATCHED_SIGNING_FINGERPRINT"))
    args = parser.parse_args()
    PUBLISH.validate_identity()
    if not args.signing_fingerprint:
        raise SystemExit("GETPATCHED_SIGNING_FINGERPRINT is required")
    endpoint = args.endpoint.rstrip("/")
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme != "https" or parsed.hostname != "repo.getpatched.dev" or parsed.path or parsed.query or parsed.fragment:
        raise SystemExit("snapshot endpoint must be the configured HTTPS repo.getpatched.dev gateway")
    try:
        snapshot_ids = json.loads(os.environ.get("GETPATCHED_SNAPSHOT_IDS", ""))
    except json.JSONDecodeError as error:
        raise SystemExit("GETPATCHED_SNAPSHOT_IDS must contain the builder's JSON channel-to-ID output") from error
    try:
        snapshot_ids = validate_snapshot_ids(snapshot_ids)
    except ValueError as error:
        raise SystemExit("GETPATCHED_SNAPSHOT_IDS must contain exact public and early builder IDs") from error
    key_data = os.environ.get("GETPATCHED_SIGNING_KEY_ARMORED", "")
    if not key_data:
        raise SystemExit("GETPATCHED_SIGNING_KEY_ARMORED secret is required")
    with tempfile.TemporaryDirectory(prefix="getpatched-snapshot-signing-") as temporary:
        root = Path(temporary)
        key_home = root / "gnupg"
        key_home.mkdir(mode=0o700)
        subprocess.run(["gpg", "--batch", "--homedir", str(key_home), "--import"], input=key_data.encode(), check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        publish_selected_channels(endpoint, args.channel, snapshot_ids, key_home, args.signing_fingerprint, root)


if __name__ == "__main__":
    main()
