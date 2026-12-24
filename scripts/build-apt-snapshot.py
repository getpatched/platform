#!/usr/bin/env python3
"""Build and privately stage unsigned channel-specific APT indexes."""
import argparse
import datetime as dt
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
MAX_ASSET_BYTES = 64 * 1024 * 1024
ASSET_DOWNLOAD_ATTEMPTS = 3
TRANSIENT_ASSET_STATUSES = {408, 429, 500, 502, 503, 504}
INTERRUPTED_ASSET_READ = (TimeoutError, ConnectionError, http.client.IncompleteRead, ssl.SSLEOFError)
GATEWAY_VALIDATION_STATUSES = {500, 502, 503}
MAX_SNAPSHOT_RELEASES = 32
PENDING_SPONSOR_DEADLINE = "9999-12-31T23:59:59.999Z"
SUPPORTED_SNAPSHOT_TARGETS = {"focal": {"amd64"}, "jammy": {"amd64"}, "bookworm": {"amd64"}, "trixie": {"amd64"}}


class PrematurePublicInventory(ValueError):
    pass


def snapshot_id_prefix(suite, architecture):
    # Keep the existing public Focal IDs stable for live-client and rollback compatibility.
    return "focal-" if (suite, architecture) == ("focal", "amd64") else f"{suite}-{architecture}-"
PUBLISH_SPEC = importlib.util.spec_from_file_location("getpatched_snapshot_publisher", ROOT / "scripts" / "publish-apt-snapshot.py")
PUBLISH = importlib.util.module_from_spec(PUBLISH_SPEC)
PUBLISH_SPEC.loader.exec_module(PUBLISH)
GENERATOR_SPEC = importlib.util.spec_from_file_location("getpatched_index_generator", ROOT / "scripts" / "generate-apt-index.py")
GENERATOR = importlib.util.module_from_spec(GENERATOR_SPEC)
GENERATOR_SPEC.loader.exec_module(GENERATOR)


def request_headers():
    return {"Authorization": "Bearer " + PUBLISH.request_token()}


def validate_snapshot_target(suite, architecture):
    if architecture not in SUPPORTED_SNAPSHOT_TARGETS.get(suite, set()):
        raise ValueError("repository snapshot target is not enabled for this suite and architecture")


def fetch_inventory(endpoint, channel, suite="focal", architecture="amd64"):
    validate_snapshot_target(suite, architecture)
    query = urllib.parse.urlencode({"suite": suite, "architecture": architecture})
    request = urllib.request.Request(f"{endpoint}/internal/repository-snapshots/{channel}/releases?{query}", headers=request_headers())
    with PUBLISH.open_without_redirect(request, timeout=60) as response:
        payload = json.load(response)
    if (not isinstance(payload, dict) or payload.get("channel") != channel
            or payload.get("suite") != suite or payload.get("architecture") != architecture):
        raise RuntimeError("release Worker returned an unexpected snapshot inventory identity")
    releases = payload.get("releases")
    if not isinstance(releases, list) or len(releases) > MAX_SNAPSHOT_RELEASES:
        raise RuntimeError("release Worker returned an invalid or oversized snapshot inventory")
    inventory = {"releases": releases, "active_snapshot": payload.get("active_snapshot")}
    if "active_pointer_etag" in payload:
        inventory["active_pointer_etag"] = payload["active_pointer_etag"]
    return inventory


def snapshot_inventory_matches(releases, active_snapshot, channel, suite="focal", architecture="amd64"):
    """Trust a no-op only when the gateway confirms an eligible, intact active index."""
    if not isinstance(active_snapshot, dict) or active_snapshot.get("healthy") is not True:
        return False
    active_id = active_snapshot.get("id")
    if not isinstance(active_id, str) or not re.fullmatch(
            rf"{re.escape(snapshot_id_prefix(suite, architecture))}[0-9]{{8}}T[0-9]{{6}}-r[0-9]{{1,20}}-{re.escape(channel)}", active_id):
        return False
    current_ids = sorted(release.get("id") for release in releases if isinstance(release, dict))
    active_ids = active_snapshot.get("release_ids")
    return (isinstance(active_ids, list) and all(isinstance(item, str) for item in active_ids) and
            len(active_ids) == len(set(active_ids)) and current_ids == sorted(active_ids))


def healthy_snapshot_release_ids(active, channel, suite, architecture):
    if active is None:
        return None
    if not isinstance(active, dict):
        raise ValueError("active snapshot metadata is not an object")
    active_id = active.get("id")
    active_ids = active.get("release_ids")
    identity = rf"{re.escape(snapshot_id_prefix(suite, architecture))}[0-9]{{8}}T[0-9]{{6}}-r[0-9]{{1,20}}-{channel}"
    if (active.get("healthy") is not True or not isinstance(active_id, str)
            or not re.fullmatch(identity, active_id) or not isinstance(active_ids, list)
            or not 1 <= len(active_ids) <= MAX_SNAPSHOT_RELEASES
            or not all(isinstance(item, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,100}", item) for item in active_ids)
            or len(active_ids) != len(set(active_ids))):
        return None
    return set(active_ids)


def inventory_status(inventory, channel, suite, architecture):
    releases = inventory["releases"]
    for release in releases:
        if (not isinstance(release, dict) or not isinstance(release.get("id"), str)
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,100}", release["id"])
                or release.get("state") not in ("public", "sponsor-period")):
            raise ValueError("snapshot inventory contains an invalid release identity or state")
        if channel == "public" and release["state"] != "public":
            raise ValueError("public inventory contains a release that is not public")
    eligible_ids = {release["id"] for release in releases}
    if len(eligible_ids) != len(releases):
        raise ValueError("snapshot inventory contains duplicate release records")
    active = inventory["active_snapshot"]
    active_ids = healthy_snapshot_release_ids(active, channel, suite, architecture)
    if active is None:
        status = "active snapshot unavailable"
    elif active_ids is None:
        status = "unhealthy snapshot"
    elif eligible_ids == active_ids:
        status = "current snapshot"
    else:
        status = "snapshot inventory differs from eligible releases"
    return f"Authenticated inventory for {channel} {suite}/{architecture}: {len(releases)} release records, {status}"


def libxml2_inventory_status(inventory, channel, now):
    evidence_path = ROOT / "evidence/production-apt-libxml2-sponsor-window-20261207.json"
    evidence = json.loads(evidence_path.read_text())
    version = evidence["sourceVersion"]
    tag = f"getpatched/ubuntu-focal-amd64/{version}"
    release_id = "libxml2-ubuntu-focal-amd64-2-9-10-dfsg-5ubuntu0-20-04-10-getpatched1"
    releases = [record for record in inventory["releases"]
                if record.get("id") == release_id or
                (record.get("repository") == "getpatched/packaging-libxml2" and record.get("tag") == tag)]
    if not releases:
        active_ids = healthy_snapshot_release_ids(inventory["active_snapshot"], channel, "focal", "amd64")
        if active_ids is not None and release_id in active_ids:
            raise ValueError(f"active {channel} snapshot includes the recorded libxml2 ID without an eligible record")
        return f"Recorded Focal libxml2 release is absent from {channel} inventory."
    expected_states = {"public"} if channel == "public" else {"public", "sponsor-period"}
    if len(releases) != 1 or releases[0].get("state") not in expected_states:
        raise ValueError(f"{channel} inventory returned an ambiguous or unexpected libxml2 release state")
    release = releases[0]
    validate_release(release, "focal", "amd64")
    if release["id"] != release_id or release["repository"] != "getpatched/packaging-libxml2" or release["tag"] != tag:
        raise ValueError(f"{channel} libxml2 inventory identity differs from the recorded release")
    for field, expected in (("required_assets", evidence["privateBinaryExpectedHashes"]),
                            ("source_assets", evidence["verifiedSourceHashes"])):
        assets = release[field]
        if len(assets) != len(expected) or {asset["name"]: asset["sha256"] for asset in assets} != expected:
            raise ValueError(f"{channel} libxml2 inventory asset digests differ from recorded hashes")
    summary = f"Recorded Focal libxml2 release matches {channel} inventory."
    deadline = dt.datetime.fromisoformat(evidence["publicAfter"])
    start = dt.datetime.fromisoformat(evidence["sponsorPublishedAt"])
    if (deadline.utcoffset() != dt.timedelta(0) or start.utcoffset() != dt.timedelta(0)
            or deadline - start != dt.timedelta(hours=168)):
        raise ValueError("recorded libxml2 sponsor window is invalid")
    if channel == "early":
        if release.get("public_after") != evidence["publicAfter"]:
            raise ValueError("early libxml2 inventory deadline differs from the recorded sponsor window")
        if release["state"] == "public":
            summary += " It is marked public."
        elif now >= deadline:
            summary += " It is due for promotion."
        else:
            summary += " It is within its sponsor window."
    active_ids = healthy_snapshot_release_ids(inventory["active_snapshot"], channel, "focal", "amd64")
    if active_ids is None:
        summary += f" No healthy {channel} snapshot was reported."
    elif release_id not in active_ids:
        summary += f" The active {channel} snapshot omits it."
    else:
        summary += f" It is in the active {channel} snapshot."
    if release["state"] == "public" and now < deadline:
        raise PrematurePublicInventory(
            f"{summary} Libxml2 inventory reports public state before the recorded sponsor deadline.")
    return summary


def sponsor_promotion_status(releases, now, suite, architecture):
    pending = active = due = unknown = 0
    for release in releases:
        if release["state"] != "sponsor-period":
            continue
        deadline = release.get("public_after")
        if deadline == PENDING_SPONSOR_DEADLINE:
            pending += 1
        elif not isinstance(deadline, str) or not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?"
                r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
                deadline):
            unknown += 1
        else:
            try:
                when = dt.datetime.fromisoformat(deadline.replace("Z", "+00:00"))
            except ValueError:
                unknown += 1
                continue
            if when <= now:
                due += 1
            else:
                active += 1
    return (f"Sponsor promotion in {suite}/{architecture} inventory: {pending} awaiting clock, {active} within window, "
            f"{due} due, {unknown} with unrecognized deadlines")


def validate_release(release, suite="focal", architecture="amd64"):
    validate_snapshot_target(suite, architecture)
    distribution = "ubuntu" if suite in ("focal", "jammy") else "debian"
    target = re.escape(f"{distribution}-{suite}-{architecture}")
    tag_pattern = rf"getpatched/(?:{target}/)?[A-Za-z0-9.+~-]+"
    sources = {"libxml2", "libarchive", "libpng1.6", "libgit2", "tiff", "poppler", "c-ares", "brotli"}
    if suite in ("bookworm", "trixie"):
        sources.update({"expat", "python-msgpack"})
    if suite == "trixie":
        sources.add("curl")
    if (not isinstance(release, dict) or not isinstance(release.get("id"), str) or
            not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,100}", release["id"]) or
            release.get("state") not in ("public", "sponsor-period") or
            release.get("repository") not in [f"getpatched/packaging-{name}" for name in sources] or
            not re.fullmatch(tag_pattern, str(release.get("tag", ""))) or
            not re.fullmatch(r"[a-f0-9]{40}", str(release.get("source_commit", "")))):
        raise ValueError("release inventory contains an invalid pilot package record")
    for field in ("required_assets", "source_assets"):
        assets = release.get(field)
        if not isinstance(assets, list) or not assets:
            raise ValueError(f"release inventory has no {field}")
        names = set()
        for asset in assets:
            if (not isinstance(asset, dict) or not isinstance(asset.get("name"), str)
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~-]*", asset["name"]) or
                    not re.fullmatch(r"[a-f0-9]{64}", str(asset.get("sha256", ""))) or asset["name"] in names):
                raise ValueError(f"release inventory has an invalid {field} entry")
            names.add(asset["name"])
    if not any(asset["name"].endswith(".deb") for asset in release["required_assets"]):
        raise ValueError("release inventory has no binary package")
    if not any(asset["name"].endswith(".dsc") for asset in release["source_assets"]):
        raise ValueError("release inventory has no Debian source descriptor")


def public_asset_url(endpoint, release, asset):
    source = release["repository"].split("/", 1)[1].removeprefix("packaging-")
    path = f"/pool/main/{source[0]}/{source}/{asset['name']}"
    request = urllib.request.Request(endpoint + path, method="GET")
    try:
        with PUBLISH.open_without_redirect(request, timeout=60):
            raise RuntimeError("public pool asset lookup did not redirect to an immutable GitHub Release asset")
    except urllib.error.HTTPError as error:
        if error.code not in (301, 302, 303, 307, 308):
            raise
        with error:
            destination = error.headers.get("Location", "")
    parsed = urllib.parse.urlsplit(destination)
    owner, repository = release["repository"].split("/")
    prefix = f"/{owner}/{repository}/releases/download/"
    if parsed.scheme != "https" or parsed.hostname != "github.com" or not parsed.path.startswith(prefix) or parsed.username or parsed.password or parsed.fragment:
        raise RuntimeError("public pool route returned a URL outside the expected GitHub repository release")
    return destination


def open_release_asset(endpoint, channel, release, asset, private_binary):
    if private_binary:
        url = (f"{endpoint}/internal/repository-snapshots/{channel}/releases/"+
               f"{urllib.parse.quote(release['id'], safe='')}/assets/{urllib.parse.quote(asset['name'], safe='')}")
        return PUBLISH.open_without_redirect(urllib.request.Request(url, headers=request_headers()), timeout=180)
    url = public_asset_url(endpoint, release, asset)
    return urllib.request.build_opener().open(urllib.request.Request(url), timeout=180)


def write_verified_asset(response, asset, target):
    total = 0
    digest = hashlib.sha256()
    declared = response.headers.get("Content-Length")
    if declared is not None and (not declared.isdigit() or int(declared) > MAX_ASSET_BYTES):
        raise ValueError("package asset exceeds the 64 MiB limit")
    with target.open("xb") as output:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_ASSET_BYTES:
                raise ValueError("package asset exceeds the 64 MiB limit")
            digest.update(chunk)
            output.write(chunk)
    if declared is not None and total < int(declared):
        raise ConnectionError("package asset transfer ended before Content-Length")
    if not total or digest.hexdigest() != asset["sha256"]:
        raise ValueError(f"downloaded package asset did not match its release SHA-256: {asset['name']}")


def download_asset(endpoint, channel, release, asset, target, *, private_binary=False):
    # Use a fresh temporary file for each read. A failed transfer must never
    # become a pool file or overwrite an existing verified file.
    for attempt in range(ASSET_DOWNLOAD_ATTEMPTS):
        with tempfile.TemporaryDirectory(prefix=".snapshot-asset-", dir=target.parent) as temporary:
            candidate = Path(temporary) / "asset"
            try:
                with open_release_asset(endpoint, channel, release, asset, private_binary) as response:
                    write_verified_asset(response, asset, candidate)
            except urllib.error.HTTPError as error:
                error.close()
                reason = f"HTTP {error.code}"
                # The Worker uses these statuses for stored release identity and checksum failures.
                gateway_error = urllib.parse.urlsplit(error.url).hostname == urllib.parse.urlsplit(endpoint).hostname
                retryable = (error.code in TRANSIENT_ASSET_STATUSES and
                             not (gateway_error and error.code in GATEWAY_VALIDATION_STATUSES))
            except urllib.error.URLError as error:
                reason = "connection failed"
                cause = error.reason
                retryable = (isinstance(cause, INTERRUPTED_ASSET_READ) or
                             isinstance(cause, socket.gaierror) and cause.errno == socket.EAI_AGAIN)
            except INTERRUPTED_ASSET_READ:
                reason = "transfer interrupted"
                retryable = True
            else:
                os.link(candidate, target)
                return
        if not retryable or attempt == ASSET_DOWNLOAD_ATTEMPTS - 1:
            raise RuntimeError(f"could not download snapshot asset {asset['name']}: {reason}") from None
        time.sleep(2 ** attempt)


def index_manifest(repository, suite="focal"):
    dist = repository / "dists" / suite
    files = []
    for path in sorted(dist.rglob("*")):
        if path.is_symlink():
            raise ValueError("generated repository metadata contains a symbolic link")
        if not path.is_file():
            continue
        relative = path.relative_to(repository).as_posix()
        data = path.read_bytes()
        files.append({"path": relative, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    return files


def register_unsigned_build(endpoint, channel, snapshot_id, release_ids, repository, suite="focal", architecture="amd64", *, inventory=None):
    files = index_manifest(repository, suite)
    if any(path in {f"dists/{suite}/InRelease", f"dists/{suite}/Release.gpg"} for path in (item["path"] for item in files)):
        raise ValueError("unsigned snapshot unexpectedly contains signature files")
    base = f"{endpoint}/internal/repository-snapshot-builds/{channel}"
    manifest = {"id": snapshot_id, "suite": suite, "architecture": architecture, "release_ids": release_ids, "files": files}
    if inventory is not None and "active_pointer_etag" in inventory:
        manifest["active_pointer_etag"] = inventory["active_pointer_etag"]
    status, _ = PUBLISH.call(base, "POST", body=manifest)
    if status not in (200, 201):
        raise RuntimeError(f"snapshot build registration returned unexpected HTTP {status}")
    for item in files:
        path = urllib.parse.quote(item["path"], safe="/")
        status, _ = PUBLISH.call(f"{base}/{snapshot_id}/files/{path}", "PUT", body=(repository / item["path"]).read_bytes(), content_type="application/octet-stream")
        if status not in (200, 201):
            raise RuntimeError(f"snapshot build upload returned unexpected HTTP {status}: {item['path']}")
    return len(files)


def assemble_channel(endpoint, channel, work_root, *, suite="focal", architecture="amd64", force_refresh=False):
    validate_snapshot_target(suite, architecture)
    inventory_started_at = dt.datetime.now(dt.timezone.utc)
    inventory = fetch_inventory(endpoint, channel, suite, architecture)
    releases = inventory["releases"]
    for release in releases:
        validate_release(release, suite, architecture)
    if channel == "public":
        releases = [release for release in releases if release["state"] == "public"]
    elif channel == "early":
        releases = [release for release in releases if release["state"] in {"public", "sponsor-period"}]
    if not releases:
        if inventory.get("active_snapshot") is not None:
            raise RuntimeError(f"no currently eligible releases for {channel} channel, but an active snapshot still exists")
        return {"channel": channel, "suite": suite, "architecture": architecture, "unchanged": True,
                "snapshot_build": None, "release_count": 0, "index_count": 0, "file_count": 0}
    if not force_refresh and snapshot_inventory_matches(releases, inventory.get("active_snapshot"), channel, suite, architecture):
        return {"channel": channel, "suite": suite, "architecture": architecture, "unchanged": True,
                "snapshot_build": None, "release_count": len(releases), "index_count": 0, "file_count": 0}
    repository = work_root / f"{channel}-{suite}-{architecture}"
    repository.mkdir(parents=True, exist_ok=False)
    release_ids = []
    for release in releases:
        source = release["repository"].split("/", 1)[1].removeprefix("packaging-")
        pool = repository / "pool" / "main" / source[0] / source
        pool.mkdir(parents=True, exist_ok=True)
        for asset in release["required_assets"]:
            if not asset["name"].endswith(".deb"):
                continue
            download_asset(endpoint, channel, release, asset, pool / asset["name"],
                           private_binary=(channel == "early" and release["state"] == "sponsor-period"))
        for asset in release["source_assets"]:
            if asset["name"] in GENERATOR.PROVENANCE_SIDECAR_NAMES:
                # The immutable source release stores these per release. The APT pool is shared across revisions.
                continue
            target = pool / asset["name"]
            if target.exists():
                digest = hashlib.sha256(target.read_bytes()).hexdigest()
                if digest != asset["sha256"]:
                    raise ValueError(f"conflicting repository assets share the pool path: {asset['name']}")
                continue
            download_asset(endpoint, channel, release, asset, target)
        release_ids.append(release["id"])
    result = GENERATOR.generate(repository, suite, architecture, "main", "GetPatched maintained packages")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    if not re.fullmatch(r"[0-9]{1,20}", run_id):
        raise RuntimeError("GitHub Actions run identity is required for immutable snapshot ids")
    snapshot_id = snapshot_id_prefix(suite, architecture) + inventory_started_at.strftime("%Y%m%dT%H%M%S") + "-r" + run_id + "-" + channel
    count = register_unsigned_build(endpoint, channel, snapshot_id, release_ids, repository, suite, architecture, inventory=inventory)
    return {"channel": channel, "suite": suite, "architecture": architecture, "unchanged": False,
            "snapshot_build": snapshot_id, "release_count": len(release_ids), "index_count": len(result["indexes"]), "file_count": count}


def assemble_targets(endpoint, *, force_refresh=False):
    snapshot_ids = []
    failed_suites = []
    for suite in SUPPORTED_SNAPSHOT_TARGETS:
        try:
            with tempfile.TemporaryDirectory(prefix=f"getpatched-{suite}-") as temporary:
                root = Path(temporary)
                results = [assemble_channel(endpoint, channel, root, suite=suite, force_refresh=force_refresh)
                           for channel in ("public", "early")]
        except (OSError, http.client.HTTPException, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
            print(f"Snapshot assembly failed for {suite}: {error}", file=sys.stderr, flush=True)
            failed_suites.append(suite)
            continue
        for result in results:
            print(json.dumps(result, sort_keys=True), flush=True)
            if result["snapshot_build"]:
                snapshot_ids.append({key: result[key] for key in ("suite", "architecture", "channel", "snapshot_build")})
    return snapshot_ids, failed_suites


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default=os.environ.get("GETPATCHED_RELEASE_ENDPOINT", "https://repo.getpatched.dev"))
    parser.add_argument("--channel", choices=("public", "early", "both"), default="both")
    parser.add_argument("--suite", choices=tuple(SUPPORTED_SNAPSHOT_TARGETS), default="focal",
                        help="Ubuntu or Debian suite to publish")
    parser.add_argument("--architecture", choices=("amd64",), default="amd64")
    parser.add_argument("--force-refresh", action="store_true", help="rebuild even when the eligible release set matches the healthy active snapshot")
    parser.add_argument("--inventory-only", action="store_true", help="check authenticated inventory without staging indexes")
    parser.add_argument("--check-libxml2-public", action="store_true", help="compare Focal inventory with the recorded libxml2 digests and sponsor deadline")
    parser.add_argument("--workflow-output", type=Path, help="assemble every supported suite and write job outputs")
    args = parser.parse_args()
    if args.workflow_output and (args.inventory_only or args.channel != "both"):
        parser.error("--workflow-output requires both channels in publication mode")
    if args.check_libxml2_public and (not args.inventory_only or args.suite != "focal" or args.channel == "early"):
        parser.error("--check-libxml2-public requires Focal public inventory")
    PUBLISH.validate_identity()
    endpoint = args.endpoint.rstrip("/")
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme != "https" or parsed.hostname != "repo.getpatched.dev" or parsed.path or parsed.query or parsed.fragment:
        raise SystemExit("snapshot endpoint must be the configured HTTPS repo.getpatched.dev gateway")
    channels = ("public", "early") if args.channel == "both" else (args.channel,)
    if args.inventory_only:
        failures = []
        for channel in channels:
            try:
                inventory = fetch_inventory(endpoint, channel, args.suite, args.architecture)
                print(inventory_status(inventory, channel, args.suite, args.architecture))
            except (OSError, http.client.HTTPException, RuntimeError, ValueError):
                if not args.check_libxml2_public:
                    raise
                print(f"Authenticated {channel} Focal inventory could not be read or validated.")
                failures.append(channel)
                continue
            if args.check_libxml2_public:
                try:
                    print(libxml2_inventory_status(inventory, channel, dt.datetime.now(dt.timezone.utc)))
                except PrematurePublicInventory as error:
                    print(error)
                    failures.append(channel)
                except (OSError, KeyError, TypeError, ValueError):
                    print(f"Exact {channel} Focal libxml2 inventory did not match the recorded release or deadline.")
                    failures.append(channel)
            if channel == "early":
                print(sponsor_promotion_status(inventory["releases"], dt.datetime.now(dt.timezone.utc),
                                               args.suite, args.architecture))
        if failures:
            raise SystemExit(f"Focal libxml2 inventory verification failed for {', '.join(failures)}")
        return
    if args.workflow_output:
        snapshot_ids, failed_suites = assemble_targets(endpoint, force_refresh=args.force_refresh)
        with args.workflow_output.open("a") as output:
            output.write(f"snapshot_ids={json.dumps(snapshot_ids, separators=(',', ':'))}\n")
            output.write(f"failed_suites={json.dumps(failed_suites, separators=(',', ':'))}\n")
        return
    with tempfile.TemporaryDirectory(prefix="getpatched-repository-build-") as temporary:
        root = Path(temporary)
        results = []
        for channel in channels:
            results.append(assemble_channel(endpoint, channel, root, suite=args.suite, architecture=args.architecture,
                                            force_refresh=args.force_refresh))
        for result in results:
            print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
