#!/usr/bin/env python3
"""Upload only a hash-matched post-run rebuild to the authenticated release Worker."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "scripts"))
from platform_policy import package_target_policy, target_profile

PUBLISH_SPEC = importlib.util.spec_from_file_location("getpatched_snapshot_publisher", ROOT / "scripts" / "publish-apt-snapshot.py")
PUBLISH = importlib.util.module_from_spec(PUBLISH_SPEC)
PUBLISH_SPEC.loader.exec_module(PUBLISH)


def validate_endpoint(value):
    endpoint = value.rstrip("/")
    parsed = urllib.parse.urlsplit(endpoint)
    if (parsed.scheme != "https" or parsed.hostname != "repo.getpatched.dev" or parsed.port not in (None, 443) or
            parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment):
        raise ValueError("release endpoint must be the configured HTTPS repo.getpatched.dev gateway")
    return endpoint


def call(endpoint, method, body=None, path=None):
    data = body
    content_type = None
    if path is not None:
        data = path.read_bytes()
        content_type = "application/vnd.debian.binary-package"
    elif body is not None:
        data = json.dumps(body, separators=(",", ":")).encode()
        content_type = "application/json"

    rate_limit_delay = 0
    for attempt in range(5):
        delay = 2 ** attempt
        try:
            headers = {"Authorization": "Bearer " + PUBLISH.request_token(), "User-Agent": "GetPatched-Private-Staging/1.0"}
            if content_type:
                headers["Content-Type"] = content_type
            if path is not None:
                headers["Content-Length"] = str(len(data))
            request = urllib.request.Request(endpoint, data=data, headers=headers, method=method)
            with PUBLISH.open_without_redirect(request, timeout=300) as response:
                return response.status, json.load(response) if "json" in response.headers.get("content-type", "") else None
        except urllib.error.HTTPError as error:
            with error:
                if 300 <= error.code < 400:
                    raise RuntimeError(f"private staging refused an HTTP {error.code} redirect") from None
                if error.code == 412 and method == "POST":
                    raise RuntimeError(
                        "release repository protection check failed: check immutable releases and the Worker release credential's "
                        "repository scope and Administration read permission. Confirm the source-tag ruleset exposes an "
                        "empty bypass_actors list to that credential and any existing source-release tag points to "
                        "the verified commit. If the named ruleset restricts tag creation, the exact source tag must "
                        "already exist. See docs/operations-runbook.md"
                    ) from None
                if error.code in (429, 503) and method == "POST":
                    retry_after = error.headers.get("retry-after", "") if error.headers else ""
                    if re.fullmatch(r"[0-9]{1,16}", retry_after):
                        delay = max(delay, int(retry_after))
                        if error.code == 429:
                            rate_limit_delay = max(60, rate_limit_delay * 2, delay)
                            delay = rate_limit_delay
                        if delay > 120 or attempt == 4:
                            raise RuntimeError(f"GitHub asked to pause the release operation. Retry in at least {delay} seconds") from None
                if error.code not in (429, 500, 502, 503, 504) or attempt == 4:
                    raise RuntimeError(f"private staging request returned HTTP {error.code}") from None
        except (urllib.error.URLError, TimeoutError) as error:
            if attempt == 4:
                raise RuntimeError(f"release Worker request failed after retries: {error.reason if isinstance(error, urllib.error.URLError) else error}") from None
        time.sleep(delay)



def validate_binary_candidate(item, architecture, version):
    if item["architecture"] not in (architecture, "all") or item["version"] != version:
        raise RuntimeError("candidate binary version or architecture is inconsistent")
    pattern = r"[a-z0-9][a-z0-9+.-]*_[A-Za-z0-9.+:~+-]+_" + re.escape(item["architecture"]) + r"\.deb"
    if not re.fullmatch(pattern, item["name"]):
        raise RuntimeError("candidate contains an unsafe or unexpected binary filename")


def validate_provenance_candidates(manifest, directory):
    expected_names = {"build-provenance.json", "source-provenance.json"}
    candidates = manifest.get("provenanceFiles")
    if not isinstance(candidates, list) or {item.get("name") for item in candidates if isinstance(item, dict)} != expected_names or len(candidates) != len(expected_names):
        raise RuntimeError("candidate manifest must include both immutable provenance documents")
    directory = Path(directory)
    paths = {}
    documents = {}
    for item in candidates:
        path = directory / item["name"]
        if path.is_symlink() or not path.is_file():
            raise RuntimeError(f"immutable provenance document is missing or not a regular file: {item['name']}")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != item.get("sha256") or path.stat().st_size != item.get("bytes"):
            raise RuntimeError(f"candidate provenance failed local manifest verification: {item['name']}")
        try:
            documents[item["name"]] = json.loads(path.read_text())
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RuntimeError(f"candidate provenance is not valid JSON: {item['name']}") from None
        paths[item["name"]] = path

    package = manifest["source"]
    target = manifest["targetId"]
    commit = manifest["sourceCommit"].lower()
    version = manifest["sourceVersion"]
    policy_digest = manifest["platformPolicySha256"]
    build = documents["build-provenance.json"]
    if "verificationScope" in build:
        raise RuntimeError("Partial build evidence cannot be staged")
    source = documents["source-provenance.json"]
    if (build.get("source") != package or build.get("version") != version or
            str(build.get("sourceCommit", "")).lower() != commit or build.get("targetId") != target or
            build.get("platformPolicySha256") != policy_digest):
        raise RuntimeError("build provenance identity does not match the candidate release")
    if (source.get("source") != package or source.get("packageVersion") != version or
            str(source.get("recipeCommit", "")).lower() != commit or source.get("targetId") != target or
            source.get("platformPolicySha256") != policy_digest):
        raise RuntimeError("source provenance identity does not match the candidate release")
    return candidates, paths


def load_verified_policy(path, manifest):
    policy_bytes = Path(path).read_bytes()
    if hashlib.sha256(policy_bytes).hexdigest() != manifest.get("platformPolicySha256"):
        raise RuntimeError("platform policy does not match the verified candidate digest")
    return json.loads(policy_bytes)


def load_vendor_apt_report(directory, manifest, manifest_bytes):
    report = json.loads((Path(directory) / f"{manifest['targetId']}.json").read_text())
    expected = {"source": manifest["source"], "version": manifest["sourceVersion"],
                "sourceCommit": manifest["sourceCommit"], "manifestSha256": hashlib.sha256(manifest_bytes).hexdigest()}
    if (any(report.get("candidate", {}).get(key) != value for key, value in expected.items())
            or report.get("targetId") != manifest["targetId"]
            or report.get("platformPolicySha256") != manifest["platformPolicySha256"]):
        raise RuntimeError("stock APT report does not match the verified candidate manifest")
    return report


def publish_with_progress(endpoint, release_id, action, asset_count):
    for _ in range(max(240, asset_count + 1)):
        status, published = call(f"{endpoint}/internal/releases/{release_id}/{action}", "POST", body={})
        if status in (200, 201) and isinstance(published, dict):
            return published
        if status != 202 or not isinstance(published, dict) or published.get("publication_in_progress") is not True:
            raise RuntimeError(f"{action} returned unexpected HTTP {status}")
        time.sleep(5)
    raise RuntimeError(f"{action} did not finish within the expected batches")



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay-only", action="store_true", help="resume an existing immutable release without creating a record")
    args = parser.parse_args()
    manifest_bytes = Path(os.environ["CANDIDATE_MANIFEST"]).read_bytes()
    manifest = json.loads(manifest_bytes)
    config = load_verified_policy(os.environ.get("VERIFIED_PLATFORM_POLICY", ROOT / "packages.json"), manifest)
    package = manifest["source"]
    target_id = manifest.get("targetId")
    try:
        profile = target_profile(config, target_id)
        policy = package_target_policy(config, package, target_id)
    except (KeyError, ValueError) as error:
        raise RuntimeError(f"candidate target is not configured: {error}") from error
    if (not profile["repository"]["enabled"]
            or manifest["distribution"] != profile["codename"]
            or manifest["architecture"] != profile["architecture"]):
        raise RuntimeError("candidate target is configured for builds but not enabled for repository publication")
    if manifest["sourceCommit"] != os.environ.get("SOURCE_COMMIT", manifest["sourceCommit"]):
        raise RuntimeError("candidate source commit does not match the completed build")
    candidates = manifest["packages"]
    source_candidates = manifest.get("sourceFiles", [])
    if not source_candidates or not any(item["name"].endswith(".dsc") for item in source_candidates):
        raise RuntimeError("candidate manifest must include the complete Debian source package")
    if not candidates or {item["package"] for item in candidates} != set(policy["binaryPackages"]):
        raise RuntimeError("candidate binary package set does not match the approved package policy")
    for item in candidates:
        validate_binary_candidate(item, profile["architecture"], manifest["sourceVersion"])
        binary = Path(os.environ["BINARY_DIRECTORY"]) / item["name"]
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        if digest != item["sha256"] or binary.stat().st_size != item["bytes"]:
            raise RuntimeError(f"candidate binary failed local manifest verification: {item['name']}")
    source_directory = Path(os.environ.get("SOURCE_DIRECTORY", Path(os.environ["CANDIDATE_MANIFEST"]).parent / "source"))
    for item in source_candidates:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+~-]*", item["name"]):
            raise RuntimeError("candidate contains an unsafe source filename")
        source_file = source_directory / item["name"]
        digest = hashlib.sha256(source_file.read_bytes()).hexdigest()
        if digest != item["sha256"] or source_file.stat().st_size != item["bytes"]:
            raise RuntimeError(f"candidate source file failed local manifest verification: {item['name']}")

    provenance_directory = Path(os.environ.get("PROVENANCE_DIRECTORY", Path(os.environ["CANDIDATE_MANIFEST"]).parent))
    provenance_candidates, provenance_paths = validate_provenance_candidates(manifest, provenance_directory)
    source_asset_candidates = source_candidates + provenance_candidates
    source_asset_paths = {item["name"]: source_directory / item["name"] for item in source_candidates}
    source_asset_paths.update(provenance_paths)

    endpoint = validate_endpoint(os.environ["GETPATCHED_RELEASE_ENDPOINT"])
    source_repo = f"getpatched/packaging-{package}"
    release_id = f"{package}-{target_id}-{manifest['sourceVersion'].lower()}"
    release_id = "-".join(filter(None, re.split(r"[^a-z0-9]+", release_id)))
    assets = [{"name": item["name"], "sha256": item["sha256"]} for item in candidates]
    registration = {
        "id": release_id,
        "repository": source_repo,
        "tag": f"getpatched/{target_id}/{manifest['sourceVersion']}",
        "target_id": target_id,
        "source_commit": manifest["sourceCommit"],
        "platform_policy_sha256": manifest["platformPolicySha256"],
        "sponsor_delay_hours": policy["releaseAccess"]["sponsorDelayHours"],
        **({"channel_terms_sha256": policy["releaseAccess"]["termsSha256"]}
           if "termsSha256" in policy["releaseAccess"] else
           {"early_binary_license_id": policy["releaseAccess"]["earlyBinaryLicenseId"]}),
        "public_contribution_spdx": config["licenses"]["publicContributions"]["spdx"],
        "verification_run_id": int(os.environ["VERIFICATION_RUN_ID"]),
        "required_assets": assets,
        "source_assets": [{"name": item["name"], "sha256": item["sha256"]} for item in source_asset_candidates],
    }
    route = "/internal/releases/replay" if args.replay_only else "/internal/releases"
    if not args.replay_only:
        registration["vendor_apt"] = load_vendor_apt_report(os.environ["VENDOR_APT_REPORT"], manifest, manifest_bytes)
    status, saved = call(endpoint + route, "POST", body=registration)
    allowed_statuses = (200,) if args.replay_only else (200, 201)
    if status not in allowed_statuses or not isinstance(saved, dict) or (args.replay_only and saved.get("replay") is not True):
        raise RuntimeError(f"release registration returned unexpected HTTP {status}")
    publication_state = saved.get("state")
    if saved.get("state") == "prepared":
        for item in candidates:
            path = Path(os.environ["BINARY_DIRECTORY"]) / item["name"]
            status, _ = call(f"{endpoint}/internal/releases/{release_id}/assets/{urllib.parse.quote(item['name'])}", "PUT", path=path)
            if status not in (200, 201):
                raise RuntimeError(f"private R2 staging returned unexpected HTTP {status}")
        for item in source_asset_candidates:
            path = source_asset_paths[item["name"]]
            status, _ = call(f"{endpoint}/internal/releases/{release_id}/source-assets/{urllib.parse.quote(item['name'])}", "PUT", path=path)
            if status not in (200, 201):
                raise RuntimeError(f"public source R2 staging returned unexpected HTTP {status}")
    elif saved.get("state") not in ("sponsor-period", "public"):
        raise RuntimeError("release Worker returned an unknown state")
    source_publication = publish_with_progress(endpoint, release_id, "publish-sources", len(source_asset_candidates))
    if not source_publication.get("source_release_tag"):
        raise RuntimeError("public source release did not return its tag")
    if policy["releaseAccess"]["sponsorDelayHours"] == 168 and saved.get("state") == "prepared":
        publication = publish_with_progress(endpoint, release_id, "publish-sponsor", len(candidates))
        if publication.get("state") != "sponsor-period":
            raise RuntimeError("sponsor publication did not enter the private state")
        publication_state = "sponsor-period (waiting for early APT snapshot)" if publication.get("sponsor_clock_pending") else publication["state"]
    elif policy["releaseAccess"]["sponsorDelayHours"] == 0 and saved.get("state") == "prepared":
        published = publish_with_progress(endpoint, release_id, "publish-now", len(candidates))
        if published.get("state") != "public":
            raise RuntimeError("immediate public release did not reach the public state")
        publication_state = published["state"]
    print(f"{package} {manifest['sourceVersion']}: {publication_state}; {len(candidates)} hash-verified binaries, {len(source_candidates)} Debian source files, and {len(provenance_candidates)} immutable provenance documents")


if __name__ == "__main__":
    main()
