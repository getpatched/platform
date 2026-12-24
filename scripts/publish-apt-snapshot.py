#!/usr/bin/env python3
"""Verify and atomically publish a signed target-specific APT snapshot to the Worker."""
import argparse
import hashlib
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

MAX_FILES = 256
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
SUPPORTED_TARGETS = {"focal": {"amd64"}, "jammy": {"amd64"}, "bookworm": {"amd64"}, "trixie": {"amd64"}}


def required_files(suite, architecture):
    if architecture not in SUPPORTED_TARGETS.get(suite, set()):
        raise ValueError("repository snapshot target is not enabled for this suite and architecture")
    return {
        f"dists/{suite}/Release", f"dists/{suite}/InRelease", f"dists/{suite}/Release.gpg",
        f"dists/{suite}/main/binary-{architecture}/Packages", f"dists/{suite}/main/binary-{architecture}/Packages.gz", f"dists/{suite}/main/binary-{architecture}/Packages.xz",
        f"dists/{suite}/main/source/Sources", f"dists/{suite}/main/source/Sources.gz", f"dists/{suite}/main/source/Sources.xz",
        "getpatched-archive-keyring.gpg",
    }


REQUIRED = required_files("focal", "amd64")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, request, file_pointer, code, message, headers):
        raise urllib.error.HTTPError(request.full_url, code, "redirect refused", headers, file_pointer)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def open_without_redirect(request, timeout):
    opener = urllib.request.build_opener(NoRedirect())
    opener.addheaders = [("User-Agent", "GetPatched-APT-Snapshot/1.0")]
    return opener.open(request, timeout=timeout)


def validate_identity():
    required = ("ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    event = os.environ.get("GITHUB_EVENT_NAME")
    if os.environ.get("GITHUB_ACTIONS") != "true" or event not in {"workflow_run", "schedule", "workflow_dispatch"} or any(not os.environ.get(name) for name in required):
        raise RuntimeError("GitHub Actions OIDC is not available to this job")
    if os.environ.get("GITHUB_REPOSITORY") != "getpatched/platform" or os.environ.get("GITHUB_REF") != "refs/heads/main":
        raise RuntimeError("snapshot publication is restricted to getpatched/platform on main")
    workflow = os.environ.get("GITHUB_WORKFLOW_REF", "")
    allowed_workflows = {
        "workflow_run": "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main",
        "schedule": "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main",
        "workflow_dispatch": "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main",
    }
    if workflow != allowed_workflows[event]:
        raise RuntimeError("snapshot publication is restricted to a protected GetPatched workflow")
    github_oidc_url()


def github_oidc_url():
    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
    token_host = urllib.parse.urlsplit(url)
    if (token_host.scheme != "https" or not token_host.hostname or not token_host.hostname.endswith(".actions.githubusercontent.com")
            or token_host.port not in (None, 443) or token_host.username or token_host.password or token_host.fragment):
        raise RuntimeError("GitHub OIDC request URL is not on the GitHub Actions token service")
    return url


def snapshot_files(repository, suite="focal", architecture="amd64"):
    repository = Path(repository).resolve(strict=True)
    required = required_files(suite, architecture)
    paths = []
    for candidate in (repository / f"dists/{suite}").rglob("*"):
        if candidate.is_symlink():
            raise ValueError(f"snapshot contains a symbolic link: {candidate}")
        if candidate.is_file():
            paths.append((candidate.relative_to(repository).as_posix(), candidate))
    keyring = repository / "getpatched-archive-keyring.gpg"
    if keyring.is_symlink() or not keyring.is_file():
        raise ValueError("snapshot is missing a regular public archive key")
    paths.append((keyring.relative_to(repository).as_posix(), keyring))
    if not required.issubset({path for path, _ in paths}) or len(paths) > MAX_FILES:
        raise ValueError(f"snapshot is missing required {suite} indexes/signatures or has too many files")
    total = 0
    manifest = []
    for relative, path in sorted(paths):
        if not re.fullmatch(rf"dists/{re.escape(suite)}/(?:[A-Za-z0-9][A-Za-z0-9._+~-]*/)*[A-Za-z0-9][A-Za-z0-9._+~-]*|getpatched-archive-keyring\.gpg", relative):
            raise ValueError(f"snapshot contains an unsafe path: {relative}")
        size = path.stat().st_size
        if size <= 0 or size > MAX_FILE_BYTES:
            raise ValueError(f"snapshot file size is outside the allowed range: {relative}")
        total += size
        if total > MAX_TOTAL_BYTES:
            raise ValueError("snapshot exceeds the 128 MiB total size limit")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest.append({"path": relative, "size": size, "sha256": digest})
    return repository, manifest


def verify_release_indexes(repository, suite="focal"):
    repository = Path(repository)
    dist = repository / "dists" / suite
    release = (dist / "Release").read_bytes()
    entries = {}
    in_sha256 = False
    for line in release.decode("utf-8").splitlines():
        if line == "SHA256:":
            in_sha256 = True
            continue
        if in_sha256 and line and not line[0].isspace():
            break
        if not in_sha256 or not line.strip():
            continue
        digest, size_text, relative = line.split()
        if not re.fullmatch(r"[a-f0-9]{64}", digest) or relative in entries:
            raise ValueError("Release contains an invalid or duplicate SHA256 entry")
        size = int(size_text)
        target = (dist / relative).resolve()
        if not target.is_relative_to(dist.resolve()) or not target.is_file():
            raise ValueError(f"Release references a missing or unsafe index: {relative}")
        data = target.read_bytes()
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Release SHA256 does not match its index: {relative}")
        entries[relative] = digest
    if not entries:
        raise ValueError("Release metadata has no SHA256 index entries")
    return release


def verify_release(repository, expected_fingerprint, suite="focal"):
    if not isinstance(expected_fingerprint, str) or not re.fullmatch(r"(?:[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})", expected_fingerprint):
        raise ValueError("a configured 40- or 64-character archive primary-key fingerprint is required")
    expected_fingerprint = expected_fingerprint.upper()
    repository = Path(repository)
    dist = repository / "dists" / suite
    release = verify_release_indexes(repository, suite)

    with tempfile.TemporaryDirectory(prefix="getpatched-snapshot-verify-") as temporary:
        home = Path(temporary) / "gnupg"
        home.mkdir(mode=0o700)
        env = {**os.environ, "GNUPGHOME": str(home)}
        keyring = repository / "getpatched-archive-keyring.gpg"
        imported = subprocess.run(["gpg", "--batch", "--no-autostart", "--import", str(keyring)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if imported.returncode != 0:
            detail = imported.stderr.decode("utf-8", errors="replace")[:1000]
            raise ValueError(f"published archive key could not be imported by GnuPG: {detail}")
        listed = subprocess.run(["gpg", "--batch", "--no-autostart", "--with-colons", "--fingerprint", "--list-keys"], check=True, env=env, capture_output=True, text=True).stdout
        fingerprints = set()
        primary_fingerprints = set()
        awaiting_primary_fingerprint = False
        for line in listed.splitlines():
            if line.startswith("pub:"):
                awaiting_primary_fingerprint = True
            elif line.startswith("sub:"):
                awaiting_primary_fingerprint = False
            elif line.startswith("fpr:"):
                fingerprint = line.split(":")[9].upper()
                fingerprints.add(fingerprint)
                if awaiting_primary_fingerprint:
                    primary_fingerprints.add(fingerprint)
                    awaiting_primary_fingerprint = False
        if expected_fingerprint not in primary_fingerprints:
            raise ValueError("published archive key does not match the configured primary-key fingerprint")
        inrelease = subprocess.run(["gpg", "--batch", "--no-autostart", "--status-fd", "2", "--decrypt", str(dist / "InRelease")], check=True, env=env, capture_output=True)
        detached = subprocess.run(["gpg", "--batch", "--no-autostart", "--status-fd", "2", "--verify", str(dist / "Release.gpg"), str(dist / "Release")], check=True, env=env, capture_output=True)
        if inrelease.stdout != release:
            raise ValueError("InRelease signed payload differs from Release")
        for result in (inrelease, detached):
            status = result.stderr.decode("utf-8", errors="replace")
            valid_signatures = re.findall(r"\[GNUPG:\] VALIDSIG ([A-F0-9]{40,64})(?: [^\n]*)?", status)
            signer_fingerprints = [signature.upper() for signature in valid_signatures]
            primary_signers = re.findall(r"\[GNUPG:\] VALIDSIG [A-F0-9]{40,64} (?:[^\n]* )?([A-F0-9]{40,64})$", status, re.MULTILINE)
            trusted_signatures = [fingerprint.upper() for fingerprint in primary_signers if fingerprint.upper() == expected_fingerprint]
            # GnuPG also reports VALIDSIG for expired and revoked keys. Only GOODSIG excludes them.
            if (len(valid_signatures) != 1 or len(trusted_signatures) != 1
                    or not re.search(r"^\[GNUPG:\] GOODSIG ", status, re.MULTILINE)):
                raise ValueError("APT Release signature is not valid under the published archive key")


def request_token():
    url = github_oidc_url()
    separator = "&" if "?" in url else "?"
    url += separator + urllib.parse.urlencode({"audience": "getpatched-release-gateway"})
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
    with open_without_redirect(request, timeout=20) as response:
        payload = json.load(response)
    token = payload.get("value") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token:
        raise RuntimeError("GitHub did not issue an OIDC token")
    return token


class SnapshotRegistrationConflict(RuntimeError):
    """A signed registration must be checked before attempting publication again."""

class SnapshotActivationConflict(RuntimeError):
    """A guarded activation must be checked against the current pointer."""


def call(endpoint, method, *, body=None, content_type="application/json", timeout=300):
    headers = {"Authorization": "Bearer " + request_token()}
    data = body
    if isinstance(body, dict):
        data = json.dumps(body, separators=(",", ":")).encode()
    if data is not None:
        headers["Content-Type"] = content_type
        headers["Content-Length"] = str(len(data))
    request = urllib.request.Request(endpoint, data=data, headers=headers, method=method)
    for attempt in range(4):
        try:
            with open_without_redirect(request, timeout=timeout) as response:
                return response.status, json.load(response) if "json" in response.headers.get("content-type", "") else None
        except urllib.error.HTTPError as error:
            error.close()
            if error.code == 409 and error.headers.get("retry-after") == "5" and not endpoint.endswith("/retention"):
                if attempt == 3:
                    raise RuntimeError("snapshot storage lease remained busy after bounded retries") from None
                time.sleep(5)
                continue
            if error.code == 409 and method == "POST" and endpoint.endswith(("/repository-snapshots/public", "/repository-snapshots/early")):
                raise SnapshotRegistrationConflict("repository Worker rejected snapshot registration with HTTP 409") from None
            if error.code in (404, 409) and method == "POST" and endpoint.endswith("/rollback"):
                raise SnapshotActivationConflict(f"repository Worker rejected guarded activation with HTTP {error.code}") from None
            if error.code == 503 and method == "POST" and endpoint.endswith(("/activate", "/rollback")):
                raise RuntimeError("repository Worker returned HTTP 503; read the active pointer before retrying because activation may have committed") from None
            raise RuntimeError(f"repository Worker returned HTTP {error.code}") from None


def activate(base, channel, snapshot_id, *, active_etag=None):
    operation = "activate" if active_etag is None else "rollback"
    body = {} if active_etag is None else {"expected_active_id": snapshot_id, "expected_active_etag": active_etag}
    status, result = call(f"{base}/{snapshot_id}/{operation}", "POST", body=body)
    if (status not in (200, 201) or not isinstance(result, dict) or result.get("id") != snapshot_id or
            result.get("channel") != channel or result.get("active") is not True):
        raise RuntimeError("Worker did not confirm activation of the requested snapshot")


def publish(endpoint, channel, snapshot_id, release_ids, repository, expected_fingerprint, suite="focal", architecture="amd64",
            *, build_manifest=None, signature_files=None):
    if channel not in {"public", "early"} or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{2,79}", snapshot_id):
        raise ValueError("invalid repository channel or snapshot id")
    if architecture not in SUPPORTED_TARGETS.get(suite, set()):
        raise ValueError("repository snapshot target is not enabled for this suite and architecture")
    endpoint_url = urllib.parse.urlsplit(endpoint)
    if endpoint_url.scheme != "https" or endpoint_url.hostname != "repo.getpatched.dev" or endpoint_url.path not in ("", "/") or endpoint_url.username or endpoint_url.password or endpoint_url.query or endpoint_url.fragment:
        raise ValueError("snapshot publication endpoint must be the configured HTTPS repo.getpatched.dev gateway")
    prefix = "focal-" if (suite, architecture) == ("focal", "amd64") else f"{suite}-{architecture}-"
    if not re.fullmatch(re.escape(prefix) + rf"[0-9]{{8}}T[0-9]{{6}}-r[0-9]{{1,20}}-{channel}", snapshot_id):
        raise ValueError("snapshot ID does not match the selected target and channel")
    if not release_ids or len(set(release_ids)) != len(release_ids) or any(not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,100}", item) for item in release_ids):
        raise ValueError("at least one valid release id is required")
    repository, files = snapshot_files(repository, suite, architecture)
    verify_release(repository, expected_fingerprint, suite)
    base = endpoint.rstrip("/") + "/internal/repository-snapshots/" + channel
    manifest = {"id": snapshot_id, "suite": suite, "architecture": architecture, "release_ids": release_ids, "files": files}
    if build_manifest is not None and "active_pointer_etag" in build_manifest:
        manifest["active_pointer_etag"] = build_manifest["active_pointer_etag"]
    if signature_files is not None:
        manifest["signature_files"] = signature_files
    status, _ = call(base, "POST", body=manifest)
    if status not in (200, 201):
        raise RuntimeError(f"snapshot registration returned unexpected HTTP {status}")
    for item in files:
        encoded = urllib.parse.quote(item["path"], safe="/")
        status, _ = call(f"{base}/{snapshot_id}/files/{encoded}", "PUT", body=(repository / item["path"]).read_bytes(), content_type="application/octet-stream")
        if status not in (200, 201):
            raise RuntimeError(f"snapshot upload returned unexpected HTTP {status}: {item['path']}")
    activate(base, channel, snapshot_id)
    return len(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default=os.environ.get("GETPATCHED_RELEASE_ENDPOINT", "https://repo.getpatched.dev"))
    parser.add_argument("--channel", required=True, choices=("public", "early"))
    parser.add_argument("--snapshot-id", required=True)
    parser.add_argument("--release-id", required=True, action="append")
    parser.add_argument("--repository", required=True, type=Path)
    parser.add_argument("--expected-fingerprint", required=True, help="trusted archive primary-key fingerprint (40 or 64 hex characters)")
    parser.add_argument("--suite", choices=tuple(SUPPORTED_TARGETS), default="focal")
    parser.add_argument("--architecture", choices=("amd64",), default="amd64")
    args = parser.parse_args()
    validate_identity()
    count = publish(args.endpoint, args.channel, args.snapshot_id, args.release_id, args.repository, args.expected_fingerprint, args.suite, args.architecture)
    print(f"activated {args.channel} {args.suite}/{args.architecture} snapshot {args.snapshot_id} with {count} verified files")


if __name__ == "__main__":
    main()
