#!/usr/bin/env python3
"""Verify live public APT metadata and prepare an isolated client check."""
import argparse
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
import lzma
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_environment import verify_exact_archive_imports
from debian_versions import debian_version_compare
from platform_policy import apt_inrelease_checksums, apt_source_list, package_archive_profile, target_profile


REPOSITORY = "https://repo.getpatched.dev"
KEY_URL = "https://getpatched.dev/keys/getpatched-archive-key.asc"
SOURCE_PROVENANCE_ASSETS = {"build-provenance.json", "source-provenance.json"}


def run(command):
    try:
        return subprocess.run(command, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        diagnostic = (exc.stderr or exc.stdout or "").strip()[-1500:]
        detail = f": {diagnostic}" if diagnostic else ""
        raise RuntimeError(f"{command[0]} failed with status {exc.returncode}{detail}") from exc


def verify_signature(options, *files):
    """Accept only a good signature. gpgv also succeeds for an expired or revoked key."""
    status = run(["gpgv", *options, "--status-fd", "1", *map(str, files)]).stdout
    if not any(line.startswith("[GNUPG:] GOODSIG ") for line in status.splitlines()):
        raise ValueError(f"{files[0].name} has no good signature from a current archive key")


def fetch(url, destination, *, response_headers=None):
    status_options = ["--fail", "--retry", "5", "--retry-delay", "2"] if response_headers is None else [
        "--disable", "--dump-header", str(response_headers), "--write-out", "%{http_code}",
    ]
    return run(["curl", *status_options, "--silent", "--show-error", "--location", "--max-redirs", "3",
                "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "20",
                "--max-time", "180",
                "--output", str(destination), url]).stdout


def fetch_github_release(api_url, destination, kind, tag):
    headers = destination.with_suffix(".headers")
    context = f"GitHub {kind} release {tag}"
    try:
        status = fetch(api_url, destination, response_headers=headers)
    except RuntimeError as error:
        raise RuntimeError(f"{context} lookup failed: {error}") from error
    if status == "404":
        raise RuntimeError(f"{context} is not available from the anonymous release API (HTTP 404)")
    if status in {"403", "429"}:
        # curl includes the headers of redirects in the file.
        final_headers = headers.read_text(encoding="iso-8859-1").strip().rsplit("\n\n", 1)[-1]
        fields = {name.lower(): value.strip() for line in final_headers.splitlines()[1:]
                  for name, separator, value in [line.partition(":")] if separator}
        remaining = fields.get("x-ratelimit-remaining")
        retry_after = fields.get("retry-after", "")
        try:
            document = json.loads(destination.read_text())
            message = document.get("message", "") if isinstance(document, dict) else ""
        except ValueError:
            message = ""
        limited = isinstance(message, str) and "rate limit" in message.lower()
        if status == "429" or remaining == "0" or retry_after or limited:
            retry = ""
            reset = fields.get("x-ratelimit-reset", "")
            if retry_after.isascii() and retry_after.isdecimal():
                retry = f"; Retry-After {retry_after} seconds"
            elif remaining == "0" and reset.isascii() and reset.isdecimal():
                retry = f"; X-RateLimit-Reset {reset} (UTC Unix time)"
            raise RuntimeError(f"{context} lookup hit the anonymous GitHub API rate limit (HTTP {status}){retry}")
    if status != "200":
        raise RuntimeError(f"{context} lookup failed (HTTP {status})")
    try:
        return json.loads(destination.read_text())
    except ValueError as error:
        raise ValueError(f"{context} returned invalid JSON") from error


def control_fields(block):
    fields = {}
    name = None
    for line in block.splitlines():
        if line.startswith((" ", "\t")) and name:
            if line.strip():
                fields[name] += "\n" + line[1:]
            continue
        label, separator, value = line.partition(":")
        if not separator or label.startswith(("#", "-")) or not re.fullmatch(r"[!-9;-~]+", label):
            raise ValueError("malformed Debian control paragraph")
        name = label.lower()
        if name in fields:
            raise ValueError(f"Debian control paragraph contains a duplicate field: {label}")
        fields[name] = value.strip(" \t")
    return fields


def paragraphs(text):
    for block in re.split(r"\n[ \t]*\n", text.replace("\r\n", "\n").strip("\n")):
        fields = control_fields(block)
        if fields:
            yield fields


def signed_checksum_entries(fields, name, digest_length):
    if name not in fields:
        raise ValueError(f"signed Release metadata has no {name.upper()} section")
    entries = {}
    for line in fields[name].strip().splitlines():
        parts = line.split()
        if len(parts) != 3:
            raise ValueError(f"signed Release has a malformed {name.upper()} entry")
        digest, size, path = parts
        if len(digest) != digest_length or not re.fullmatch(r"[0-9a-f]+", digest) or not re.fullmatch(r"[0-9]+", size):
            raise ValueError(f"signed Release has a malformed {name.upper()} entry")
        if path in entries:
            raise ValueError(f"signed Release repeats {name.upper()} entry: {path}")
        entries[path] = (digest, int(size))
    return entries


def verify_file(url, destination, expected_sha256, expected_size):
    fetch(url, destination)
    data = destination.read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    if len(data) != expected_size or actual != expected_sha256:
        raise ValueError(f"download does not match signed index metadata: {url}")
    return {"url": url, "size": len(data), "sha256": actual}


def verify_index_checksums(checksums, path, data):
    for algorithm, entries in checksums.items():
        if path not in entries:
            continue
        actual = hashlib.new(algorithm, data, usedforsecurity=False).hexdigest(), len(data)
        if actual != entries[path]:
            raise ValueError(f"signed index checksum disagrees for {path} ({algorithm})")


def verify_signed_indexes(suite, architecture, release, directory):
    fields = control_fields(release.rstrip("\n"))
    expected = {"origin": "GetPatched", "label": "getpatched.dev", "suite": suite,
                "codename": suite, "architectures": architecture, "components": "main"}
    for name, value in expected.items():
        if fields.get(name) != value:
            raise ValueError(f"signed Release must declare {name}: {value}")
    if fields.get("acquire-by-hash") != "yes":
        raise ValueError("signed Release does not enable by-hash indexes")
    signed = signed_checksum_entries(fields, "sha256", 64)
    other_checksums = {
        algorithm: signed_checksum_entries(fields, name, length)
        for algorithm, name, length in (("sha512", "sha512", 128), ("sha1", "sha1", 40), ("md5", "md5sum", 32))
        if name in fields
    }
    advertised_paths = set(signed).union(*other_checksums.values())
    indexes = {}
    artifacts = []
    for base in (f"main/binary-{architecture}/Packages", "main/source/Sources"):
        path = base + ".xz"
        if any(index.startswith(base + ".") and index not in (path, base + ".gz")
               for index in advertised_paths):
            raise ValueError(f"signed Release advertises an unsupported index format for {base}")
        if path not in signed:
            raise ValueError(f"signed Release does not list required index {path}")
        if base not in signed:
            raise ValueError(f"signed Release does not list required index {base}")
        for variant, decompress in ((path, lzma.decompress), (base + ".gz", gzip.decompress)):
            if variant not in signed:
                if any(variant in entries for entries in other_checksums.values()):
                    raise ValueError(f"signed Release has no SHA256 entry for advertised index {variant}")
                continue
            digest, size = signed[variant]
            relative = Path(variant)
            destination = directory / relative.name
            url = f"{REPOSITORY}/dists/{suite}/{relative.parent}/by-hash/SHA256/{digest}"
            artifacts.append(verify_file(url, destination, digest, size) | {"path": variant})
            compressed = destination.read_bytes()
            verify_index_checksums(other_checksums, variant, compressed)
            raw = decompress(compressed)
            if (hashlib.sha256(raw).hexdigest(), len(raw)) != signed[base]:
                raise ValueError(f"signed index formats disagree for {base}")
            verify_index_checksums(other_checksums, base, raw)
            if variant == path:
                indexes[path] = raw.decode("utf-8")
    return indexes, artifacts


def verify_release_metadata(suite, keyring, directory):
    base = f"{REPOSITORY}/dists/{suite}"
    inrelease = directory / "InRelease"
    release = directory / "Release"
    signature = directory / "Release.gpg"
    cleartext = directory / "InRelease.cleartext"
    for attempt in range(3):
        # These mutable URLs can cross an activation. Require one matching pair.
        # A retry needs fresh cache keys for all three independently cached URLs.
        query = f"?verification={uuid4().hex}" if attempt else ""
        fetch(f"{base}/InRelease{query}", inrelease)
        fetch(f"{base}/Release{query}", release)
        fetch(f"{base}/Release.gpg{query}", signature)
        cleartext.unlink(missing_ok=True)
        verify_signature(["--output", str(cleartext), "--keyring", str(keyring)], inrelease)
        try:
            verify_signature(["--keyring", str(keyring)], signature, release)
            if cleartext.read_bytes() != release.read_bytes():
                raise ValueError("Release and InRelease authenticate different metadata")
        except (RuntimeError, ValueError):
            if attempt == 2:
                raise
            time.sleep(2)
        else:
            return release.read_text(), {
                "signatureVerified": True,
                "detachedSignatureVerified": True,
                "inReleaseSha256": hashlib.sha256(inrelease.read_bytes()).hexdigest(),
                "releaseSha256": hashlib.sha256(release.read_bytes()).hexdigest(),
                "releaseGpgSha256": hashlib.sha256(signature.read_bytes()).hexdigest(),
            }


def archive_key_fingerprint(show_key, expected):
    primary = []
    awaiting_fingerprint = False
    keys = 0
    for line in show_key.splitlines():
        fields = line.split(":")
        if fields[0] in {"sec", "ssb"}:
            raise ValueError("live archive keyring must contain public key material only")
        if fields[0] == "pub":
            keys += 1
            awaiting_fingerprint = True
        elif fields[0] == "sub":
            awaiting_fingerprint = False
        elif fields[0] == "fpr" and awaiting_fingerprint and len(fields) > 9:
            primary.append(fields[9].upper())
            awaiting_fingerprint = False
    if keys != 1 or primary != [expected] or not re.fullmatch(r"[0-9A-F]{40}", expected):
        raise ValueError("live archive keyring must contain only the independently pinned primary key")
    return primary[0]


def safe_pool_path(path):
    parts = Path(path).parts
    if not path.startswith("pool/") or path.startswith("/") or ".." in parts:
        raise ValueError("APT index contains an unsafe artifact path")
    return quote(path, safe="/-._~")


def source_name(fields):
    value = fields.get("source", fields.get("package", ""))
    return value.split(maxsplit=1)[0] if value else ""


def matches_configured_version(fields, expected_version):
    version = fields.get("version", "")
    epoch_body = version.split(":", 1)
    if len(epoch_body) == 2:
        epoch, body = epoch_body
        if not re.fullmatch(r"[0-9]+", epoch):
            raise ValueError("signed index contains an invalid Debian version")
    else:
        body = version
    upstream, separator, revision = body.rpartition("-")
    if not separator:
        upstream, revision = body, "0"
    upstream_pattern = r"[0-9][0-9A-Za-z.+~:-]*" if len(epoch_body) == 2 else r"[0-9][0-9A-Za-z.+~-]*"
    if not re.fullmatch(upstream_pattern, upstream) or not re.fullmatch(r"[0-9A-Za-z.+~]+", revision):
        raise ValueError("signed index contains an invalid Debian version")
    return debian_version_compare(version, expected_version) == 0


def configured_binary_version(package_records, expected_version):
    versions = {fields.get("version") for fields in package_records}
    if len(versions) != 1 or None in versions or "+getpatched" not in next(iter(versions)):
        raise ValueError("live public binary records do not share one GetPatched version")
    version = next(iter(versions))
    if version != expected_version:
        raise ValueError("live public binary version does not match the configured target version")
    for fields in package_records:
        declared_source = fields.get("source")
        if declared_source is None:
            continue
        parts = declared_source.split(maxsplit=1)
        if not parts or (len(parts) == 2 and parts[1] != f"({version})"):
            raise ValueError("live public binary refers to a different source version")
    return version


def validate_source_binaries(source_record, expected_binaries):
    source_binaries = set(source_record.get("binary", "").replace(",", " ").split())
    if not expected_binaries.issubset(source_binaries):
        raise ValueError("live source record does not declare every configured binary package")
    return source_binaries


def checksum_entries(fields, key, digest_length):
    entries = {}
    for line in fields.get(key, "").splitlines():
        if not line.strip():
            continue
        digest, size, filename = line.split()
        if (len(digest) != digest_length or not re.fullmatch(r"[0-9a-f]+", digest)
                or not size.isdecimal() or filename in entries):
            raise ValueError(f"source descriptor has malformed or duplicate {key} entries")
        entries[filename] = (digest, int(size))
    return entries


def source_descriptor_payload(descriptor):
    descriptor = descriptor.replace("\r\n", "\n")
    begin = "-----BEGIN PGP SIGNED MESSAGE-----\n"
    signature = "-----BEGIN PGP SIGNATURE-----"
    if not descriptor.startswith(begin):
        if "-----BEGIN PGP " in descriptor:
            raise ValueError("source descriptor has an unsupported or incomplete PGP envelope")
        return descriptor, "plain"
    if signature not in descriptor:
        raise ValueError("clear-signed source descriptor is missing its signature block")
    header, body = descriptor[len(begin):].split("\n\n", 1)
    if not any(line.startswith("Hash: ") for line in header.splitlines()):
        raise ValueError("clear-signed source descriptor is missing its hash declaration")
    payload, signature_block = body.split(signature, 1)
    if "-----END PGP SIGNATURE-----" not in signature_block:
        raise ValueError("clear-signed source descriptor has an incomplete signature block")
    cleartext = "\n".join(line[2:] if line.startswith("- ") else line for line in payload.splitlines())
    return cleartext, "clear-signed"


def validate_source_descriptor(source_record, descriptor, source, version, expected_binaries):
    payload, encoding = source_descriptor_payload(descriptor)
    stanzas = list(paragraphs(payload))
    if len(stanzas) != 1:
        raise ValueError("source descriptor must contain exactly one Debian control paragraph")
    dsc = stanzas[0]
    if dsc.get("source") != source or dsc.get("version") != version:
        raise ValueError("retrieved source descriptor identity differs from the signed source index")
    descriptor_binaries = set(dsc.get("binary", "").replace(",", " ").split())
    if not expected_binaries.issubset(descriptor_binaries):
        raise ValueError("retrieved source descriptor does not declare every configured binary")
    dsc_sha = checksum_entries(dsc, "checksums-sha256", 64)
    dsc_md5 = checksum_entries(dsc, "files", 32)
    index_sha = checksum_entries(source_record, "checksums-sha256", 64)
    index_md5 = checksum_entries(source_record, "files", 32)
    dsc_files = [name for name in index_sha if name.endswith(".dsc")]
    if len(dsc_files) != 1:
        raise ValueError("signed source index must contain exactly one source descriptor")
    index_sources = {name: record for name, record in index_sha.items() if name != dsc_files[0]}
    index_source_md5 = {name: record for name, record in index_md5.items() if name != dsc_files[0]}
    if dsc_sha != index_sources or dsc_md5 != index_source_md5:
        raise ValueError("source descriptor archive checksums differ from the signed source index")
    if set(dsc_sha) != set(dsc_md5) or any(dsc_sha[name][1] != dsc_md5[name][1] for name in dsc_sha):
        raise ValueError("source descriptor SHA-256 and Files inventories are inconsistent")
    return encoding


def client_apt_source_list(profile):
    lines = apt_source_list(profile, include_sources=True).strip().splitlines()
    for source in profile["aptSources"]:
        if profile["distribution"] != "Ubuntu" or not source["uri"].startswith("https://snapshot.ubuntu.com/"):
            continue
        # This source is an immutable timestamped snapshot. Skip its expiry date only; APT signature checks stay enabled.
        option = f"[arch={profile['architecture']}]"
        replacement = f"[arch={profile['architecture']} check-valid-until=no]"
        lines = [line.replace(option, replacement, 1) if source["uri"] in line else line for line in lines]
    return lines


def live_target_policy(config, source, target_id, *, promotion=False):
    """Resolve a configured target only when its public APT route is enabled."""
    if not isinstance(source, str) or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", source):
        raise ValueError("source name is invalid")
    profile = target_profile(config, target_id)
    packages = config.get("packages", {})
    package = packages.get(source) if isinstance(packages, dict) else None
    targets = package.get("targets") if isinstance(package, dict) else None
    target = targets.get(target_id) if isinstance(targets, dict) else None
    if not isinstance(target, dict):
        raise ValueError(f"source {source} is not configured for target {target_id}")
    access = target.get("releaseAccess", {})
    expected_policy, expected_delay = ("sponsor-first", 168) if promotion else ("public-after-checks", 0)
    if (profile["repository"].get("enabled") is not True
            or access.get("policy") != expected_policy
            or access.get("sponsorDelayHours") != expected_delay):
        raise ValueError("selected source and target are not configured for "
                         + ("sponsor-first promotion" if promotion else "immediate public access"))
    return {"profile": package_archive_profile(profile, target), "target": target, "suite": profile["codename"],
            "architecture": profile["architecture"]}


def promotion_window(source, target_id, version, now, evidence=None):
    if evidence is None:
        if (source, target_id) != ("libxml2", "ubuntu-focal-amd64"):
            raise ValueError("no recorded sponsor window for this source and target")
        evidence_path = Path(__file__).resolve().parents[1] / "evidence/production-apt-libxml2-sponsor-window-20261207.json"
        evidence = json.loads(evidence_path.read_text())
    elif (evidence["source"], evidence["target"]) != (source, target_id):
        raise ValueError("Wrong sponsor receipt")
    def timestamp(value):
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() != timedelta(0):
            raise ValueError("promotion timestamps must be UTC")
        return parsed

    deadline = timestamp(evidence["publicAfter"])
    if evidence["sourceVersion"] != version or deadline - timestamp(evidence["sponsorPublishedAt"]) != timedelta(hours=168):
        raise ValueError("recorded sponsor window does not match the configured version and 168-hour delay")
    if now < deadline:
        raise ValueError(f"sponsor window is open until {evidence['publicAfter']}")
    return evidence, deadline


def verify_promoted_release(source, target_id, version, evidence, deadline, temporary):
    repository = f"https://api.github.com/repos/getpatched/packaging-{source}/releases/tags"
    releases = {}
    for kind, prefix, expected in (
        ("binary", "getpatched", evidence["privateBinaryExpectedHashes"]),
        ("source", "getpatched-source", evidence["verifiedSourceHashes"]),
    ):
        tag = f"{prefix}/{target_id}/{version}"
        response = temporary / f"promotion-{kind}-release.json"
        release = fetch_github_release(f"{repository}/{quote(tag, safe='')}", response, kind, tag)
        context = f"GitHub {kind} release {tag}"
        if (not isinstance(release, dict) or release.get("tag_name") != tag
                or release.get("immutable") is not True or release.get("draft") is not False):
            raise ValueError(f"{context} is not the expected public immutable release")
        published_at, html_url, assets = (release.get(key) for key in ("published_at", "html_url", "assets"))
        if (not isinstance(published_at, str) or not isinstance(html_url, str) or not html_url
                or not isinstance(assets, list) or any(not isinstance(asset, dict)
                    or not isinstance(asset.get("name"), str) or not isinstance(asset.get("digest"), str) for asset in assets)):
            raise ValueError(f"{context} is missing valid publication or asset metadata")
        try:
            published = datetime.fromisoformat(published_at)
        except ValueError:
            raise ValueError(f"{context} has an invalid publication timestamp") from None
        if published.utcoffset() != timedelta(0):
            raise ValueError(f"{context} has an invalid publication timestamp")
        if kind == "binary" and published < deadline:
            raise ValueError(f"{context} timestamp does not prove publication after the sponsor deadline")
        expected_assets = {name: f"sha256:{digest}" for name, digest in expected.items()}
        observed_assets = {asset["name"]: asset["digest"] for asset in assets}
        if len(assets) != len(expected_assets) or observed_assets != expected_assets:
            raise ValueError(f"{context} asset digests differ from recorded hashes")
        releases[kind] = {"url": html_url, "tag": tag, "publishedAt": published_at,
                          "immutable": release["immutable"], "assetSha256": {
                              name: digest.removeprefix("sha256:") for name, digest in observed_assets.items()
                          }}
    return {"sponsorPublishedAt": evidence["sponsorPublishedAt"], "publicAfter": evidence["publicAfter"],
            "binaryTimestampPrecision": "seconds", "immutableReleases": releases}


def verify_promoted_apt_artifacts(evidence, binary_assets, source_assets):
    for kind, artifacts, expected in (
        ("binary", binary_assets, evidence["privateBinaryExpectedHashes"]),
        ("source", source_assets, evidence["verifiedSourceHashes"]),
    ):
        if len(artifacts) != len(expected) or {item["filename"]: item["sha256"] for item in artifacts} != expected:
            raise ValueError(f"public APT {kind} artifacts differ from recorded sponsor-window hashes")


def github_commit_id(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{40}", value) is not None


def resolve_public_source_tag(source, tag, temporary):
    repository = f"https://api.github.com/repos/getpatched/packaging-{source}"
    tag_path = "/".join(quote(part, safe="") for part in tag.split("/"))
    ref = fetch_github_release(f"{repository}/git/ref/tags/{tag_path}", temporary / "public-source-ref.json",
                               "source tag ref", tag)
    if not isinstance(ref, dict) or ref.get("ref") != f"refs/tags/{tag}":
        raise ValueError("GitHub source tag ref does not match the selected release")
    target = ref.get("object")
    for depth in range(6):
        if not isinstance(target, dict) or not github_commit_id(target.get("sha")):
            break
        if target.get("type") == "commit":
            return target["sha"]
        if target.get("type") != "tag" or depth == 5:
            break
        sha = target["sha"]
        annotated = fetch_github_release(f"{repository}/git/tags/{sha}", temporary / "public-source-tag.json",
                                         "source tag object", tag)
        if not isinstance(annotated, dict) or annotated.get("sha") != sha:
            break
        target = annotated.get("object")
    raise ValueError("GitHub source tag does not resolve to a valid source commit")


def verify_release_provenance(source, target_id, version, tag, observed, temporary):
    root = f"https://github.com/getpatched/packaging-{source}/releases/download"
    tag_path = "/".join(quote(part, safe="") for part in tag.split("/"))
    documents = {}
    verified = {}
    for name in sorted(SOURCE_PROVENANCE_ASSETS):
        size, digest = observed[name]
        if size > 1024 * 1024:
            raise ValueError(f"GitHub provenance asset is too large: {name}")
        path = temporary / name
        verified[name] = verify_file(f"{root}/{tag_path}/{name}", path, digest.removeprefix("sha256:"), size)
        documents[name] = json.loads(path.read_text())
        if not isinstance(documents[name], dict):
            raise ValueError(f"GitHub provenance asset must contain a JSON object: {name}")
    build = documents["build-provenance.json"]
    recipe = documents["source-provenance.json"]
    for document, version_field in ((build, "version"), (recipe, "packageVersion")):
        if (document.get("source"), document.get("targetId"), document.get(version_field)) != (source, target_id, version):
            raise ValueError("GitHub provenance identity does not match the selected package release")
    if not github_commit_id(build.get("sourceCommit")) or recipe.get("recipeCommit") != build["sourceCommit"]:
        raise ValueError("GitHub build and source provenance do not identify the same source commit")
    for field in ("platformPolicySha256", "recipeManifestSha256"):
        digest = build.get(field)
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) or recipe.get(field) != digest:
            raise ValueError(f"GitHub build and source provenance disagree on {field}")
    if resolve_public_source_tag(source, tag, temporary) != build["sourceCommit"]:
        raise ValueError("GitHub provenance commit does not match the immutable source release tag")
    return {"sourceCommit": build["sourceCommit"], "platformPolicySha256": build["platformPolicySha256"],
            "recipeManifestSha256": build["recipeManifestSha256"], "assets": verified}


def verify_public_release_assets(source, target_id, version, binaries, sources, temporary, *, require_provenance=False):
    repository = f"https://api.github.com/repos/getpatched/packaging-{source}/releases/tags"
    results = {}
    for kind, prefix, artifacts in (("binary", "getpatched", binaries), ("source", "getpatched-source", sources)):
        tag = f"{prefix}/{target_id}/{version}"
        api_url = f"{repository}/{quote(tag, safe='')}"
        response = temporary / f"public-{kind}-release.json"
        release = fetch_github_release(api_url, response, kind, tag)
        if release["tag_name"] != tag or release["immutable"] is not True or release["draft"] is not False:
            raise ValueError(f"GitHub {kind} release is not the expected public immutable release")
        expected = {asset["filename"]: (asset["size"], f"sha256:{asset['sha256']}") for asset in artifacts}
        observed = {}
        for asset in release["assets"]:
            name, size, digest = asset["name"], asset["size"], asset["digest"]
            if (not isinstance(name, str) or name in observed or type(size) is not int or size <= 0
                    or not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest)):
                raise ValueError(f"GitHub {kind} release contains an invalid or duplicate asset")
            observed[name] = (size, digest)
        sidecars = observed.keys() - expected.keys()
        allowed_sidecars = (set(), SOURCE_PROVENANCE_ASSETS) if kind == "source" else (set(),)
        if (len(expected) != len(artifacts) or not expected or sidecars not in allowed_sidecars
                or any(observed.get(name) != identity for name, identity in expected.items())):
            raise ValueError(f"GitHub {kind} release assets differ from the signed APT index")
        results[kind] = {"apiUrl": api_url, "tag": tag, "immutable": True,
                         "indexedAssetCount": len(expected), "provenanceAssets": sorted(sidecars)}
        if kind == "source":
            if sidecars:
                results[kind]["provenance"] = verify_release_provenance(source, target_id, version, tag, observed, temporary)
            elif require_provenance:
                raise ValueError("GitHub source release is missing both immutable provenance documents")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="configured source package to verify")
    parser.add_argument("--target-id", required=True)
    parser.add_argument("--promotion-commit", help="bind a promoted release to the approved recipe")
    parser.add_argument("--promotion-policy", help="raw SHA-256 of the approved packages.json")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--verify-promotion", action="store_true", help="check the recorded libxml2 sponsor window and release")
    parser.add_argument("--verify-release-assets", action="store_true", help="match signed APT packages against the public immutable GitHub releases")
    parser.add_argument("--require-provenance", action="store_true", help="require both immutable source release provenance documents")
    parser.add_argument("--live-vendor-sources", "--live-ubuntu-sources", action="store_true",
                        help="keep the target client's default vendor sources")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    # A retry may fail before regenerating files the workflow retains as evidence.
    for filename in (
        "archive-keyring.gpg", "binary-artifacts.tsv", "client-input.tsv", "client-result.txt",
        "client.log", "metadata-verification.json", "metadata-verification-state.json",
        "promotion-release-verification.json", "promotion-release-failure.json", "signed-index-verification.json",
        "source-artifacts.tsv", "sources.list", "public-inrelease.sha256", "vendor-inrelease.sha256",
        "verification-failure.json",
    ):
        (args.output / filename).unlink(missing_ok=True)
    state_path = args.output / "metadata-verification-state.json"
    state_path.write_text(json.dumps({
        "phase": "metadata-validation", "status": "running",
        "source": args.source, "targetId": args.target_id,
    }) + "\n")
    try:
        verify_live_source(args)
    except Exception as exc:
        failure = {
            "phase": "metadata-validation", "status": "failed",
            "source": args.source, "targetId": args.target_id,
            "errorType": type(exc).__name__, "error": str(exc),
        }
        (args.output / "verification-failure.json").write_text(json.dumps(failure, indent=2) + "\n")
        state_path.write_text(json.dumps(failure, indent=2) + "\n")
        raise


def check_promoted_provenance(proof, commit, policy):
    if (not re.fullmatch(r"[a-f0-9]{64}", policy or "") or proof["sourceCommit"] != commit
            or proof["platformPolicySha256"] != policy):
        raise ValueError("Immutable release differs from promoted recipe or policy")


def verify_live_source(args):

    policy = json.loads(Path("packages.json").read_text())
    selected = live_target_policy(policy, args.source, args.target_id, promotion=args.verify_promotion)
    profile, target = selected["profile"], selected["target"]
    suite, architecture = selected["suite"], selected["architecture"]
    access = target["releaseAccess"]
    promotion = None
    commit = getattr(args, "promotion_commit", None)
    if commit and (not github_commit_id(commit) or not args.require_provenance):
        raise ValueError("Promoted releases require immutable commit provenance")
    if args.verify_promotion:
        window = ()
        if commit:
            receipt = json.loads((args.output.parent / "window.json").read_bytes())
            if receipt["commit"] != commit:
                raise ValueError("Sponsor window belongs to another commit")
            window = (receipt,)
        promotion = promotion_window(args.source, args.target_id, target["packageVersion"], datetime.now(timezone.utc), *window)

    with tempfile.TemporaryDirectory(prefix="getpatched-live-apt-") as temporary:
        temp = Path(temporary)
        promotion_result = None
        promotion_error = None
        if promotion:
            evidence, deadline = promotion
            identity = {"source": args.source, "targetId": args.target_id, "version": target["packageVersion"]}
            try:
                promotion_result = verify_promoted_release(args.source, args.target_id, target["packageVersion"],
                                                           evidence, deadline, temp)
            except (RuntimeError, ValueError) as error:
                promotion_error = error
                (args.output / "promotion-release-failure.json").write_text(json.dumps({
                    **identity, "publicAfter": evidence["publicAfter"], "error": str(error),
                }, indent=2) + "\n")
            else:
                (args.output / "promotion-release-verification.json").write_text(json.dumps({
                    **identity, **promotion_result,
                }, indent=2) + "\n")
                print("Verified immutable GitHub releases and recorded sponsor-window digests", flush=True)

        download_dir = temp / "downloaded"
        download_dir.mkdir()
        key = temp / "archive-key.asc"
        keyring = args.output / "archive-keyring.gpg"
        fetch(KEY_URL, key)
        expected_fingerprint = Path("site/keys/getpatched-archive-key-fingerprint.txt").read_text().strip().upper()
        show_key = run(["gpg", "--batch", "--with-colons", "--show-keys", str(key)]).stdout
        actual_fingerprint = archive_key_fingerprint(show_key, expected_fingerprint)
        run(["gpg", "--batch", "--yes", "--dearmor", "--output", str(keyring), str(key)])
        release, signatures = verify_release_metadata(suite, keyring, temp)
        indexes, index_artifacts = verify_signed_indexes(suite, architecture, release, download_dir)
        signed_index_result = {
            "suite": suite, "architecture": architecture,
            "keyFingerprint": actual_fingerprint,
            **signatures,
            "indexArtifacts": index_artifacts,
        }
        index_checkpoint = args.output / "signed-index-verification.json"
        index_checkpoint.write_text(json.dumps(signed_index_result, indent=2) + "\n")
        expected_binaries = set(target["binaryPackages"])
        expected_version = target["packageVersion"]
        package_records = [fields for fields in paragraphs(indexes[f"main/binary-{architecture}/Packages.xz"])
                           if (fields.get("package") in expected_binaries or source_name(fields) == args.source)
                           and matches_configured_version(fields, expected_version)]
        observed_binaries = {fields["package"] for fields in package_records if "package" in fields}
        source_records = [fields for fields in paragraphs(indexes["main/source/Sources.xz"])
                          if fields.get("package") == args.source
                          and matches_configured_version(fields, expected_version)]
        signed_index_result["configuredPackage"] = {
            "source": args.source, "version": target["packageVersion"],
            "expectedBinaries": sorted(expected_binaries), "indexedBinaries": sorted(observed_binaries),
            "indexedSourceRecords": len(source_records),
        }
        index_checkpoint.write_text(json.dumps(signed_index_result, indent=2) + "\n")
        if promotion_error is not None:
            raise promotion_error
        if (observed_binaries != expected_binaries or len(package_records) != len(expected_binaries)
                or any(source_name(fields) != args.source or fields.get("architecture") not in {architecture, "all"}
                       for fields in package_records)):
            raise ValueError("live public binary index does not contain exactly the configured package set")
        version = configured_binary_version(package_records, expected_version)
        artifact_records = []
        for fields in package_records:
            path = safe_pool_path(fields["filename"])
            filename = Path(fields["filename"]).name
            if not re.fullmatch(r"[A-Za-z0-9.+_~-]+\.deb", filename):
                raise ValueError("binary index contains an unsafe package filename")
            artifact_records.append(verify_file(
                f"{REPOSITORY}/{path}", download_dir / Path(path).name,
                fields["sha256"], int(fields["size"]),
            ) | {"package": fields["package"], "version": fields["version"], "filename": filename})

        if len(source_records) != 1 or source_records[0]["version"] != expected_version:
            raise ValueError("live public source index does not contain the exact binary source version")
        source_record = source_records[0]
        source_binaries = validate_source_binaries(source_record, expected_binaries)
        directory = source_record.get("directory", "")
        if not directory or ".." in Path(directory).parts or directory.startswith("/"):
            raise ValueError("source index contains an unsafe source directory")
        source_assets = []
        checksums = source_record.get("checksums-sha256", "")
        for line in checksums.splitlines():
            if not line.strip():
                continue
            digest, size, filename = line.split()
            if (Path(filename).name != filename
                    or not re.fullmatch(r"[A-Za-z0-9.+_~-]+", filename)):
                raise ValueError("source index contains an unsafe artifact filename")
            path = safe_pool_path(f"{directory}/{filename}")
            source_assets.append(verify_file(
                f"{REPOSITORY}/{path}", download_dir / filename, digest, int(size),
            ) | {"filename": filename})
        if not source_assets or not any(item["filename"].endswith(".dsc") for item in source_assets):
            raise ValueError("signed source index is missing the complete source package")
        descriptor_asset = next(item for item in source_assets if item["filename"].endswith(".dsc"))
        # The complete descriptor hash was checked against the authenticated Sources index before parsing.
        descriptor_encoding = validate_source_descriptor(
            source_record, (download_dir / descriptor_asset["filename"]).read_text(),
            args.source, version, expected_binaries,
        )
        if promotion:
            indexed = evidence
            # The immutable release includes provenance sidecars outside the APT pool.
            if commit and args.require_provenance:
                indexed = dict(evidence, verifiedSourceHashes={
                    k: v for k, v in evidence["verifiedSourceHashes"].items() if k not in SOURCE_PROVENANCE_ASSETS
                })
            verify_promoted_apt_artifacts(indexed, artifact_records, source_assets)
        immutable_releases = None
        if args.verify_release_assets or args.require_provenance:
            immutable_releases = verify_public_release_assets(args.source, args.target_id, version,
                                                              artifact_records, source_assets, temp,
                                                              require_provenance=args.require_provenance)
            if commit:
                check_promoted_provenance(immutable_releases["source"]["provenance"], commit, args.promotion_policy)

        source_lines = []
        if not args.live_vendor_sources:
            verify_exact_archive_imports(profile)
            source_lines = client_apt_source_list(profile)
            archive_checksums = apt_inrelease_checksums(profile)
            if archive_checksums:
                (args.output / "vendor-inrelease.sha256").write_text(archive_checksums)
        source_lines.extend([
            f"deb [arch={architecture} signed-by=/usr/share/keyrings/getpatched-archive.gpg] {REPOSITORY} {suite} main",
            f"deb-src [arch={architecture} signed-by=/usr/share/keyrings/getpatched-archive.gpg] {REPOSITORY} {suite} main",
        ])
        (args.output / "sources.list").write_text("\n".join(source_lines) + "\n")
        (args.output / "public-inrelease.sha256").write_text(
            f"{signatures['inReleaseSha256']}  /var/lib/apt/lists/repo.getpatched.dev_dists_{suite}_InRelease\n")
        (args.output / "client-input.tsv").write_text(
            f"{args.source}\n{version}\n{' '.join(sorted(expected_binaries))}\n{suite}\n{architecture}\n")
        (args.output / "binary-artifacts.tsv").write_text("".join(
            f"{item['package']}\t{item['filename']}\t{item['size']}\t{item['sha256']}\n"
            for item in artifact_records
        ))
        (args.output / "source-artifacts.tsv").write_text("".join(
            f"{item['filename']}\t{item['size']}\t{item['sha256']}\n" for item in source_assets
        ))
        result = {
            "source": args.source, "targetId": args.target_id, "version": version,
            **signed_index_result,
            "binaryArtifacts": artifact_records, "sourceArtifacts": source_assets,
            "sourceIndexBinaries": sorted(source_binaries),
            "sourceDescriptorEncoding": descriptor_encoding,
            "accessPolicy": access["policy"],
            "clientSourceMode": f"live-{profile['distribution'].lower()}" if args.live_vendor_sources else "pinned-snapshot",
            "publication": "read-only verification of the currently served public snapshot",
        }
        if promotion_result:
            result["promotion"] = promotion_result
        if immutable_releases is not None:
            result["immutableReleases"] = immutable_releases
        (args.output / "metadata-verification.json").write_text(json.dumps(result, indent=2) + "\n")
        (args.output / "metadata-verification-state.json").write_text(json.dumps({
            "phase": "metadata-validation", "status": "passed",
            "source": args.source, "targetId": args.target_id,
            "version": version,
        }, indent=2) + "\n")
    print(f"Verified signed public {suite}/{architecture} {args.source} {version}: {len(artifact_records)} binaries and {len(source_assets)} source assets match their indexes")


if __name__ == "__main__":
    main()
