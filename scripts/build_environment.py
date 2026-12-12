"""Helpers for reproducible, TLS-verified container build inputs.

The default trust input is the Linux runner's system CA bundle. A workflow may
set GETPATCHED_CA_BUNDLE only to an explicitly trusted runner-provisioned
bundle; its origin and SHA-256 are recorded in build evidence. The bundle is
passed through a BuildKit secret mount, never a build argument or log output.
"""
import hashlib
import os
from pathlib import Path
import re
import ssl
import subprocess


DEFAULT_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"


def offline_resolver_config(directory):
    """Create an isolated resolver config for tests that expect a DNS timer."""
    path = Path(directory) / "resolv.conf"
    path.write_text("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
    return ["--mount", "type=bind,source=" + str(path) + ",target=/etc/resolv.conf,readonly"]


def runner_ca_bundle():
    explicit_override = os.environ.get("GETPATCHED_CA_BUNDLE")
    configured = explicit_override or DEFAULT_CA_BUNDLE
    path = Path(configured).expanduser().resolve()
    if not path.is_file() or path.stat().st_size == 0:
        raise RuntimeError("A readable non-empty Linux CA bundle is required (set GETPATCHED_CA_BUNDLE)")
    contents = path.read_bytes()
    if b"PRIVATE KEY" in contents:
        raise RuntimeError("CA bundle must not contain private key material")
    certificates = re.findall(
        rb"-----BEGIN CERTIFICATE-----\s+.*?\s+-----END CERTIFICATE-----",
        contents,
        flags=re.DOTALL,
    )
    if not certificates:
        raise RuntimeError("CA bundle must contain PEM-encoded certificates")
    try:
        for certificate in certificates:
            ssl.PEM_cert_to_DER_cert(certificate.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as error:
        raise RuntimeError("CA bundle contains an invalid PEM certificate") from error
    digest = hashlib.sha256(contents).hexdigest()
    source = "explicit-override" if explicit_override else "linux-system-default"
    return ["--secret", "id=runner-ca,src=" + str(path)], digest, source


def verify_exact_archive_imports(profile):
    """Reject snapshot timestamps that would resolve to a different archive import."""
    if "archiveSnapshots" not in profile:
        return
    ca_bundle = Path(os.environ.get("GETPATCHED_CA_BUNDLE") or DEFAULT_CA_BUNDLE).expanduser().resolve()
    for uri in dict.fromkeys(source["uri"] for source in profile["aptSources"]):
        response = subprocess.run([
            "curl", "--disable", "--silent", "--show-error", "--head", "--proto", "=https",
            "--cacert", str(ca_bundle), "--connect-timeout", "10", "--max-time", "25",
            "--retry", "2", "--retry-max-time", "50",
            "--output", os.devnull, "--write-out", "%{http_code}", uri,
        ], check=True, capture_output=True, text=True)
        if response.stdout != "200":
            raise RuntimeError(f"Debian snapshot must name an exact archive import: {uri} (HTTP {response.stdout})")
