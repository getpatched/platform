"""Ordinary installed API regression. Run as a non-root user in an offline Focal guest."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


VERSIONS = ("1.13.1-7ubuntu2.2", "1.13.1-7ubuntu2.2+getpatched2", "1.13.1-7ubuntu2.2+getpatched3")
PACKAGES = ("libgpgme11", "libgpgme-dev", "libgpgmepp6", "libgpgmepp-dev",
            "libgpgmepp-doc", "libqgpgme7", "python3-gpg")


def inventory(version, rows):
    if version not in VERSIONS:
        raise ValueError("Unexpected Focal version")
    expected = [f"{name} installed {version} " + ("all" if name == "libgpgmepp-doc" else "amd64")
                for name in PACKAGES]
    if sorted(rows.splitlines()) != sorted(expected):
        raise ValueError("Different installed package set")


def exercise(data):
    # Normal data stream semantics covered by upstream tests/t-data.c.
    payload = b"GetPatched installed data test\n"
    if data.write(payload) != len(payload):
        raise ValueError("Incomplete write")
    data.seek(0, os.SEEK_SET)
    if data.read(4) != payload[:4] or data.read() != payload[4:] or data.read(1) != b"":
        raise ValueError("Readback or end of stream changed")
    data.seek(0, os.SEEK_SET)
    if data.read() != payload:
        raise ValueError("Rewind failed")


def main(version):
    if os.geteuid() == 0 or sys.version_info[:2] != (3, 8) or 'VERSION_CODENAME=focal' not in (
            Path("/etc/os-release").read_text().splitlines()):
        raise ValueError("Expected unprivileged Ubuntu Focal system Python")
    rows = subprocess.check_output(
        ["/usr/bin/dpkg-query", "-W", "-f=${Package} ${db:Status-Status} ${Version} ${Architecture}\\n",
         *PACKAGES], text=True, timeout=10)
    inventory(version, rows)
    with tempfile.TemporaryDirectory() as home:
        os.environ["GNUPGHOME"] = home
        import gpg
        for _ in range(2):
            exercise(gpg.Data())
    print(json.dumps(dict(case="gpgme-data-roundtrip-v1", version=version, packages=sorted(PACKAGES),
                          functional=True, advisoryVerified=False, releaseAuthorized=False), sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:])
