import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from build_environment import offline_resolver_config, runner_ca_bundle, verify_exact_archive_imports


class RunnerCaBundleTests(unittest.TestCase):
    def test_returns_buildkit_secret_reference_and_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "ca-certificates.crt"
            bundle.write_bytes(
                b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
            )
            expected_digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
            with patch.dict(os.environ, {"GETPATCHED_CA_BUNDLE": str(bundle)}):
                arguments, digest, source = runner_ca_bundle()
        self.assertEqual(arguments, ["--secret", "id=runner-ca,src=" + str(bundle.resolve())])
        self.assertEqual(digest, expected_digest)
        self.assertEqual(source, "explicit-override")

    def test_rejects_missing_or_empty_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "empty.crt"
            bundle.touch()
            with patch.dict(os.environ, {"GETPATCHED_CA_BUNDLE": str(bundle)}):
                with self.assertRaisesRegex(RuntimeError, "non-empty Linux CA bundle"):
                    runner_ca_bundle()

    def test_rejects_non_certificate_and_private_key_material(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "invalid.crt"
            for contents, message in (
                (b"not a certificate\n", "PEM-encoded certificates"),
                (b"-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n", "private key"),
            ):
                bundle.write_bytes(contents)
                with patch.dict(os.environ, {"GETPATCHED_CA_BUNDLE": str(bundle)}):
                    with self.assertRaisesRegex(RuntimeError, message):
                        runner_ca_bundle()


class OfflineResolverConfigTests(unittest.TestCase):
    def test_configures_local_only_dns_and_returns_read_only_bind_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            mount = offline_resolver_config(directory)
            config = (Path(directory) / "resolv.conf").read_text()
        self.assertEqual(config, "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
        self.assertEqual(mount[0], "--mount")
        self.assertIn("target=/etc/resolv.conf,readonly", mount[1])
        self.assertIn("/resolv.conf", mount[1])


class PinnedAptSourceTests(unittest.TestCase):
    def test_exact_archive_import_requires_direct_success_for_every_override_uri(self):
        primary = "https://snapshot.debian.org/archive/debian/20261203T204948Z/"
        security = "https://snapshot.debian.org/archive/debian-security/20261203T232339Z/"
        profile = {"archiveSnapshots": {}, "aptSources": [{"uri": primary}, {"uri": security}]}
        with patch("build_environment.subprocess.run") as request:
            request.return_value.stdout = "200"
            verify_exact_archive_imports({})
            request.assert_not_called()
            verify_exact_archive_imports(profile)
            self.assertEqual([call.args[0][-1] for call in request.call_args_list], [primary, security])
            options = request.call_args.args[0]
            self.assertIn("--head", options)
            self.assertEqual(options[1], "--disable")
            self.assertNotIn("--location", options)
            request.return_value.stdout = "302"
            with self.assertRaisesRegex(RuntimeError, r"exact archive import.*HTTP 302"):
                verify_exact_archive_imports(profile)

    def test_container_builds_remove_image_default_apt_sources(self):
        for name in ("packaging", "baseline", "patched-scan"):
            with self.subTest(container=name):
                containerfile = (ROOT / "build" / f"{name}.Containerfile").read_text()
                clear_sources = containerfile.index("rm -f /etc/apt/sources.list.d/*")
                configure_sources = containerfile.index("> /etc/apt/sources.list")
                self.assertLess(clear_sources, configure_sources)

