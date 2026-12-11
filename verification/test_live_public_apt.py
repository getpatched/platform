import importlib.util
import json
from pathlib import Path
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "verify_live_public_apt", ROOT / "scripts" / "verify-live-public-apt.py"
)
LIVE_APT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LIVE_APT)


class LivePublicAptMetadata(unittest.TestCase):
    def test_clean_client_script_passes_bash_parser(self):
        script = ROOT / "scripts" / "verify-live-public-apt-client.sh"
        result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_clean_client_docker_invocation_has_single_line_continuations(self):
        workflow = (ROOT / ".github" / "workflows" / "verify-public-apt.yml").read_text()
        lines = workflow.splitlines()
        start = next(index for index, line in enumerate(lines) if "docker run --rm --pull always" in line)
        end = next(index for index, line in enumerate(lines[start:], start)
                   if '2>&1 | tee "$RUNNER_TEMP/live-apt/client.log"' in line)
        invocation = lines[start:end]
        for line in invocation:
            self.assertTrue(line.endswith("\\"), f"Docker argument line does not continue: {line}")
            self.assertFalse(line.endswith("\\\\"), f"Docker argument line has an escaped continuation: {line}")

    def test_ubuntu_valid_until_is_disabled_only_for_the_immutable_snapshot_source(self):
        profile = LIVE_APT.target_profile(
            json.loads((ROOT / "packages.json").read_text()), "ubuntu-focal-amd64"
        )
        lines = LIVE_APT.client_apt_source_list(profile)
        snapshot_lines = [line for line in lines if "snapshot.ubuntu.com" in line]
        self.assertTrue(snapshot_lines)
        self.assertTrue(all("check-valid-until=no" in line for line in snapshot_lines))
        self.assertTrue(all("check-valid-until=no" not in line for line in lines if "snapshot.ubuntu.com" not in line))

    def test_signed_sha256_entries_are_limited_to_the_sha256_section(self):
        entries = LIVE_APT.signed_sha256_entries(
            "Origin: GetPatched\nSHA256:\n " + "a" * 64 + " 12 main/source/Sources.xz\n"
            "MD5Sum:\n " + "b" * 32 + " 12 ignored"
        )
        self.assertEqual(entries, {"main/source/Sources.xz": ("a" * 64, 12)})

    def test_malformed_signed_sha256_entry_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "malformed SHA256"):
            LIVE_APT.signed_sha256_entries("SHA256:\n invalid 12 main/source/Sources.xz\n")

    def test_binary_version_must_match_exact_configured_target(self):
        packages = [{"Version": "1.2.3+getpatched1"}, {"Version": "1.2.3+getpatched1"}]
        self.assertEqual(LIVE_APT.configured_binary_version(packages, "1.2.3+getpatched1"),
                         "1.2.3+getpatched1")
        with self.assertRaisesRegex(ValueError, "configured target version"):
            LIVE_APT.configured_binary_version(packages, "1.2.3+getpatched2")

    def test_source_record_must_cover_every_configured_binary(self):
        expected = {"libarchive13", "libarchive-tools"}
        self.assertEqual(LIVE_APT.validate_source_binaries(
            {"Binary": "libarchive13, libarchive-tools, libarchive-dev"}, expected
        ), {"libarchive13", "libarchive-tools", "libarchive-dev"})
        with self.assertRaisesRegex(ValueError, "every configured binary"):
            LIVE_APT.validate_source_binaries({"Binary": "libarchive13, libarchive-dev"}, expected)

    def test_source_descriptor_archives_match_the_complete_signed_source_inventory(self):
        dsc = (
            "Source: example\nVersion: 1.0+getpatched1\nBinary: example-bin, example-dev\n"
            "Checksums-Sha256:\n " + "a" * 64 + " 20 example.orig.tar.gz\n"
            "Files:\n " + "b" * 32 + " 20 example.orig.tar.gz\n"
        )
        source = {
            "Checksums-Sha256": "\n" + "c" * 64 + " 100 example_1.0+getpatched1.dsc\n"
            + "a" * 64 + " 20 example.orig.tar.gz",
            "Files": "\n" + "d" * 32 + " 100 example_1.0+getpatched1.dsc\n"
            + "b" * 32 + " 20 example.orig.tar.gz",
        }
        LIVE_APT.validate_source_descriptor(source, dsc, "example", "1.0+getpatched1", {"example-bin"})
        source["Checksums-Sha256"] = source["Checksums-Sha256"].replace("a" * 64, "e" * 64)
        with self.assertRaisesRegex(ValueError, "differ from the signed source index"):
            LIVE_APT.validate_source_descriptor(source, dsc, "example", "1.0+getpatched1", {"example-bin"})

    def test_clear_signed_source_descriptor_payload_is_unwrapped(self):
        payload = (
            "Format: 3.0 (quilt)\nSource: example\nVersion: 1.0+getpatched1\n"
            "Binary: example-bin\n"
        )
        descriptor = (
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
            + payload + "-----BEGIN PGP SIGNATURE-----\nnot-verified-here\n-----END PGP SIGNATURE-----\n"
        )
        content, encoding = LIVE_APT.source_descriptor_payload(descriptor)
        self.assertEqual(content, payload.rstrip())
        self.assertEqual(encoding, "clear-signed")

    def test_incomplete_clear_signed_source_descriptor_is_rejected(self):
        descriptor = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nSource: example\n"
        with self.assertRaisesRegex(ValueError, "missing its signature block"):
            LIVE_APT.source_descriptor_payload(descriptor)

    def test_deb822_parser_preserves_continuation_fields_and_ignores_blank_lines(self):
        fields = next(LIVE_APT.paragraphs(
            "Package: libarchive\nVersion: 3.4.0+getpatched1\n"
            "Checksums-Sha256:\n " + "c" * 64 + " 4 libarchive.dsc\n\n"
        ))
        self.assertEqual(fields["Package"], "libarchive")
        self.assertEqual(fields["Checksums-Sha256"], "" + "c" * 64 + " 4 libarchive.dsc")

    def test_source_field_selects_source_name_not_binary_name(self):
        self.assertEqual(LIVE_APT.source_name({"Package": "libgit2-28", "Source": "libgit2 (0.28.4)"}), "libgit2")
        self.assertEqual(LIVE_APT.source_name({"Package": "poppler"}), "poppler")

    def test_pool_paths_reject_traversal_and_preserve_debian_plus_signs(self):
        with self.assertRaisesRegex(ValueError, "unsafe artifact path"):
            LIVE_APT.safe_pool_path("pool/main/../../outside.deb")
        self.assertEqual(LIVE_APT.safe_pool_path("pool/main/l/libgit2_1+getpatched1_amd64.deb"),
                         "pool/main/l/libgit2_1%2Bgetpatched1_amd64.deb")


if __name__ == "__main__":
    unittest.main()
