import base64
import hashlib
import http.client
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "publish-apt-snapshot.py"
SPEC = importlib.util.spec_from_file_location("publish_apt_snapshot", SCRIPT)
PUBLISH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PUBLISH)
GENERATOR_SPEC = importlib.util.spec_from_file_location("generate_apt_index", ROOT / "scripts" / "generate-apt-index.py")
GENERATOR = importlib.util.module_from_spec(GENERATOR_SPEC)
GENERATOR_SPEC.loader.exec_module(GENERATOR)
SIGNER_SPEC = importlib.util.spec_from_file_location("sign_and_publish_apt_snapshot", ROOT / "scripts" / "sign-and-publish-apt-snapshot.py")
SIGNER = importlib.util.module_from_spec(SIGNER_SPEC)
SIGNER_SPEC.loader.exec_module(SIGNER)
ROLLBACK_SPEC = importlib.util.spec_from_file_location("rollback_apt_snapshot", ROOT / "scripts" / "rollback-apt-snapshot.py")
ROLLBACK = importlib.util.module_from_spec(ROLLBACK_SPEC)
ROLLBACK_SPEC.loader.exec_module(ROLLBACK)
RETENTION_SPEC = importlib.util.spec_from_file_location("retain_apt_snapshots", ROOT / "scripts" / "retain-apt-snapshots.py")
RETENTION = importlib.util.module_from_spec(RETENTION_SPEC)
RETENTION_SPEC.loader.exec_module(RETENTION)


class AptSnapshotPublisher(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repository = Path(self.temp.name)
        self.dist = self.repository / "dists/focal"
        for relative in PUBLISH.REQUIRED:
            target = self.repository / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(("fixture:" + relative).encode())

    def test_manifest_hashes_all_declared_repository_files(self):
        root, files = PUBLISH.snapshot_files(self.repository)
        self.assertEqual(root, self.repository.resolve())
        self.assertEqual({item["path"] for item in files}, PUBLISH.REQUIRED)
        for item in files:
            content = (root / item["path"]).read_bytes()
            self.assertEqual(item["size"], len(content))
            self.assertEqual(item["sha256"], hashlib.sha256(content).hexdigest())

    def test_signer_uses_exact_builder_ids_for_each_channel(self):
        ids = [
            {"suite": "focal", "architecture": "amd64", "channel": "public", "snapshot_build": "focal-20261025T120000-r123-public"},
            {"suite": "focal", "architecture": "amd64", "channel": "early", "snapshot_build": "focal-20261025T120000-r123-early"},
            {"suite": "jammy", "architecture": "amd64", "channel": "public", "snapshot_build": "jammy-amd64-20261025T120000-r125-public"},
            {"suite": "bookworm", "architecture": "amd64", "channel": "public", "snapshot_build": "bookworm-amd64-20261025T120000-r124-public"},
        ]
        self.assertEqual(SIGNER.validate_snapshot_ids(ids), ids)
        with self.assertRaisesRegex(ValueError, "does not match its target and channel"):
            SIGNER.validate_snapshot_ids([{"suite": "bookworm", "architecture": "amd64", "channel": "public", "snapshot_build": ids[0]["snapshot_build"]}])
        with self.assertRaisesRegex(ValueError, "non-empty list"):
            SIGNER.validate_snapshot_ids([])

    def test_signer_retry_reuses_registered_signatures_and_skips_cleaned_build(self):
        endpoint = "https://repo.getpatched.dev"
        finished = "focal-20261025T120000-r123-public"
        interrupted = "focal-20261025T120000-r123-early"
        signatures = {
            "dists/focal/InRelease": b"original inline signature",
            "dists/focal/Release.gpg": b"original detached signature",
            "getpatched-archive-keyring.gpg": b"original archive key",
        }
        manifest = {"release_ids": ["pilot"], "active_pointer_etag": "inventory-etag"}
        state = [
            {"id": finished, "state": "active", "active_pointer_etag": "pointer-etag"},
            {"id": interrupted, "state": "registered",
             "signature_files": {path: base64.b64encode(data).decode() for path, data in signatures.items()}},
        ]
        def staged_build(_endpoint, _channel, _snapshot_id, repository, suite, _architecture):
            (repository / "dists" / suite).mkdir(parents=True)
            return manifest

        with (
            patch.object(SIGNER, "request_json", side_effect=state),
            patch.object(SIGNER, "read_build", side_effect=staged_build) as read_build,
            patch.object(SIGNER.GENERATOR, "sign_release") as sign,
            patch.object(SIGNER.PUBLISH, "verify_release_indexes"),
            patch.object(SIGNER.PUBLISH, "call", return_value=(200, {"id": finished, "active": True, "channel": "public"})) as call,
            patch.object(SIGNER.PUBLISH, "publish", return_value=10) as publish,
        ):
            SIGNER.sign_and_publish_channel(endpoint, "public", finished, "focal", "amd64", self.repository, "0" * 40, self.repository)
            SIGNER.sign_and_publish_channel(endpoint, "early", interrupted, "focal", "amd64", self.repository, "0" * 40, self.repository)
        read_build.assert_called_once()
        self.assertEqual(read_build.call_args.args[2], interrupted)
        sign.assert_not_called()
        publish.assert_called_once()
        call.assert_called_once_with(f"{endpoint}/internal/repository-snapshots/public/{finished}/rollback", "POST",
                                     body={"expected_active_id": finished, "expected_active_etag": "pointer-etag"})
        resumed_repository = publish.call_args.args[4]
        self.assertEqual({path: (resumed_repository / path).read_bytes() for path in signatures}, signatures)

    def test_signer_waits_for_worker_route_during_rollout(self):
        url = "https://repo.getpatched.dev/internal/repository-snapshots/public/focal-20261025T120000-r123-public/signing-state"
        not_deployed = HTTPError(url, 404, "not found", {}, None)
        with patch.object(SIGNER, "request_json", side_effect=[not_deployed, {"state": "unregistered"}]) as get, patch.object(SIGNER.time, "sleep") as sleep:
            self.assertEqual(SIGNER.read_signing_state(url), {"state": "unregistered"})
        self.assertEqual(get.call_count, 2)
        sleep.assert_called_once_with(5)

    def test_signing_conflict_reloads_committed_registration(self):
        snapshot_id = "focal-20261025T120000-r123-public"
        result = {"snapshot": snapshot_id, "published_file_count": 10}
        with patch.object(SIGNER, "publish_channel_attempt", side_effect=[SIGNER.PUBLISH.SnapshotRegistrationConflict(), result]) as attempt:
            resumed = SIGNER.sign_and_publish_channel("https://repo.getpatched.dev", "public", snapshot_id,
                                                     "focal", "amd64", self.repository, "0" * 40, self.repository)
        self.assertEqual(resumed, result)
        self.assertTrue(attempt.call_args.kwargs["require_registered"])
        self.assertEqual(attempt.call_args.args[2], snapshot_id)

    def test_confirmed_supersession_completes_an_active_target_after_pointer_race(self):
        snapshot_id = "focal-20261025T120000-r123-public"
        active = {"id": snapshot_id, "state": "active", "active_pointer_etag": "pointer-etag"}
        superseded = {"id": snapshot_id, "state": "superseded"}
        with (
            patch.object(SIGNER, "read_signing_state", side_effect=[active, superseded]),
            patch.object(SIGNER.PUBLISH, "activate", side_effect=SIGNER.PUBLISH.SnapshotActivationConflict()),
        ):
            result = SIGNER.sign_and_publish_channel("https://repo.getpatched.dev", "public", snapshot_id,
                                                     "focal", "amd64", self.repository, "0" * 40, self.repository)
        self.assertTrue(result["superseded"])

    def test_signing_target_retries_guarded_repair_with_a_new_etag(self):
        snapshot_id = "focal-20261025T120000-r123-public"
        active = {"id": snapshot_id, "state": "active", "active_pointer_etag": "pointer-etag"}
        restored = {**active, "active_pointer_etag": "restored-etag"}
        with (
            patch.object(SIGNER, "read_signing_state", side_effect=[active, restored]),
            patch.object(SIGNER.PUBLISH, "activate", side_effect=[SIGNER.PUBLISH.SnapshotActivationConflict(), None]) as repair,
        ):
            result = SIGNER.sign_and_publish_channel("https://repo.getpatched.dev", "public", snapshot_id,
                                                     "focal", "amd64", self.repository, "0" * 40, self.repository)
        self.assertTrue(result["already_activated"])
        self.assertEqual([attempt.kwargs["active_etag"] for attempt in repair.call_args_list], ["pointer-etag", "restored-etag"])

    def test_signing_target_can_confirm_activation_after_staging_disappears(self):
        snapshot_id = "focal-20261025T120000-r123-public"
        registered = {"id": snapshot_id, "state": "registered"}
        active = {"id": snapshot_id, "state": "active", "active_pointer_etag": "pointer-etag"}
        with (
            patch.object(SIGNER, "read_signing_state", side_effect=[registered, active]),
            patch.object(SIGNER, "read_build", side_effect=HTTPError("https://repo.getpatched.dev", 404, "not found", {}, None)),
            patch.object(SIGNER.PUBLISH, "activate") as activate,
        ):
            result = SIGNER.sign_and_publish_channel("https://repo.getpatched.dev", "public", snapshot_id,
                                                     "focal", "amd64", self.repository, "0" * 40, self.repository)
        self.assertTrue(result["already_activated"])
        activate.assert_called_once_with("https://repo.getpatched.dev/internal/repository-snapshots/public", "public", snapshot_id,
                                         active_etag="pointer-etag")

    def test_signer_continues_other_targets_and_still_fails_the_job(self):
        focal = "focal-20261025T120000-r123-public"
        jammy = "jammy-amd64-20261025T120000-r123-public"
        targets = [
            {"channel": "public", "snapshot_build": focal, "suite": "focal", "architecture": "amd64"},
            {"channel": "public", "snapshot_build": jammy, "suite": "jammy", "architecture": "amd64"},
        ]
        output = io.StringIO()
        with (
            patch.object(SIGNER, "sign_and_publish_channel", side_effect=[http.client.IncompleteRead(b""), {"snapshot": jammy}]) as sign,
            redirect_stdout(output),
            self.assertRaisesRegex(SystemExit, focal),
        ):
            SIGNER.publish_selected_channels("https://repo.getpatched.dev", "both", targets, self.repository, "0" * 40, self.repository)
        self.assertEqual([attempt.args[2] for attempt in sign.call_args_list], [focal, jammy])
        self.assertIn("IncompleteRead", output.getvalue())
        self.assertIn(jammy, output.getvalue())

    def test_publisher_retries_only_the_explicit_storage_lease_conflict(self):
        url = "https://repo.getpatched.dev/internal/repository-snapshots/public/focal-20261025T120000-r123-public/files/dists/focal/Release"
        lease_busy = HTTPError(url, 409, "conflict", {"retry-after": "5"}, None)
        immutable_conflict = HTTPError(url, 409, "conflict", {}, None)
        response = MagicMock()
        response.__enter__.return_value.status = 201
        response.__enter__.return_value.headers = {}
        with (
            patch.object(PUBLISH, "request_token", return_value="fixture"),
            patch.object(PUBLISH, "open_without_redirect", side_effect=[lease_busy, response, immutable_conflict]) as request,
            patch.object(PUBLISH.time, "sleep") as sleep,
        ):
            self.assertEqual(PUBLISH.call(url, "PUT", body=b"original"), (201, None))
            with self.assertRaisesRegex(RuntimeError, "HTTP 409"):
                PUBLISH.call(url, "PUT", body=b"changed")
        sleep.assert_called_once_with(5)
        self.assertEqual(request.call_count, 3)
        self.assertEqual([attempt.args[0].data for attempt in request.call_args_list], [b"original", b"original", b"changed"])

    def test_bookworm_snapshot_manifest_uses_suite_specific_indexes_and_paths(self):
        root = Path(self.temp.name) / "bookworm-repo"
        for relative in PUBLISH.required_files("bookworm", "amd64"):
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(("fixture:" + relative).encode())
        _, files = PUBLISH.snapshot_files(root, "bookworm", "amd64")
        self.assertEqual({item["path"] for item in files}, PUBLISH.required_files("bookworm", "amd64"))
        with self.assertRaisesRegex(ValueError, "not enabled"):
            PUBLISH.snapshot_files(root, "bookworm", "arm64")

    def test_bookworm_publication_registers_target_identity_and_signed_file_manifest(self):
        root = Path(self.temp.name) / "bookworm-publish"
        for relative in PUBLISH.required_files("bookworm", "amd64"):
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(("fixture:" + relative).encode())
        snapshot_id = "bookworm-amd64-20261025T120000-r123-public"
        with patch.object(PUBLISH, "verify_release"), patch.object(PUBLISH, "call", return_value=(201, {"id": snapshot_id, "channel": "public", "active": True})) as call:
            PUBLISH.publish("https://repo.getpatched.dev", "public", snapshot_id, ["tiff-bookworm"], root, "0" * 40,
                            "bookworm", "amd64", build_manifest={"active_pointer_etag": None})
        registration = call.call_args_list[0]
        self.assertEqual(registration.args[:2], ("https://repo.getpatched.dev/internal/repository-snapshots/public", "POST"))
        self.assertEqual(registration.kwargs["body"]["suite"], "bookworm")
        self.assertEqual(registration.kwargs["body"]["architecture"], "amd64")
        self.assertIn("active_pointer_etag", registration.kwargs["body"])
        self.assertIsNone(registration.kwargs["body"]["active_pointer_etag"])
        self.assertTrue(all(item["path"].startswith("dists/bookworm/") or item["path"] == "getpatched-archive-keyring.gpg"
                            for item in registration.kwargs["body"]["files"]))

    def test_jammy_publication_registers_target_identity_and_signed_file_manifest(self):
        root = Path(self.temp.name) / "jammy-publish"
        for relative in PUBLISH.required_files("jammy", "amd64"):
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(("fixture:" + relative).encode())
        snapshot_id = "jammy-amd64-20261025T120000-r125-public"
        with patch.object(PUBLISH, "verify_release"), patch.object(PUBLISH, "call", return_value=(201, {"id": snapshot_id, "channel": "public", "active": True})) as call:
            PUBLISH.publish("https://repo.getpatched.dev", "public", snapshot_id, ["libgit2-jammy"], root, "0" * 40,
                            "jammy", "amd64")
        registration = call.call_args_list[0]
        self.assertEqual(registration.kwargs["body"]["suite"], "jammy")
        self.assertEqual(registration.kwargs["body"]["architecture"], "amd64")
        self.assertTrue(all(item["path"].startswith("dists/jammy/") or item["path"] == "getpatched-archive-keyring.gpg"
                            for item in registration.kwargs["body"]["files"]))

    def test_rollback_only_activates_a_matching_retained_snapshot_without_uploading_bytes(self):
        snapshot_id = "focal-20261025T120000-r123-public"
        with patch.object(ROLLBACK.PUBLISH, "call", return_value=(201, {"id": snapshot_id, "channel": "public", "active": True, "cleanup_pending": False})) as call:
            result = ROLLBACK.rollback("https://repo.getpatched.dev", "public", snapshot_id, expected_active_id=snapshot_id, expected_active_etag="pointer-etag")
        self.assertEqual(result, {"id": snapshot_id, "channel": "public", "active": True, "cleanup_pending": False})
        call.assert_called_once_with(
            f"https://repo.getpatched.dev/internal/repository-snapshots/public/{snapshot_id}/rollback", "POST",
            body={"expected_active_id": snapshot_id, "expected_active_etag": "pointer-etag"},
        )

    def test_rollback_accepts_jammy_snapshot_for_jammy_target(self):
        snapshot_id = "jammy-amd64-20261025T120000-r125-public"
        result_body = {"id": snapshot_id, "channel": "public", "active": True, "cleanup_pending": False}
        with patch.object(ROLLBACK.PUBLISH, "call", return_value=(201, result_body)):
            result = ROLLBACK.rollback("https://repo.getpatched.dev", "public", snapshot_id, "ubuntu-jammy-amd64", expected_active_id=snapshot_id, expected_active_etag="pointer-etag")
        self.assertEqual(result["id"], snapshot_id)

    def test_rollback_accepts_target_specific_debian_snapshot(self):
        snapshot_id = "bookworm-amd64-20261025T120000-r123-public"
        with patch.object(ROLLBACK.PUBLISH, "call", return_value=(201, {"id": snapshot_id, "channel": "public", "active": True})):
            result = ROLLBACK.rollback("https://repo.getpatched.dev", "public", snapshot_id, "debian-bookworm-amd64", expected_active_id=snapshot_id, expected_active_etag="pointer-etag")
        self.assertEqual(result["id"], snapshot_id)

    def test_rollback_requires_snapshot_id_to_match_selected_target(self):
        with self.assertRaisesRegex(ValueError, "selected target and channel"):
            ROLLBACK.rollback("https://repo.getpatched.dev", "public", "bookworm-amd64-20261025T120000-r123-public", "debian-trixie-amd64")

    def test_rollback_rejects_wrong_channel_snapshot_and_noncanonical_endpoint(self):
        with self.assertRaisesRegex(ValueError, "selected target and channel"):
            ROLLBACK.rollback("https://repo.getpatched.dev", "early", "focal-20261025T120000-r123-public")
        with self.assertRaisesRegex(ValueError, "configured HTTPS"):
            ROLLBACK.rollback("https://attacker.example", "public", "focal-20261025T120000-r123-public", expected_active_id="focal-20261025T120000-r123-public", expected_active_etag="pointer-etag")

    def test_rollback_requires_expected_active_id_from_the_same_channel_and_target(self):
        retained = "focal-20261025T120000-r123-public"
        with patch.object(ROLLBACK.PUBLISH, "call") as call:
            for expected_id in (None, "focal-20261025T120000-r123-early", "jammy-amd64-20261025T120000-r123-public"):
                with self.assertRaisesRegex(ValueError, "expected active snapshot ID"):
                    ROLLBACK.rollback("https://repo.getpatched.dev", "public", retained, expected_active_id=expected_id)
            call.assert_not_called()

    def test_retention_uses_only_the_canonical_gateway_and_requires_confirmed_channel_counts(self):
        counts = {"retained_snapshots": 10, "deleted_snapshots": 1, "pending_snapshots": 0,
                  "retained_builds": 3, "deleted_builds": 2, "pending_builds": 0, "deleted_objects": 20}
        result = {"channels": {"public": counts, "early": counts}, "rollback_snapshots_kept_per_channel": 5}
        with patch.object(RETENTION.PUBLISH, "call", return_value=(200, result)) as call:
            self.assertEqual(RETENTION.retain("https://repo.getpatched.dev", ["public", "early"]), result)
        call.assert_called_once_with("https://repo.getpatched.dev/internal/repository-snapshots/retention", "POST", body={"channels": ["public", "early"]})
        with self.assertRaisesRegex(ValueError, "configured HTTPS"):
            RETENTION.retain("https://attacker.example", ["public"])
        with self.assertRaisesRegex(ValueError, "unique public"):
            RETENTION.retain("https://repo.getpatched.dev", ["public", "public"])
        with patch.object(RETENTION.PUBLISH, "call", return_value=(200, {"channels": {"public": counts}, "rollback_snapshots_kept_per_channel": 99})):
            with self.assertRaisesRegex(RuntimeError, "unexpected rollback retention policy"):
                RETENTION.retain("https://repo.getpatched.dev", ["public"])

        target = "ubuntu-focal-amd64"
        per_target = {"target_id": target, "channels": {"public": {**counts, "swept_orphan_prefixes": 1,
                      "pending_orphan_prefixes": 0, "pending_scan_targets": 1}}, "rollback_snapshots_kept_per_channel": 5}
        with patch.object(RETENTION.PUBLISH, "call", return_value=(200, per_target)) as call:
            self.assertEqual(RETENTION.retain("https://repo.getpatched.dev", ["public"], target), per_target)
            call.assert_called_once_with("https://repo.getpatched.dev/internal/repository-snapshots/target/retention", "POST",
                                         body={"channels": ["public"], "target_id": target}, timeout=45)
            with self.assertRaisesRegex(RuntimeError, "requested retention target"):
                RETENTION.retain("https://repo.getpatched.dev", ["public"], "ubuntu-jammy-amd64")
            with self.assertRaisesRegex(ValueError, "one channel"):
                RETENTION.retain("https://repo.getpatched.dev", ["public", "early"], target)

        scoped_counts = per_target["channels"]["public"]
        def malformed_gateway_response(*args, **kwargs):
            return 200, json.loads('{"count":' + '1' * 4301 + '}')

        with patch.object(RETENTION.PUBLISH, "call", side_effect=malformed_gateway_response):
            with self.assertRaisesRegex(RuntimeError, "unreadable retention response"):
                RETENTION.retain("https://repo.getpatched.dev", ["public"], target)
        with (
            patch("sys.argv", ["retain-apt-snapshots.py"]),
            patch.object(RETENTION.PUBLISH, "validate_identity"),
            patch.object(RETENTION, "retain", side_effect=[RuntimeError("invalid active snapshot"), RuntimeError("unreadable retention response")] +
                     [{"channels": {channel: scoped_counts}} for channel in ["public"] * 2 + ["early"] * 4]) as retain,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(SystemExit, "ubuntu-focal-amd64 public, ubuntu-jammy-amd64 public"):
                RETENTION.main()
            self.assertEqual(retain.call_count, 8)

    def test_snapshot_files_reject_symlinked_index_files(self):
        target = self.dist / "main/binary-amd64/Packages.gz"
        target.unlink()
        outside = self.repository / "outside-index"
        outside.write_bytes(b"not a repository index")
        target.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            PUBLISH.snapshot_files(self.repository)

    def test_release_hash_mismatch_is_rejected_before_signature_checks(self):
        content = b"Packages index\n"
        index = self.dist / "main/binary-amd64/Packages"
        index.parent.mkdir(parents=True, exist_ok=True)
        index.write_bytes(content)
        self.dist.mkdir(parents=True, exist_ok=True)
        self.dist.joinpath("Release").write_text(f"Architectures: amd64\nSHA256:\n {'0' * 64} {len(content)} main/binary-amd64/Packages\n")
        with self.assertRaisesRegex(ValueError, "SHA256 does not match"):
            PUBLISH.verify_release(self.repository, "0" * 40)

    def test_real_signatures_verify_only_with_configured_primary_key_fingerprint(self):
        packages = self.dist / "main/binary-amd64/Packages"
        packages.parent.mkdir(parents=True, exist_ok=True)
        content = b"Package: getpatched-test\nVersion: 1.0\nArchitecture: amd64\n"
        packages.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        (self.dist / "Release").write_text(
            "Origin: GetPatched\nSuite: focal\nArchitectures: amd64\nComponents: main\nSHA256:\n"
            f" {digest} {len(content)} main/binary-amd64/Packages\n"
        )
        signer = self.repository / "signer"
        signer.mkdir(mode=0o700)
        env = {**os.environ, "GNUPGHOME": str(signer)}
        generated = subprocess.run(
            ["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", "GetPatched Test <test@getpatched.dev>", "ed25519", "sign", "0"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        if generated.returncode:
            raise RuntimeError(f"temporary GPG key generation failed: {generated.stderr[-2000:]}")
        listed = subprocess.run(["gpg", "--batch", "--with-colons", "--list-secret-keys"], check=True, capture_output=True, text=True, env=env).stdout
        fingerprint = next(line.split(":")[9] for line in listed.splitlines() if line.startswith("fpr:"))
        GENERATOR.sign_release(self.dist, signer, fingerprint)
        PUBLISH.verify_release(self.repository, fingerprint)
        with self.assertRaisesRegex(ValueError, "does not match the configured primary-key fingerprint"):
            PUBLISH.verify_release(self.repository, "0" * 40)

        original_run = PUBLISH.subprocess.run
        other_fingerprint = "1" * 40
        def substituted_signer(command, **kwargs):
            if "--with-colons" in command and "--list-keys" in command:
                result = original_run(command, **kwargs)
                return subprocess.CompletedProcess(command, 0, stdout=result.stdout + f"pub:u:255:22:OTHER::::::\nfpr:::::::::{other_fingerprint}:\n", stderr=result.stderr)
            if "--decrypt" in command or "--verify" in command:
                result = original_run(command, **kwargs)
                status = result.stderr.decode("utf-8", errors="replace")
                status += f"\n[GNUPG:] VALIDSIG {other_fingerprint} 2026-10-25 1792957274 0 4 0 1 8 01 {other_fingerprint}\n"
                return subprocess.CompletedProcess(command, result.returncode, stdout=result.stdout, stderr=status.encode())
            return original_run(command, **kwargs)
        for state in ("EXPKEYSIG", "EXPSIG", "REVKEYSIG"):
            def not_current(command, state=state, **kwargs):
                result = original_run(command, **kwargs)
                if "--decrypt" in command or "--verify" in command:
                    result.stderr = result.stderr.replace(b"] GOODSIG ", f"] {state} ".encode())
                return result
            with self.subTest(state=state), patch.object(PUBLISH.subprocess, "run", side_effect=not_current):
                with self.assertRaisesRegex(ValueError, "signature is not valid under the published archive key"):
                    PUBLISH.verify_release(self.repository, fingerprint)
        with patch.object(PUBLISH.subprocess, "run", side_effect=substituted_signer):
            with self.assertRaisesRegex(ValueError, "signature is not valid under the published archive key"):
                PUBLISH.verify_release(self.repository, fingerprint)

    def test_release_verification_requires_a_full_fingerprint(self):
        with self.assertRaisesRegex(ValueError, "configured 40- or 64-character"):
            PUBLISH.verify_release(self.repository, "short")

    def test_publication_requires_the_pinned_github_environment_and_workflow(self):
        values = {
            "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REPOSITORY": "getpatched/platform", "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main",
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://pipelines.actions.githubusercontent.com/token", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "test-only",
        }
        with patch.dict(os.environ, values, clear=True):
            PUBLISH.validate_identity()
            with patch.object(PUBLISH, "open_without_redirect", return_value=io.BytesIO(b"[]")):
                with self.assertRaisesRegex(RuntimeError, "did not issue an OIDC token"):
                    PUBLISH.request_token()
        with patch.dict(os.environ, {**values, "GITHUB_EVENT_NAME": "workflow_run"}, clear=True):
            PUBLISH.validate_identity()
        with patch.dict(os.environ, {**values, "GITHUB_REF": "refs/heads/feature"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "restricted"):
                PUBLISH.validate_identity()
        with patch.dict(os.environ, {**values, "GITHUB_WORKFLOW_REF": "getpatched/platform/.github/workflows/private-staging.yml@refs/heads/main"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "protected GetPatched workflow"):
                PUBLISH.validate_identity()

    def test_publication_rejects_non_getpatched_hosts_before_requesting_an_oidc_token(self):
        with self.assertRaisesRegex(ValueError, "HTTPS repo.getpatched.dev gateway"):
            PUBLISH.publish("https://attacker.example", "public", "snapshot-001", ["pilot"], self.repository, "0" * 40)


if __name__ == "__main__":
    unittest.main()
