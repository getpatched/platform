from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
import hashlib
from http.client import IncompleteRead
import importlib.util
import io
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
from urllib.error import HTTPError, URLError
from unittest.mock import patch
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("build_apt_snapshot", ROOT / "scripts" / "build-apt-snapshot.py")
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)


def asset_response(content, declared_size=None):
    response = io.BytesIO(content)
    response.headers = {"Content-Length": str(len(content) if declared_size is None else declared_size)}
    return response


def release_record(state="public"):
    return {
        "id": "libarchive-3-4-0-getpatched1", "state": state,
        "repository": "getpatched/packaging-libarchive", "tag": "getpatched/3.4.0-2ubuntu1.5+getpatched1",
        "source_commit": "a" * 40,
        "required_assets": [{"name": "libarchive13_amd64.deb", "sha256": "b" * 64}],
        "source_assets": [{"name": "libarchive_3.4.0.dsc", "sha256": "c" * 64}],
    }


class SnapshotAssemblyContract(unittest.TestCase):
    def test_new_debian_sources_are_limited_to_enrolled_suites(self):
        for source in ("curl", "expat", "python-msgpack"):
            record = dict(release_record(), repository="getpatched/packaging-" + source)
            for suite in ("bookworm", "trixie", "focal"):
                target = ("ubuntu-" if suite == "focal" else "debian-") + suite + "-amd64"
                record["tag"] = "getpatched/" + target + "/1.0+getpatched1"
                if suite == "focal" or (source == "curl" and suite == "bookworm"):
                    with self.assertRaises(ValueError):
                        BUILD.validate_release(record, suite)
                else:
                    BUILD.validate_release(record, suite)

    def test_snapshot_targets_are_suite_scoped_and_arm64_stays_disabled(self):
        for suite in ("focal", "jammy", "bookworm", "trixie"):
            BUILD.validate_snapshot_target(suite, "amd64")
        for suite, architecture in (("jammy", "arm64"), ("bookworm", "arm64"), ("trixie", "arm64"), ("sid", "amd64")):
            with self.subTest(suite=suite, architecture=architecture), self.assertRaisesRegex(ValueError, "not enabled"):
                BUILD.validate_snapshot_target(suite, architecture)
        self.assertEqual(BUILD.snapshot_id_prefix("focal", "amd64"), "focal-")
        self.assertEqual(BUILD.snapshot_id_prefix("jammy", "amd64"), "jammy-amd64-")
        self.assertEqual(BUILD.snapshot_id_prefix("bookworm", "amd64"), "bookworm-amd64-")

    def test_cli_exposes_debian_suites_as_supported_targets(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/build-apt-snapshot.py"), "--help"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("{focal,jammy,bookworm,trixie}", result.stdout)

    def test_active_snapshot_identity_is_bound_to_suite_and_architecture(self):
        releases = [release_record()]
        focal = {"id": "focal-20261025T120000-r123-public", "release_ids": [releases[0]["id"]], "healthy": True}
        bookworm = {"id": "bookworm-amd64-20261025T120000-r123-public", "release_ids": [releases[0]["id"]], "healthy": True}
        self.assertTrue(BUILD.snapshot_inventory_matches(releases, focal, "public"))
        self.assertTrue(BUILD.snapshot_inventory_matches(releases, bookworm, "public", "bookworm", "amd64"))
        self.assertFalse(BUILD.snapshot_inventory_matches(releases, focal, "public", "bookworm", "amd64"))
        self.assertFalse(BUILD.snapshot_inventory_matches(releases, focal, "early"))

    def test_index_manifest_reads_only_requested_suite(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            focal = repository / "dists/focal/Release"
            bookworm = repository / "dists/bookworm/Release"
            focal.parent.mkdir(parents=True)
            bookworm.parent.mkdir(parents=True)
            focal.write_text("focal")
            bookworm.write_text("bookworm")
            manifest = BUILD.index_manifest(repository, "bookworm")
        self.assertEqual([item["path"] for item in manifest], ["dists/bookworm/Release"])

    def test_valid_public_and_sponsor_release_records_are_accepted(self):
        BUILD.validate_release(release_record())
        BUILD.validate_release(release_record("sponsor-period"))
        BUILD.validate_release(dict(release_record(), tag="getpatched/+1"))

    def test_immutable_provenance_sidecars_are_allowed_as_source_pool_assets(self):
        release = release_record()
        release["source_assets"].extend([
            {"name": "build-provenance.json", "sha256": "d" * 64},
            {"name": "source-provenance.json", "sha256": "e" * 64},
        ])
        BUILD.validate_release(release)

    def test_target_qualified_tags_must_match_the_snapshot(self):
        release = release_record()
        release["tag"] = "getpatched/ubuntu-focal-amd64/3.4.0-2ubuntu1.5+getpatched1"
        BUILD.validate_release(release, "focal", "amd64")
        with self.assertRaisesRegex(ValueError, "invalid pilot package record"):
            BUILD.validate_release(release, "jammy", "amd64")

    def test_inventory_rejects_other_repositories_and_unsafe_asset_names(self):
        invalid = release_record()
        invalid["repository"] = "attacker/packaging-libarchive"
        with self.assertRaisesRegex(ValueError, "invalid pilot package record"):
            BUILD.validate_release(invalid)
        invalid = release_record()
        invalid["source_assets"][0]["name"] = "../outside.dsc"
        with self.assertRaisesRegex(ValueError, "invalid source_assets entry"):
            BUILD.validate_release(invalid)

    def test_inventory_accepts_selected_public_batch_recipe_repositories(self):
        for package in ("libpng1.6", "libgit2", "tiff", "poppler", "c-ares", "brotli"):
            release = release_record()
            release["repository"] = f"getpatched/packaging-{package}"
            BUILD.validate_release(release)

    def test_inventory_requires_binary_and_complete_source_descriptor(self):
        invalid = release_record()
        invalid["required_assets"] = [{"name": "debug.txt", "sha256": "b" * 64}]
        with self.assertRaisesRegex(ValueError, "no binary package"):
            BUILD.validate_release(invalid)
        invalid = release_record()
        invalid["source_assets"] = [{"name": "libarchive.orig.tar.xz", "sha256": "c" * 64}]
        with self.assertRaisesRegex(ValueError, "no Debian source descriptor"):
            BUILD.validate_release(invalid)

    def test_public_channel_excludes_sponsor_period_candidate(self):
        releases = [release_record(), release_record("sponsor-period")]
        selected = [release for release in releases if release["state"] == "public"]
        self.assertEqual([release["id"] for release in selected], ["libarchive-3-4-0-getpatched1"])

    def test_early_channel_includes_public_and_sponsor_period_candidates(self):
        releases = [release_record(), release_record("sponsor-period")]
        selected = [release for release in releases if release["state"] in {"public", "sponsor-period"}]
        self.assertEqual(len(selected), 2)

    def test_snapshot_noop_requires_a_healthy_active_snapshot_with_the_exact_release_set(self):
        releases = [release_record()]
        active = {"id": "focal-20261025T120000-r123-public", "release_ids": [releases[0]["id"]], "healthy": True}
        self.assertTrue(BUILD.snapshot_inventory_matches(releases, active, "public"))
        self.assertFalse(BUILD.snapshot_inventory_matches(releases, {**active, "healthy": False}, "public"))
        self.assertFalse(BUILD.snapshot_inventory_matches(releases, {**active, "release_ids": ["another-release"]}, "public"))
        self.assertFalse(BUILD.snapshot_inventory_matches(releases, {**active, "id": "untrusted"}, "public"))
        self.assertFalse(BUILD.snapshot_inventory_matches(releases, None, "public"))

    def test_inventory_status_distinguishes_index_lag_from_unavailable_metadata(self):
        releases = [release_record()]
        active = {"id": "focal-20261025T120000-r123-public", "release_ids": [releases[0]["id"]], "healthy": True}
        for records, snapshot, expected in (
            (releases, active, "current snapshot"),
            (releases + [dict(release_record(), id="libarchive-new")], active, "snapshot inventory differs from eligible releases"),
            (releases, {**active, "healthy": False}, "unhealthy snapshot"),
            (releases, {**active, "id": active["id"].replace("public", "early")}, "unhealthy snapshot"),
            (releases, {**active, "release_ids": active["release_ids"] * 2}, "unhealthy snapshot"),
            (releases, {**active, "release_ids": []}, "unhealthy snapshot"),
            (releases, {**active, "release_ids": [f"release-{i}" for i in range(33)]}, "unhealthy snapshot"),
            (releases, None, "active snapshot unavailable"),
            ([], None, "active snapshot unavailable"),
        ):
            with self.subTest(expected=expected):
                result = BUILD.inventory_status({"releases": records, "active_snapshot": snapshot}, "public", "focal", "amd64")
                self.assertEqual(result, f"Authenticated inventory for public focal/amd64: {len(records)} release records, {expected}")

    def test_inventory_status_does_not_report_private_release_details(self):
        private = release_record("sponsor-period")
        result = BUILD.inventory_status({"releases": [private], "active_snapshot": None}, "early", "focal", "amd64")
        self.assertNotIn(private["id"], result)
        self.assertNotIn(private["tag"], result)
        with self.assertRaisesRegex(ValueError, "release that is not public"):
            BUILD.inventory_status({"releases": [private], "active_snapshot": None}, "public", "focal", "amd64")

    def test_exact_libxml2_public_inventory_distinguishes_eligibility_from_active_snapshot(self):
        evidence = json.loads((ROOT / "evidence/production-apt-libxml2-sponsor-window-20261207.json").read_text())
        deadline = datetime.fromisoformat(evidence["publicAfter"])
        release_id = "libxml2-ubuntu-focal-amd64-2-9-10-dfsg-5ubuntu0-20-04-10-getpatched1"
        release = {
            **release_record(), "id": release_id, "repository": "getpatched/packaging-libxml2",
            "tag": f"getpatched/ubuntu-focal-amd64/{evidence['sourceVersion']}",
            "required_assets": [{"name": name, "sha256": digest}
                                for name, digest in evidence["privateBinaryExpectedHashes"].items()],
            "source_assets": [{"name": name, "sha256": digest}
                              for name, digest in evidence["verifiedSourceHashes"].items()],
        }
        active = {"id": "focal-20261214T073000-r123-public", "release_ids": [release_id], "healthy": True}
        for records, snapshot, expected in (
            ([release_record()], None, "absent from public inventory"),
            ([release], None, "No healthy public snapshot"),
            ([release], {**active, "id": active["id"].replace("public", "early")}, "No healthy public snapshot"),
            ([release], {**active, "release_ids": ["different-release"]}, "active public snapshot omits it"),
            ([release], active, "is in the active public snapshot"),
        ):
            with self.subTest(expected=expected):
                result = BUILD.libxml2_inventory_status({"releases": records, "active_snapshot": snapshot}, "public", deadline)
                self.assertIn(expected, result)
                self.assertNotIn(release["id"], result)
        with self.assertRaisesRegex(ValueError, "identity differs"):
            BUILD.libxml2_inventory_status({"releases": [{**release, "id": "aliased-libxml2"}],
                                           "active_snapshot": active}, "public", deadline)
        with self.assertRaisesRegex(ValueError, "without an eligible record"):
            BUILD.libxml2_inventory_status({"releases": [release_record()], "active_snapshot": active}, "public", deadline)
        changed_binary = {**release["required_assets"][0], "sha256": "0" * 64}
        with self.assertRaisesRegex(ValueError, "digests differ"):
            BUILD.libxml2_inventory_status({"releases": [{**release, "required_assets": [
                changed_binary, *release["required_assets"][1:],
            ]}], "active_snapshot": active}, "public", deadline)
        invalid_name = {**release["required_assets"][0], "name": 42}
        with self.assertRaisesRegex(ValueError, "invalid required_assets"):
            BUILD.libxml2_inventory_status({"releases": [{**release, "required_assets": [invalid_name]}],
                                           "active_snapshot": active}, "public", deadline)
        with self.assertRaisesRegex(ValueError, "ambiguous or unexpected"):
            BUILD.libxml2_inventory_status({"releases": [release, release], "active_snapshot": active}, "public", deadline)

        early = {**release, "state": "sponsor-period", "public_after": evidence["publicAfter"]}
        early_snapshot = {**active, "id": active["id"].replace("public", "early")}
        for record, checked_at, expected in (
            (early, deadline - timedelta(microseconds=1), "within its sponsor window"),
            (early, deadline, "due for promotion"),
            ({**early, "state": "public"}, deadline, "marked public"),
        ):
            with self.subTest(expected=expected):
                result = BUILD.libxml2_inventory_status({"releases": [record], "active_snapshot": early_snapshot},
                                                        "early", checked_at)
                self.assertIn(expected, result)
                self.assertIn("is in the active early snapshot", result)
                for private_detail in (record["id"], evidence["publicAfter"], *evidence["privateBinaryExpectedHashes"].values()):
                    self.assertNotIn(private_detail, result)
        changed = {**early, "public_after": (deadline + timedelta(seconds=1)).isoformat()}
        with self.assertRaisesRegex(ValueError, "deadline differs"):
            BUILD.libxml2_inventory_status({"releases": [changed], "active_snapshot": early_snapshot}, "early", deadline)
        with self.assertRaisesRegex(ValueError, "public state before"):
            BUILD.libxml2_inventory_status({"releases": [release], "active_snapshot": active}, "public",
                                           deadline - timedelta(microseconds=1))

    def test_exact_inventory_reports_early_when_public_check_fails(self):
        empty = {"releases": [], "active_snapshot": None}
        args = ["build-apt-snapshot.py", "--suite", "focal", "--channel", "both", "--inventory-only", "--check-libxml2-public"]
        for scenario in ("mismatch", "truncated", "premature", "unreadable-evidence"):
            read_fails = scenario == "truncated"
            output = io.StringIO()
            reads = [IncompleteRead(b"private upstream details") if read_fails else empty, empty]
            checks = (["Early observation"] if read_fails
                      else [ValueError("private candidate details"), "Early observation"])
            if scenario == "premature":
                checks[0] = BUILD.PrematurePublicInventory("It is in the active public snapshot. Public state before the recorded sponsor deadline.")
            if scenario == "unreadable-evidence":
                checks[0] = OSError("private file details")
            with (
                self.subTest(scenario=scenario), patch.object(sys, "argv", args),
                patch.object(BUILD.PUBLISH, "validate_identity"),
                patch.object(BUILD, "fetch_inventory", side_effect=reads) as fetch,
                patch.object(BUILD, "libxml2_inventory_status", side_effect=checks),
                patch.object(BUILD, "assemble_channel") as assemble, redirect_stdout(output),
            ):
                with self.assertRaisesRegex(SystemExit, "inventory verification failed for public"):
                    BUILD.main()
                self.assertEqual([call.args[1] for call in fetch.call_args_list], ["public", "early"])
                self.assertIn("Early observation", output.getvalue())
                self.assertNotIn("private", output.getvalue())
                if scenario == "premature":
                    self.assertIn("active public snapshot", output.getvalue())
                    self.assertIn("Public state before the recorded sponsor deadline", output.getvalue())
                assemble.assert_not_called()

    def test_inventory_rejects_nonobject_gateway_payload(self):
        with (
            patch.object(BUILD, "request_headers", return_value={}),
            patch.object(BUILD.PUBLISH, "open_without_redirect", return_value=io.BytesIO(b"[]")),
            self.assertRaisesRegex(RuntimeError, "unexpected snapshot inventory identity"),
        ):
            BUILD.fetch_inventory("https://repo.getpatched.dev", "public")

    def test_inventory_status_accepts_legacy_records_without_source_assets(self):
        release = {**release_record(), "source_assets": []}
        active = {"id": "focal-20261025T120000-r123-public", "release_ids": [release["id"]], "healthy": True}
        self.assertIn("current snapshot", BUILD.inventory_status(
            {"releases": [release], "active_snapshot": active}, "public", "focal", "amd64"))

    def test_sponsor_inventory_reports_clock_and_deadline_counts_only(self):
        now = BUILD.dt.datetime.fromisoformat("2026-12-14T07:11:05.031+00:00")
        private = release_record("sponsor-period")
        records = [
            {**private, "public_after": BUILD.PENDING_SPONSOR_DEADLINE},
            {**private, "public_after": "2026-12-14T07:11:05.032Z"},
            {**private, "public_after": "2026-12-14T07:11:05.031Z"},
            {**private, "public_after": "2026-12-14T08:11:05.030+01:00"},
            {**private, "public_after": "2026-12-14T07:11:05.031"},
            {**private, "public_after": "2026-13-14T07:11:05.031Z"},
            {**private, "public_after": "2026-12-14T07:11:05.031+00:60"},
            private,
            {**release_record(), "public_after": "2026-12-14T07:11:05.030Z"},
        ]
        self.assertEqual(BUILD.sponsor_promotion_status(records, now, "jammy", "amd64"),
                         "Sponsor promotion in jammy/amd64 inventory: 1 awaiting clock, 1 within window, "
                         "2 due, 4 with unrecognized deadlines")

    def test_inventory_only_reports_both_channels_without_building(self):
        output = io.StringIO()
        inventory = {"releases": [], "active_snapshot": None}
        with (
            patch.object(sys, "argv", ["build-apt-snapshot.py", "--inventory-only", "--suite", "jammy"]),
            patch.object(BUILD.PUBLISH, "validate_identity") as validate_identity,
            patch.object(BUILD, "fetch_inventory", return_value=inventory) as fetch,
            patch.object(BUILD, "assemble_channel") as assemble,
            redirect_stdout(output),
        ):
            BUILD.main()
        validate_identity.assert_called_once()
        self.assertEqual(fetch.call_count, 2)
        assemble.assert_not_called()
        self.assertEqual(output.getvalue().splitlines(), [
            "Authenticated inventory for public jammy/amd64: 0 release records, active snapshot unavailable",
            "Authenticated inventory for early jammy/amd64: 0 release records, active snapshot unavailable",
            "Sponsor promotion in jammy/amd64 inventory: 0 awaiting clock, 0 within window, 0 due, 0 with unrecognized deadlines",
        ])

    def test_unchanged_channel_skips_download_index_generation_and_staging(self):
        releases = [release_record()]
        active = {"id": "focal-20261025T120000-r123-public", "release_ids": [releases[0]["id"]], "healthy": True}
        with patch.object(BUILD, "fetch_inventory", return_value={"releases": releases, "active_snapshot": active}):
            with tempfile.TemporaryDirectory() as temporary:
                result = BUILD.assemble_channel("https://repo.getpatched.dev", "public", Path(temporary))
                self.assertEqual(result["unchanged"], True)
                self.assertIsNone(result["snapshot_build"])
                self.assertFalse((Path(temporary) / "public").exists())

    def test_empty_target_inventory_is_a_noop_and_does_not_publish_empty_indexes(self):
        with patch.object(BUILD, "fetch_inventory", return_value={"releases": [], "active_snapshot": None}), tempfile.TemporaryDirectory() as temporary:
            result = BUILD.assemble_channel("https://repo.getpatched.dev", "public", Path(temporary), suite="bookworm")
        self.assertTrue(result["unchanged"])
        self.assertEqual(result["release_count"], 0)
        self.assertIsNone(result["snapshot_build"])

    def test_empty_inventory_with_active_snapshot_fails_closed(self):
        active = {"id": "bookworm-amd64-20261025T120000-r123-public", "release_ids": ["withdrawn"], "healthy": True}
        with patch.object(BUILD, "fetch_inventory", return_value={"releases": [], "active_snapshot": active}), tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(RuntimeError, "active snapshot still exists"):
                BUILD.assemble_channel("https://repo.getpatched.dev", "public", Path(temporary), suite="bookworm")

    def test_changed_channel_result_marks_snapshot_as_changed(self):
        releases = [release_record()]
        inventory_time = BUILD.dt.datetime.fromisoformat("2026-10-25T12:00:00+00:00")
        events = []

        def clock_now(_timezone):
            events.append("timestamp")
            return inventory_time

        def fetch_inventory(*_args):
            events.append("inventory")
            return {"releases": releases, "active_snapshot": None}

        with patch.object(BUILD.dt, "datetime", wraps=BUILD.dt.datetime) as clock, \
             patch.object(BUILD, "fetch_inventory", side_effect=fetch_inventory), \
             patch.object(BUILD, "download_asset"), \
             patch.object(BUILD.GENERATOR, "generate", return_value={"indexes": ["Packages"]}), \
             patch.object(BUILD, "register_unsigned_build", return_value=7), \
             patch.dict(BUILD.os.environ, {"GITHUB_RUN_ID": "123"}), tempfile.TemporaryDirectory() as temporary:
            clock.now.side_effect = clock_now
            result = BUILD.assemble_channel("https://repo.getpatched.dev", "public", Path(temporary))
        self.assertIs(result["unchanged"], False)
        self.assertEqual(result["snapshot_build"], "focal-20261025T120000-r123-public")
        self.assertEqual(events, ["timestamp", "inventory"])

    def test_multiple_release_revisions_share_source_tarballs_but_keep_provenance_out_of_the_pool(self):
        first = release_record()
        second = release_record()
        second["id"] = "libarchive-3-4-0-getpatched2"
        second["tag"] = "getpatched/3.4.0-2ubuntu1.5+getpatched2"
        second["required_assets"] = [{"name": "libarchive13_3.4.0+getpatched2_amd64.deb", "sha256": "d" * 64}]
        descriptor = {"name": "libarchive_3.4.0.dsc", "sha256": "c" * 64}
        shared = {"name": "libarchive_3.4.0.orig.tar.xz", "sha256": hashlib.sha256(b"shared upstream source").hexdigest()}
        first["source_assets"] = [descriptor, shared]
        first["source_assets"].extend([
            {"name": "build-provenance.json", "sha256": "d" * 64},
            {"name": "source-provenance.json", "sha256": "e" * 64},
        ])
        second["source_assets"] = [
            {"name": "libarchive_3.4.0+getpatched2.dsc", "sha256": "e" * 64}, shared,
            {"name": "build-provenance.json", "sha256": "f" * 64},
            {"name": "source-provenance.json", "sha256": "a" * 64},
        ]
        release_records = [first, second]
        source_downloads = []
        downloaded_assets = []

        def download(_endpoint, _channel, _release, asset, target, **_kwargs):
            downloaded_assets.append(asset["name"])
            if asset["name"].endswith((".dsc", ".orig.tar.xz")):
                if asset["name"].endswith(".orig.tar.xz"):
                    source_downloads.append(asset["name"])
                    target.write_bytes(b"shared upstream source")
                else:
                    target.write_bytes(asset["name"].encode())
            else:
                target.write_bytes(asset["name"].encode())

        with patch.object(BUILD, "fetch_inventory", return_value={"releases": release_records, "active_snapshot": None}), \
             patch.object(BUILD, "download_asset", side_effect=download), \
             patch.object(BUILD.GENERATOR, "generate", return_value={"indexes": ["Packages"]}), \
             patch.object(BUILD, "register_unsigned_build", return_value=7), \
             patch.dict(BUILD.os.environ, {"GITHUB_RUN_ID": "123"}), tempfile.TemporaryDirectory() as temporary:
            result = BUILD.assemble_channel("https://repo.getpatched.dev", "public", Path(temporary))

        self.assertFalse(result["unchanged"])
        self.assertEqual(source_downloads, ["libarchive_3.4.0.orig.tar.xz"])
        self.assertIn("libarchive_3.4.0.dsc", downloaded_assets)
        self.assertIn("libarchive_3.4.0+getpatched2.dsc", downloaded_assets)
        self.assertTrue(set(BUILD.GENERATOR.PROVENANCE_SIDECAR_NAMES).isdisjoint(downloaded_assets))

    def test_workflow_build_withholds_failed_suite_and_continues_other_suites(self):
        roots = {}

        def assemble(_endpoint, channel, root, *, suite, force_refresh):
            self.assertTrue(force_refresh)
            if suite not in roots:
                self.assertFalse(any(previous.exists() for previous in roots.values()))
                roots[suite] = root
            self.assertTrue(root.exists())
            if suite == "focal" and channel == "early":
                raise RuntimeError("early download failed")
            snapshot_id = None if suite in ("bookworm", "trixie") else f"{suite}-{channel}"
            return {"suite": suite, "channel": channel, "architecture": "amd64", "snapshot_build": snapshot_id}

        with tempfile.TemporaryDirectory() as temporary, \
             patch.object(BUILD.PUBLISH, "validate_identity"), \
             patch.object(BUILD, "assemble_channel", side_effect=assemble) as builder, \
             redirect_stdout(io.StringIO()) as log, redirect_stderr(io.StringIO()) as diagnostics:
            output = Path(temporary) / "outputs"
            with patch.object(sys, "argv", ["builder", "--force-refresh", "--workflow-output", str(output)]):
                BUILD.main()
            results = dict(line.split("=", 1) for line in output.read_text().splitlines())

        self.assertEqual(json.loads(results["failed_suites"]), ["focal"])
        self.assertEqual([row["snapshot_build"] for row in json.loads(results["snapshot_ids"])],
                         ["jammy-public", "jammy-early"])
        self.assertEqual(builder.call_count, 8)
        self.assertFalse(any(root.exists() for root in roots.values()))
        self.assertNotIn("focal-public", log.getvalue())
        self.assertIn("Snapshot assembly failed for focal: early download failed", diagnostics.getvalue())

    def test_malformed_worker_inventory_fails_only_the_affected_suite(self):
        for malformed in (None, dict(release_record(), state=[]), dict(release_record(), id=123)):
            def fetch(_endpoint, channel, suite, _architecture):
                releases = [malformed] if suite == "focal" and channel == "early" else []
                return {"releases": releases, "active_snapshot": None}

            with self.subTest(malformed=malformed), \
                 patch.object(BUILD, "fetch_inventory", side_effect=fetch) as inventory, \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as diagnostics:
                result = BUILD.assemble_targets("https://repo.getpatched.dev")
                self.assertEqual(result, ([], ["focal"]))
                self.assertEqual(inventory.call_count, 8)
                self.assertIn("invalid pilot package record", diagnostics.getvalue())

    def test_workflow_build_with_no_changes_returns_no_signing_work(self):
        with patch.object(BUILD, "fetch_inventory", return_value={"releases": [], "active_snapshot": None}), \
             patch.object(BUILD, "register_unsigned_build") as register, redirect_stdout(io.StringIO()):
            result = BUILD.assemble_targets("https://repo.getpatched.dev")
        self.assertEqual(result, ([], []))
        register.assert_not_called()

    def test_public_download_follows_github_release_redirects_but_private_download_does_not(self):
        class Response:
            headers = {"Content-Length": "8"}
            def __init__(self): self.body = b"asset123"
            def __enter__(self): return self
            def __exit__(self, *_): return None
            def read(self, _size):
                body, self.body = self.body, b""
                return body
        class Opener:
            def __init__(self, handler=None): self.handler = handler
            def open(self, _request, timeout): self.timeout = timeout; return Response()
        release = {"id": "libarchive-getpatched1", "repository": "getpatched/packaging-libarchive"}
        asset = {"name": "libarchive.dsc", "sha256": __import__("hashlib").sha256(b"asset123").hexdigest()}
        with patch.object(BUILD, "public_asset_url", return_value="https://github.com/getpatched/packaging-libarchive/releases/download/tag/libarchive.dsc"), \
             patch.object(BUILD.urllib.request, "build_opener", side_effect=lambda *handlers: Opener(handlers)), \
             patch.object(BUILD, "request_headers", return_value={"Authorization": "Bearer test"}), tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "public.dsc"
            BUILD.download_asset("https://repo.getpatched.dev", "public", release, asset, target)
            self.assertEqual(target.read_bytes(), b"asset123")
            target = Path(temporary) / "private.deb"
            BUILD.download_asset("https://repo.getpatched.dev", "early", release, {**asset, "name": "pkg.deb"}, target, private_binary=True)
            self.assertEqual(target.read_bytes(), b"asset123")

    def test_public_asset_download_recovers_from_a_transient_github_failure(self):
        asset_url = "https://github.com/getpatched/packaging-libarchive/releases/download/tag/libarchive.dsc"
        release = release_record()
        content = b"verified asset"
        asset = {"name": "libarchive.dsc", "sha256": hashlib.sha256(content).hexdigest()}
        opener = BUILD.urllib.request.build_opener()
        with patch.object(BUILD, "public_asset_url", return_value=asset_url) as lookup, \
             patch.object(BUILD.urllib.request, "build_opener", return_value=opener), \
             patch.object(opener, "open", side_effect=[HTTPError(asset_url, 503, "unavailable", {}, None), asset_response(content)]) as open_asset, \
             patch.object(BUILD.time, "sleep") as retry_wait, \
             tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / asset["name"]
            BUILD.download_asset("https://repo.getpatched.dev", "public", release, asset, target)
            self.assertEqual(target.read_bytes(), content)
            self.assertEqual(open_asset.call_count, 2)
            self.assertEqual(lookup.call_count, 2)
            self.assertEqual(list(target.parent.iterdir()), [target])
            retry_wait.assert_called_once_with(1)

    def test_partial_private_asset_download_retries_without_exposing_incomplete_files(self):
        content = b"verified asset"
        asset = {"name": "libarchive.deb", "sha256": hashlib.sha256(content).hexdigest()}
        responses = [asset_response(content[:4], len(content)), asset_response(content[:7], len(content)), asset_response(content)]
        with patch.object(BUILD, "request_headers", return_value={"Authorization": "Bearer test"}), \
             patch.object(BUILD.PUBLISH, "open_without_redirect", side_effect=responses) as open_asset, \
             patch.object(BUILD.time, "sleep") as retry_wait, \
             tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / asset["name"]

            def check_cleanup(_delay):
                self.assertEqual(list(target.parent.iterdir()), [])

            retry_wait.side_effect = check_cleanup
            BUILD.download_asset("https://repo.getpatched.dev", "early", release_record(), asset, target, private_binary=True)
            self.assertEqual(target.read_bytes(), content)
            self.assertEqual(open_asset.call_count, 3)
            self.assertEqual([call.args for call in retry_wait.call_args_list], [(1,), (2,)])

    def test_download_stops_on_credentials_or_bad_digest_and_bounds_transient_retries(self):
        failures = [
            (HTTPError("https://example.test/asset", 401, "denied", {}, None), RuntimeError, "HTTP 401", 1),
            (HTTPError("https://repo.getpatched.dev/pool/main/l/libarchive/libarchive.dsc", 500, "stored release identity", {}, None), RuntimeError, "HTTP 500", 1),
            (HTTPError("https://repo.getpatched.dev/asset", 502, "stored checksum", {}, None), RuntimeError, "HTTP 502", 1),
            (HTTPError("https://repo.getpatched.dev/asset", 503, "stored release identity", {}, None), RuntimeError, "HTTP 503", 1),
            (asset_response(b"bad bytes"), ValueError, "SHA-256", 1),
            (TimeoutError(), RuntimeError, "transfer interrupted", 3),
            (URLError(socket.gaierror(socket.EAI_NONAME, "unknown host")), RuntimeError, "connection failed", 1),
            (URLError(ssl.SSLCertVerificationError("certificate could not be verified")), RuntimeError, "connection failed", 1),
        ]
        asset = {"name": "libarchive.dsc", "sha256": "a" * 64}
        for failure, error_type, message, attempts in failures:
            result = [failure] if not isinstance(failure, BaseException) else failure
            with self.subTest(message=message), \
                 patch.object(BUILD, "open_release_asset", side_effect=result) as open_asset, \
                 patch.object(BUILD.time, "sleep"), tempfile.TemporaryDirectory() as temporary:
                target = Path(temporary) / asset["name"]
                with self.assertRaisesRegex(error_type, message):
                    BUILD.download_asset("https://repo.getpatched.dev", "public", release_record(), asset, target)
                self.assertEqual(open_asset.call_count, attempts)
                self.assertEqual(list(target.parent.iterdir()), [])

    def test_temporary_dns_and_tls_interruptions_retry(self):
        content = b"verified asset"
        asset = {"name": "libarchive.dsc", "sha256": hashlib.sha256(content).hexdigest()}
        reasons = [socket.gaierror(socket.EAI_AGAIN, "temporary DNS failure"), ssl.SSLEOFError("TLS connection interrupted")]
        for reason in reasons:
            with self.subTest(reason=reason), \
                 patch.object(BUILD, "open_release_asset", side_effect=[URLError(reason), asset_response(content)]) as open_asset, \
                 patch.object(BUILD.time, "sleep"), tempfile.TemporaryDirectory() as temporary:
                target = Path(temporary) / asset["name"]
                BUILD.download_asset("https://repo.getpatched.dev", "public", release_record(), asset, target)
                self.assertEqual(open_asset.call_count, 2)
                self.assertEqual(target.read_bytes(), content)

    def test_verified_download_does_not_replace_an_existing_pool_file(self):
        content = b"verified asset"
        asset = {"name": "libarchive.dsc", "sha256": hashlib.sha256(content).hexdigest()}
        with patch.object(BUILD, "open_release_asset", return_value=asset_response(content)), tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / asset["name"]
            target.write_bytes(b"first build")
            with self.assertRaises(FileExistsError):
                BUILD.download_asset("https://repo.getpatched.dev", "public", release_record(), asset, target)
            self.assertEqual(target.read_bytes(), b"first build")
            self.assertEqual(list(target.parent.iterdir()), [target])


if __name__ == "__main__":
    unittest.main()
