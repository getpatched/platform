from datetime import datetime, timedelta
import gzip
import hashlib
import importlib.util
import json
import lzma
from pathlib import Path
import re
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "verify_live_public_apt", ROOT / "scripts" / "verify-live-public-apt.py"
)
LIVE_APT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LIVE_APT)


class LivePublicAptMetadata(unittest.TestCase):
    def test_release_signatures_must_authenticate_identical_metadata(self):
        candidate = b"Codename: focal\n"
        other = b"Codename: focal\nDate: different snapshot\n"
        detached_attempts = []
        requests = []

        def fake_fetch(url, path):
            requests.append(url)
            path.write_bytes({"InRelease": candidate if "?verification=" in url else other, "Release": candidate,
                              "Release.gpg": b"detached-signature"}[path.name])

        good = subprocess.CompletedProcess([], 0, "[GNUPG:] GOODSIG 0123456789ABCDEF GetPatched\n", "")

        def fake_gpgv(command):
            if command[1] == "--output":
                self.assertEqual(Path(command[-1]).name, "InRelease")
                Path(command[2]).write_bytes(Path(command[-1]).read_bytes())
            else:
                self.assertEqual([Path(value).name for value in command[-2:]], ["Release.gpg", "Release"])
                detached_attempts.append(command)
            return good

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(LIVE_APT, "fetch", side_effect=fake_fetch),
            patch.object(LIVE_APT, "run", side_effect=fake_gpgv),
            patch.object(LIVE_APT.time, "sleep") as wait,
        ):
            directory = Path(temporary)
            keyring = directory / "archive-keyring.gpg"
            release, record = LIVE_APT.verify_release_metadata("focal", keyring, directory)
            self.assertEqual(release.encode(), candidate)
            self.assertTrue(record["signatureVerified"])
            self.assertTrue(record["detachedSignatureVerified"])
            self.assertEqual(record["releaseSha256"], hashlib.sha256(candidate).hexdigest())
            self.assertEqual(record["releaseGpgSha256"], hashlib.sha256(b"detached-signature").hexdigest())
            self.assertEqual(len(detached_attempts), 2)
            self.assertTrue(all("?verification=" not in url for url in requests[:3]))
            self.assertEqual(len({url.split("?verification=")[1] for url in requests[3:]}), 1)
            wait.assert_called_once_with(2)

            def reject_detached(command):
                if command[1] != "--output":
                    raise RuntimeError("detached signature did not verify")
                Path(command[2]).write_bytes(candidate)
                return good

            with patch.object(LIVE_APT, "run", side_effect=reject_detached) as verify:
                with self.assertRaisesRegex(RuntimeError, "detached signature did not verify"):
                    LIVE_APT.verify_release_metadata("focal", keyring, directory)
                self.assertEqual(verify.call_count, 6)

    def test_release_metadata_signed_by_an_expired_key_is_rejected(self):
        # GnuPG needs a short socket path.
        with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
            root = Path(temporary)
            work = root / "work"
            work.mkdir()

            def gpg(*arguments):
                return subprocess.run(
                    ["gpg", "--homedir", str(root), "--faked-system-time", "20250101T000000", "--batch",
                     "--pinentry-mode", "loopback", "--passphrase", "", *arguments], check=True, capture_output=True).stdout

            try:
                gpg("--quick-generate-key", "Test <test@example.invalid>", "ed25519", "sign", "2d")
                (root / "Release").write_text("Codename: focal\n")
                gpg("--clearsign", "--output", str(root / "InRelease"), str(root / "Release"))
                gpg("--detach-sign", "--output", str(root / "Release.gpg"), str(root / "Release"))
                (root / "ring.gpg").write_bytes(gpg("--export"))
                copy = lambda url, path: path.write_bytes((root / path.name).read_bytes())
                with patch.object(LIVE_APT, "fetch", side_effect=copy):
                    with self.assertRaisesRegex(ValueError, "no good signature from a current archive key"):
                        LIVE_APT.verify_release_metadata("focal", root / "ring.gpg", work)
            finally:
                subprocess.run(["gpgconf", "--homedir", str(root), "--kill", "gpg-agent"], capture_output=True, check=False)

    def test_signed_indexes_use_only_signed_content_addresses(self):
        index_contents = {
            "main/binary-amd64/Packages.xz": "Package: test-binary\n",
            "main/source/Sources.xz": "Package: test-source\n",
        }
        payloads = {}
        release_lines = ["Origin: GetPatched", "Label: getpatched.dev", "Suite: focal", "Codename: focal",
                         "Architectures: amd64", "Components: main", "Acquire-By-Hash: yes", "SHA256:"]
        for path, content in index_contents.items():
            payload = lzma.compress(content.encode())
            digest = hashlib.sha256(payload).hexdigest()
            release_lines.append(f" {digest} {len(payload)} {path}")
            raw = content.encode()
            release_lines.append(f" {hashlib.sha256(raw).hexdigest()} {len(raw)} {path.removesuffix('.xz')}")
            payloads[f"{LIVE_APT.REPOSITORY}/dists/focal/{Path(path).parent}/by-hash/SHA256/{digest}"] = payload
        release = "\n".join(release_lines) + "\n"

        def fake_fetch(url, path):
            path.write_bytes(payloads[url])

        with tempfile.TemporaryDirectory() as temporary, patch.object(LIVE_APT, "fetch", side_effect=fake_fetch):
            indexes, artifacts = LIVE_APT.verify_signed_indexes("focal", "amd64", release, Path(temporary))
            self.assertEqual(indexes, index_contents)
            self.assertEqual({row["url"] for row in artifacts}, set(payloads))
            self.assertEqual({row["path"] for row in artifacts}, set(index_contents))
            with self.assertRaisesRegex(ValueError, "does not enable by-hash"):
                LIVE_APT.verify_signed_indexes("focal", "amd64", release.replace(": yes", ": no"), Path(temporary))
            for invalid in (release.replace("Suite: focal", "Suite: jammy"),
                            release.replace("Architectures: amd64", "Architectures: arm64"),
                            release.replace("Codename: focal", "Codename: focal\n jammy")):
                with self.subTest(release=invalid), \
                     self.assertRaisesRegex(ValueError, "signed Release must declare"):
                    LIVE_APT.verify_signed_indexes("focal", "amd64", invalid, Path(temporary))
            for duplicate in ("codename: focal", "Acquire-By-Hash: no", "SHA256:"):
                with self.subTest(duplicate=duplicate), \
                     self.assertRaisesRegex(ValueError, "duplicate field"):
                    LIVE_APT.verify_signed_indexes("focal", "amd64", release + duplicate + "\n", Path(temporary))
            with self.assertRaisesRegex(ValueError, "unsupported index format"):
                unexpected = f" {'a' * 64} 12 main/source/Sources.zst\n"
                LIVE_APT.verify_signed_indexes("focal", "amd64", release + unexpected, Path(temporary))
            with self.assertRaisesRegex(ValueError, "no SHA256 entry for advertised index"):
                alternate_only = "SHA512:\n" + f" {'a' * 128} 12 main/source/Sources.gz\n"
                LIVE_APT.verify_signed_indexes("focal", "amd64", release + alternate_only, Path(temporary))
            with self.assertRaisesRegex(ValueError, "checksum disagrees"):
                conflicting = "SHA512:\n" + f" {'a' * 128} 12 main/source/Sources.xz\n"
                LIVE_APT.verify_signed_indexes("focal", "amd64", release + conflicting, Path(temporary))
            with self.assertRaisesRegex(ValueError, "repeats SHA512 entry"):
                duplicate_sha512 = "SHA512:\n" + f" {'a' * 128} 12 main/source/Sources.xz\n" + f" {'b' * 128} 12 main/source/Sources.xz\n"
                LIVE_APT.verify_signed_indexes("focal", "amd64", release + duplicate_sha512, Path(temporary))
            with self.assertRaisesRegex(ValueError, "repeats SHA256 entry"):
                LIVE_APT.verify_signed_indexes("focal", "amd64", release + release_lines[-1] + "\n", Path(temporary))
            with self.assertRaisesRegex(ValueError, "signed Release must declare"):
                LIVE_APT.verify_signed_indexes("focal", "amd64", release.replace("Suite: focal", "Suite:\n focal"), Path(temporary))
            gz_path = "main/source/Sources.gz"
            gzip_body = gzip.compress(b"Package: different-source\n")
            gzip_digest = hashlib.sha256(gzip_body).hexdigest()
            gzip_url = f"{LIVE_APT.REPOSITORY}/dists/focal/main/source/by-hash/SHA256/{gzip_digest}"
            payloads[gzip_url] = gzip_body
            with self.assertRaisesRegex(ValueError, "signed index formats disagree"):
                LIVE_APT.verify_signed_indexes("focal", "amd64", release + f" {gzip_digest} {len(gzip_body)} {gz_path}\n", Path(temporary))
            payloads[next(iter(payloads))] = b"wrong index"
            with self.assertRaisesRegex(ValueError, "does not match signed index metadata"):
                LIVE_APT.verify_signed_indexes("focal", "amd64", release, Path(temporary))

    def test_live_target_selection_requires_enabled_immediate_public_policy(self):
        policy = json.loads((ROOT / "packages.json").read_text())
        target = LIVE_APT.live_target_policy(policy, "libgit2", "ubuntu-jammy-amd64")
        self.assertEqual(target["profile"]["codename"], "jammy")
        self.assertEqual(target["suite"], "jammy")
        for source in ("libarchive", "libpng1.6", "tiff"):
            self.assertEqual(
                LIVE_APT.live_target_policy(policy, source, "ubuntu-focal-amd64")["suite"], "focal"
            )
        with self.assertRaisesRegex(ValueError, "immediate public"):
            LIVE_APT.live_target_policy(policy, "libxml2", "ubuntu-focal-amd64")
        for suite in ("bookworm", "trixie"):
            target_id = f"debian-{suite}-amd64"
            with self.subTest(target=target_id):
                for source in ("poppler", "tiff"):
                    target = LIVE_APT.live_target_policy(policy, source, target_id)
                    self.assertEqual((target["suite"], target["architecture"]), (suite, "amd64"))
                policy["targets"][target_id]["repository"]["enabled"] = False
                with self.assertRaisesRegex(ValueError, "immediate public"):
                    LIVE_APT.live_target_policy(policy, "poppler", target_id)

    def test_live_vendor_cli_keeps_the_ubuntu_alias(self):
        for flag in ("--live-vendor-sources", "--live-ubuntu-sources"):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as output, (
                patch.object(LIVE_APT.sys, "argv", ["verify-live-public-apt.py", "--source", "libgit2",
                             "--target-id", "ubuntu-jammy-amd64", "--output", output, flag])
            ), patch.object(LIVE_APT, "verify_live_source") as verify:
                LIVE_APT.main()
                self.assertTrue(verify.call_args.args[0].live_vendor_sources)

    def test_clean_client_script_passes_bash_parser(self):
        script = ROOT / "scripts" / "verify-live-public-apt-client.sh"
        result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_stock_client_installs_from_the_verified_transaction_cache(self):
        script = (ROOT / "scripts" / "verify-live-public-apt-client.sh").read_text()
        ca_option = 'Acquire::https::CAInfo "/etc/ssl/certs/ca-certificates.crt"'
        self.assertLess(script.index(ca_option), script.index('apt-get update'))
        download = script.index('apt-get --download-only install "${archive_cache[@]}"')
        checksum = script.index('test "$actual_sha256" = "$expected_sha256"', download)
        install = script.index('apt-get --no-download install "${archive_cache[@]}"', checksum)
        self.assertIn('archive_cache=(-o "Dir::Cache::archives=$PWD")', script[:download])
        self.assertNotIn('apt-get install "${install_options[@]}" "${package_versions[@]}"', script)
        self.assertLess(checksum, install)

    def test_archive_keyring_allows_subkeys_but_rejects_extra_primary_keys(self):
        pinned = "A" * 40
        other = "B" * 40
        listing = f"pub:\nfpr:::::::::{pinned}:\nsub:\nfpr:::::::::{other}:\n"
        self.assertEqual(LIVE_APT.archive_key_fingerprint(listing, pinned), pinned)
        with self.assertRaisesRegex(ValueError, "only the independently pinned primary key"):
            LIVE_APT.archive_key_fingerprint(listing + f"pub:\nfpr:::::::::{other}:\n", pinned)
        with self.assertRaisesRegex(ValueError, "only the independently pinned primary key"):
            LIVE_APT.archive_key_fingerprint(listing, other)

    def test_promotion_requires_recorded_target_version_and_elapsed_deadline(self):
        policy = json.loads((ROOT / "packages.json").read_text())
        target_id = "ubuntu-focal-amd64"
        target = LIVE_APT.live_target_policy(policy, "libxml2", target_id, promotion=True)
        version = target["target"]["packageVersion"]
        deadline = datetime.fromisoformat("2026-12-14T07:11:05.031Z")
        with self.assertRaisesRegex(ValueError, "window is open"):
            LIVE_APT.promotion_window("libxml2", target_id, version, deadline - timedelta(microseconds=1))
        with self.assertRaisesRegex(ValueError, "configured version"):
            LIVE_APT.promotion_window("libxml2", target_id, "different-version", deadline)
        with self.assertRaisesRegex(ValueError, "no recorded sponsor window"):
            LIVE_APT.promotion_window("brotli", target_id, version, deadline)
        self.assertEqual(LIVE_APT.promotion_window("libxml2", target_id, version, deadline)[1], deadline)

    def test_promotion_checks_staged_hashes_and_immutable_release_timestamp(self):
        source, target_id = "libxml2", "ubuntu-focal-amd64"
        version = "2.9.10+dfsg-5ubuntu0.20.04.10+getpatched1"
        evidence, deadline = LIVE_APT.promotion_window(source, target_id, version,
                                                       datetime.fromisoformat("2026-12-14T07:12:00Z"))
        indexes = [evidence[key] for key in ("privateBinaryExpectedHashes", "verifiedSourceHashes")]
        binaries, sources = [[{"filename": name, "sha256": digest} for name, digest in index.items()]
                             for index in indexes]
        binary_published = "2026-12-14T07:11:06Z"

        def fake_fetch(url, path, *, response_headers):
            prefix = "getpatched" if path.name.startswith("promotion-binary") else "getpatched-source"
            index = indexes[0 if prefix == "getpatched" else 1]
            path.write_text(json.dumps({
                "tag_name": f"{prefix}/{target_id}/{version}", "draft": False, "immutable": True,
                "published_at": binary_published if prefix == "getpatched" else "2026-12-07T07:00:00Z",
                "html_url": url, "assets": [{"name": name, "digest": f"sha256:{digest}"}
                                            for name, digest in index.items()],
            }))
            return "200"

        with tempfile.TemporaryDirectory() as temporary, patch.object(LIVE_APT, "fetch", side_effect=fake_fetch):
            args = (source, target_id, version, evidence, deadline, Path(temporary))
            result = LIVE_APT.verify_promoted_release(*args)
            self.assertEqual(result["publicAfter"], evidence["publicAfter"])
            for kind, prefix, index in zip(("binary", "source"), ("getpatched", "getpatched-source"), indexes):
                release = result["immutableReleases"][kind]
                self.assertEqual(release["assetSha256"], index)
                self.assertEqual(release["tag"], f"{prefix}/{target_id}/{version}")
                self.assertTrue(release["immutable"])
            binary_published = "2026-12-14T07:11:05Z"
            with self.assertRaisesRegex(ValueError, "does not prove publication"):
                LIVE_APT.verify_promoted_release(*args)

        LIVE_APT.verify_promoted_apt_artifacts(evidence, binaries, sources)
        with self.assertRaisesRegex(ValueError, "public APT binary artifacts differ"):
            LIVE_APT.verify_promoted_apt_artifacts(evidence, binaries + binaries[:1], sources)
        binaries[0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "public APT binary artifacts differ"):
            LIVE_APT.verify_promoted_apt_artifacts(evidence, binaries, sources)

    def test_public_release_assets_match_both_indexes_and_allow_the_source_provenance_pair(self):
        target_id = "ubuntu-focal-amd64"
        version = "2.9.10+getpatched1"
        binary = {"filename": "libxml2.deb", "size": 12, "sha256": "a" * 64}
        source = {"filename": "libxml2.dsc", "size": 34, "sha256": "b" * 64}
        def asset(item):
            return {"name": item["filename"], "size": item["size"], "digest": f"sha256:{item['sha256']}"}

        binary_tag = f"getpatched/{target_id}/{version}"
        source_tag = f"getpatched-source/{target_id}/{version}"
        common = {"source": "libxml2", "targetId": target_id, "platformPolicySha256": "a" * 64,
                  "recipeManifestSha256": "b" * 64}
        documents = {
            "build-provenance.json": dict(common, version=version, sourceCommit="c" * 40),
            "source-provenance.json": dict(common, packageVersion=version, recipeCommit="c" * 40),
        }
        def encoded(name):
            return json.dumps(documents[name]).encode()

        sidecars = [{"name": name, "size": len(encoded(name)),
                     "digest": "sha256:" + hashlib.sha256(encoded(name)).hexdigest()}
                    for name in sorted(documents)]
        binary_record = {"tag_name": binary_tag, "immutable": True, "draft": False, "assets": [asset(binary)]}
        source_record = {"tag_name": source_tag, "immutable": True, "draft": False, "assets": [asset(source), *sidecars]}

        def fake_fetch(url, path, *, response_headers=None):
            if path.name in documents:
                self.assertIn("/releases/download/getpatched-source/ubuntu-focal-amd64/", url)
                path.write_bytes(encoded(path.name))
                return None
            if path.name == "public-source-ref.json":
                expected = "https://api.github.com/repos/getpatched/packaging-libxml2/git/ref/tags/" + source_tag.replace("+", "%2B")
                self.assertEqual(url, expected)
                record = {"ref": f"refs/tags/{source_tag}", "object": {"type": "tag", "sha": "e" * 40}}
            elif path.name == "public-source-tag.json":
                self.assertTrue(url.endswith("/git/tags/" + "e" * 40))
                record = {"sha": "e" * 40, "object": {"type": "commit", "sha": tag_commit}}
            else:
                record, tag = (binary_response, binary_tag) if path.name.startswith("public-binary") else (source_response, source_tag)
                self.assertEqual(url, "https://api.github.com/repos/getpatched/packaging-libxml2/releases/tags/" + LIVE_APT.quote(tag, safe=""))
            path.write_text(json.dumps(record))
            return "200"

        with tempfile.TemporaryDirectory() as temporary, patch.object(LIVE_APT, "fetch", side_effect=fake_fetch):
            args = ("libxml2", target_id, version, [binary], [source], Path(temporary))
            binary_response, source_response = binary_record, source_record
            tag_commit = "c" * 40
            result = LIVE_APT.verify_public_release_assets(*args)
            self.assertEqual(result["source"]["provenanceAssets"], sorted(LIVE_APT.SOURCE_PROVENANCE_ASSETS))
            self.assertEqual(result["binary"]["indexedAssetCount"], 1)
            self.assertEqual(result["source"]["provenance"]["sourceCommit"], "c" * 40)
            self.assertEqual(set(result["source"]["provenance"]["assets"]), set(documents))
            tag_commit = "d" * 40
            with self.assertRaisesRegex(ValueError, "does not match the immutable source release tag"):
                LIVE_APT.verify_public_release_assets(*args, require_provenance=True)
            tag_commit = "c" * 40
            original = documents["source-provenance.json"]["recipeCommit"]
            documents["source-provenance.json"]["recipeCommit"] = "d" * 40
            with self.assertRaisesRegex(ValueError, "does not match signed index metadata"):
                LIVE_APT.verify_public_release_assets(*args, require_provenance=True)
            sidecars[1] = dict(sidecars[1], digest="sha256:" + hashlib.sha256(encoded(sidecars[1]["name"])).hexdigest())
            source_response = dict(source_record, assets=[asset(source), *sidecars])
            with self.assertRaisesRegex(ValueError, "same source commit"):
                LIVE_APT.verify_public_release_assets(*args, require_provenance=True)
            documents["source-provenance.json"]["recipeCommit"] = original
            source_response = dict(source_record, assets=[asset(source)])
            self.assertEqual(LIVE_APT.verify_public_release_assets(*args)["source"]["provenanceAssets"], [])
            with self.assertRaisesRegex(ValueError, "missing both immutable provenance"):
                LIVE_APT.verify_public_release_assets(*args, require_provenance=True)
            for change in ({"tag_name": source_tag}, {"immutable": False}, {"draft": True},
                           {"assets": [dict(asset(binary), size=13)]},
                           {"assets": [dict(asset(binary), digest="sha256:" + "d" * 64)]},
                           {"assets": [asset(binary), asset(binary)]}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    binary_response = dict(binary_record, **change)
                    LIVE_APT.verify_public_release_assets(*args)
            binary_response = binary_record
            for extra in ([sidecars[0]], [dict(sidecars[0], name="uncovered.deb")]):
                with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "signed APT index"):
                    source_response = dict(source_record, assets=[asset(source), *extra])
                    LIVE_APT.verify_public_release_assets(*args)

    def test_release_lookup_distinguishes_rate_limits_missing_tags_and_transport_failure(self):
        tag = "getpatched/ubuntu-focal-amd64/1.2.3+getpatched1"
        url = "https://api.github.com/repos/getpatched/packaging-libxml2/releases/tags/" + LIVE_APT.quote(tag, safe="")
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "release.json"
            for status, headers, message, expected in (
                ("404", "", "Not Found", "is not available.*HTTP 404"),
                ("403", "X-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: 1797083420", "", "rate limit.*1797083420"),
                ("429", "Retry-After: 30", "", "rate limit.*Retry-After 30 seconds"),
                ("403", "Retry-After: 10", "", "rate limit.*Retry-After 10 seconds"),
                ("403", "X-RateLimit-Remaining: 5", "You have exceeded a secondary rate limit", "rate limit.*HTTP 403"),
                ("403", "X-RateLimit-Remaining: 5", "Forbidden", "lookup failed \\(HTTP 403\\)"),
                ("503", "", "", "lookup failed \\(HTTP 503\\)"),
            ):
                def fake_fetch(_url, path, *, response_headers):
                    response_headers.write_bytes(
                        ("HTTP/2 302\r\nX-RateLimit-Remaining: 0\r\n\r\n"
                         f"HTTP/2 {status}\r\n{headers}\r\n\r\n").encode("ascii")
                    )
                    path.write_text(json.dumps({"message": message + " BODY_SENTINEL"}))
                    return status

                with self.subTest(status=status, headers=headers), patch.object(LIVE_APT, "fetch", side_effect=fake_fetch):
                    with self.assertRaisesRegex(RuntimeError, re.escape(tag) + ".*" + expected) as caught:
                        LIVE_APT.fetch_github_release(url, destination, "binary", tag)
                    self.assertNotIn("BODY_SENTINEL", str(caught.exception))
            with patch.object(LIVE_APT, "fetch", side_effect=RuntimeError("network unavailable")):
                with self.assertRaisesRegex(RuntimeError, "source release.*lookup failed: network unavailable"):
                    LIVE_APT.fetch_github_release(url, destination, "source", tag)

    def test_only_apt_fetches_retry_and_fail_directly_on_http_errors(self):
        with patch.object(LIVE_APT, "run") as run:
            LIVE_APT.fetch("https://repo.getpatched.dev/dists/focal/InRelease", Path("InRelease"))
            apt_command = run.call_args.args[0]
            self.assertIn("--fail", apt_command)
            self.assertIn("--retry", apt_command)
            LIVE_APT.fetch("https://api.github.com/", Path("release.json"), response_headers=Path("release.headers"))
            release_command = run.call_args.args[0]
            self.assertEqual(release_command[:2], ["curl", "--disable"])
            self.assertNotIn("--fail", release_command)
            self.assertNotIn("--retry", release_command)

    def test_promotion_checkpoint_survives_apt_failure_and_is_cleared_on_retry(self):
        source, target_id = "libxml2", "ubuntu-focal-amd64"
        evidence, deadline = LIVE_APT.promotion_window(
            source, target_id, "2.9.10+dfsg-5ubuntu0.20.04.10+getpatched1",
            datetime.fromisoformat("2026-12-14T07:12:00Z"),
        )
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(LIVE_APT.sys, "argv", ["verify-live-public-apt.py", "--source", source,
                         "--target-id", target_id, "--verify-promotion", "--output", temporary]),
            patch.object(LIVE_APT, "promotion_window", return_value=(evidence, deadline)),
            patch.object(LIVE_APT, "verify_promoted_release",
                         return_value={"publicAfter": evidence["publicAfter"]}) as verify_release,
            patch.object(LIVE_APT, "fetch", side_effect=RuntimeError("APT unavailable")) as fetch,
        ):
            output = Path(temporary)
            checkpoint = output / "promotion-release-verification.json"
            previous_files = [output / filename for filename in (
                "archive-keyring.gpg", "binary-artifacts.tsv", "client-input.tsv", "client-result.txt",
                "client.log", "metadata-verification.json", "signed-index-verification.json",
                "source-artifacts.tsv", "sources.list", "vendor-inrelease.sha256",
            )]
            for path in previous_files:
                path.write_text("previous verification\n")
            unrelated = output / "notes.txt"
            unrelated.write_text("keep\n")
            with self.assertRaisesRegex(RuntimeError, "APT unavailable"):
                LIVE_APT.main()
            for path in previous_files:
                self.assertFalse(path.exists(), path.name)
            self.assertEqual(unrelated.read_text(), "keep\n")
            result = json.loads(checkpoint.read_text())
            self.assertEqual(result["publicAfter"], evidence["publicAfter"])
            self.assertEqual(result["version"], evidence["sourceVersion"])
            self.assertEqual(result["targetId"], target_id)
            self.assertEqual(json.loads((output / "metadata-verification-state.json").read_text())["status"], "failed")
            self.assertFalse((output / "client-input.tsv").exists())

            fetch.reset_mock()
            verify_release.side_effect = RuntimeError("immutable release unavailable")
            with self.assertRaisesRegex(RuntimeError, "APT unavailable"):
                LIVE_APT.main()
            fetch.assert_called_once()
            self.assertFalse(checkpoint.exists())
            release_failure = json.loads((output / "promotion-release-failure.json").read_text())
            self.assertEqual(release_failure["error"], "immutable release unavailable")
            self.assertEqual(release_failure["publicAfter"], evidence["publicAfter"])

    def test_promotion_lookup_failure_retains_authenticated_apt_presence_without_installing(self):
        source, target_id = "libxml2", "ubuntu-focal-amd64"
        policy = json.loads((ROOT / "packages.json").read_text())
        target = policy["packages"][source]["targets"][target_id]
        version = target["packageVersion"]
        evidence, deadline = LIVE_APT.promotion_window(
            source, target_id, version, datetime.fromisoformat("2026-12-14T07:12:00Z"),
        )
        for scenario in ("absent", "present", "malformed-index"):
            def fake_fetch(url, path, *, response_headers=None):
                if response_headers is None:
                    return None
                path.write_text(json.dumps({
                    "tag_name": f"getpatched/{target_id}/{version}", "draft": False, "immutable": True,
                    "published_at": None, "html_url": url, "assets": [],
                }))
                return "200"

            with (
                self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temporary,
                patch.object(LIVE_APT.sys, "argv", ["verify-live-public-apt.py", "--source", source,
                             "--target-id", target_id, "--verify-promotion", "--output", temporary]),
                patch.object(LIVE_APT, "promotion_window", return_value=(evidence, deadline)),
                patch.object(LIVE_APT, "fetch", side_effect=fake_fetch),
                patch.object(LIVE_APT, "run", return_value=SimpleNamespace(stdout="")),
                patch.object(LIVE_APT, "archive_key_fingerprint", return_value="A" * 40),
                patch.object(LIVE_APT, "verify_release_metadata", return_value=(b"", {"signatureVerified": True})),
                patch.object(LIVE_APT, "verify_signed_indexes") as indexes,
                patch.object(LIVE_APT, "verify_file") as verify_file,
            ):
                binaries = target["binaryPackages"] if scenario == "present" else []
                source_index = f"Package: {source}\nVersion: {version}\n" if binaries else ""
                if binaries:
                    source_index += f"\nPackage: {source}\nVersion: 1.0+getpatched1\n"
                if scenario == "malformed-index":
                    source_index = "invalid control paragraph"
                indexes.return_value = ({
                    "main/binary-amd64/Packages.xz": "\n".join(
                        f"Package: {name}\nSource: {source}\nVersion: {indexed_version}\nArchitecture: amd64\n"
                        for indexed_version in (version, "1.0+getpatched1") for name in binaries),
                    "main/source/Sources.xz": source_index,
                }, [])
                message = ("malformed Debian control paragraph" if scenario == "malformed-index"
                           else "GitHub binary release .* is missing valid publication or asset metadata")
                with self.assertRaisesRegex(ValueError, message):
                    LIVE_APT.main()
                output = Path(temporary)
                signed = json.loads((output / "signed-index-verification.json").read_text())
                if scenario == "malformed-index":
                    self.assertNotIn("configuredPackage", signed)
                else:
                    self.assertEqual(signed["configuredPackage"], {
                        "source": source, "version": version,
                        "expectedBinaries": sorted(target["binaryPackages"]), "indexedBinaries": sorted(binaries),
                        "indexedSourceRecords": int(bool(binaries)),
                    })
                self.assertTrue(signed["signatureVerified"])
                failure = json.loads((output / "promotion-release-failure.json").read_text())
                self.assertIn("is missing valid publication or asset metadata", failure["error"])
                self.assertFalse((output / "promotion-release-verification.json").exists())
                self.assertFalse((output / "client-input.tsv").exists())
                verify_file.assert_not_called()

    def test_duplicate_binary_entries_cannot_pass_public_verification(self):
        source, target_id = "libgit2", "ubuntu-jammy-amd64"
        policy = json.loads((ROOT / "packages.json").read_text())
        target = policy["packages"][source]["targets"][target_id]
        version = target["packageVersion"]
        index = "\n".join(f"Package: {name}\nSource: {source}\nVersion: {version}\nArchitecture: amd64\n"
                          for name in target["binaryPackages"])
        duplicates = ((source, version, "all"), ("different-source", version, "all"),
                      (source, f"0:{version}", "all"), (source, version, ""))
        for duplicate_source, duplicate_version, duplicate_arch in duplicates:
            duplicate = (f"Package: {target['binaryPackages'][0]}\nSource: {duplicate_source}\n"
                         f"Version: {duplicate_version}\nArchitecture: {duplicate_arch}\n")
            indexes = {"main/binary-amd64/Packages.xz": f"{index}\n{duplicate}", "main/source/Sources.xz": ""}
            with (
                self.subTest(source=duplicate_source, version=duplicate_version, architecture=duplicate_arch),
                tempfile.TemporaryDirectory() as output,
                patch.object(LIVE_APT.sys, "argv", ["verify-live-public-apt.py", "--source", source,
                             "--target-id", target_id, "--output", output]),
                patch.object(LIVE_APT, "fetch"),
                patch.object(LIVE_APT, "run", return_value=SimpleNamespace(stdout="")),
                patch.object(LIVE_APT, "archive_key_fingerprint", return_value="A" * 40),
                patch.object(LIVE_APT, "verify_release_metadata", return_value=("", {"signatureVerified": True})),
                patch.object(LIVE_APT, "verify_signed_indexes", return_value=(indexes, [])),
                patch.object(LIVE_APT, "verify_file") as verify_file,
                self.assertRaisesRegex(ValueError, "does not contain exactly the configured package set"),
            ):
                LIVE_APT.main()
            verify_file.assert_not_called()

    def test_client_checks_the_authenticated_inrelease_before_package_operations(self):
        script = (ROOT / "scripts" / "verify-live-public-apt-client.sh").read_text()
        checksum = script.index("sha256sum --check --strict /evidence/public-inrelease.sha256")
        self.assertLess(script.index("  apt-get update\n"), checksum)
        self.assertLess(script.index("  apt-get update --error-on=any\n"), checksum)
        self.assertLess(checksum, script.index("apt-get install"))

    def test_clean_client_docker_invocation_has_single_line_continuations(self):
        workflow = (ROOT / ".github" / "workflows" / "verify-public-apt.yml").read_text()
        lines = workflow.splitlines()
        start = next(index for index, line in enumerate(lines) if "docker run --rm --pull always" in line)
        end = next(index for index, line in enumerate(lines[start:], start)
                   if line.lstrip().startswith("2>&1 |"))
        invocation = lines[start:end]
        for line in invocation:
            self.assertTrue(line.endswith("\\"), f"Docker argument line does not continue: {line}")
            self.assertFalse(line.endswith("\\\\"), f"Docker argument line has an escaped continuation: {line}")

    def test_clean_client_redacts_url_queries_before_logging_and_preserves_failure(self):
        workflow = (ROOT / ".github" / "workflows" / "verify-public-apt.yml").read_text()
        lines = workflow.splitlines()
        start = next(index for index, line in enumerate(lines) if line.lstrip().startswith("2>&1 |"))
        end = next(index for index, line in enumerate(lines[start:], start)
                   if '| tee "$RUNNER_TEMP/live-apt/client.log"' in line)
        pipeline = "\n".join(line.lstrip() for line in lines[start:end + 1])
        message = (
            "E: HTTPs://example.test/asset?sig=mock&jwt=mock 403; "
            "https://repo.getpatched.dev/pool/file.deb"
        )
        expected = (
            "E: HTTPs://example.test/asset?[redacted] 403; "
            "https://repo.getpatched.dev/pool/file.deb\n"
        )
        with tempfile.TemporaryDirectory() as temporary:
            log_dir = Path(temporary) / "live-apt"
            log_dir.mkdir()
            process = subprocess.run(
                ["bash", "-o", "pipefail", "-c",
                 '(printf "%s\\n" "$1" >&2; exit 100) ' + pipeline,
                 "apt-client", message],
                env={"RUNNER_TEMP": temporary},
                capture_output=True, text=True,
            )
            self.assertEqual(process.returncode, 100, process.stderr)
            self.assertEqual(process.stdout, expected)
            self.assertEqual((log_dir / "client.log").read_text(), expected)

    def test_apt_policy_requires_exact_candidate_and_public_origin_in_both_source_modes(self):
        script = (ROOT / "scripts" / "verify-live-public-apt-client.sh").read_text()
        marker = (
            'awk -v version="$GETPATCHED_VERSION" -v suite="$GETPATCHED_SUITE" '
            '-v priority="$required_priority" \'\n'
        )
        start = script.index(marker) + len(marker)
        end = script.index("\n  '\n", start)
        awk_program = script[start:end]
        version = "3.4.0-2ubuntu1.5+getpatched1"
        valid = (
            f"Candidate: {version}\nVersion table:\n  {version} 990\n"
            "    500 https://repo.getpatched.dev focal/main amd64 Packages\n"
            "  3.4.0-2ubuntu1.5 500\n"
            "    500 https://snapshot.ubuntu.com focal-updates/universe amd64 Packages\n"
        )
        jammy = valid.replace("focal/main", "jammy/main").replace("focal-updates", "jammy-updates")
        installed = valid.replace(f"  {version} 990\n", f" *** {version} 990\n")
        default_priority = valid.replace(f"  {version} 990\n", f"  {version} 500\n")
        newer_candidate = default_priority.replace(f"Candidate: {version}\n", f"Candidate: {version}.1\n")
        misleading = valid.replace(
            "    500 https://repo.getpatched.dev focal/main amd64 Packages\n",
            "    500 https://snapshot.ubuntu.com focal/main amd64 Packages\n",
        ).replace(
            "    500 https://snapshot.ubuntu.com focal-updates/universe amd64 Packages\n",
            "    500 https://repo.getpatched.dev focal/main amd64 Packages\n",
        )
        for policy, suite, priority, accepted in (
            (valid, "focal", "990", True),
            (jammy, "jammy", "990", True),
            (valid, "jammy", "990", False),
            (installed, "focal", "990", True),
            (default_priority, "focal", "990", False),
            (default_priority, "focal", "", True),
            (newer_candidate, "focal", "", False),
            (misleading, "focal", "990", False),
            (misleading, "focal", "", False),
        ):
            with self.subTest(suite=suite, priority=priority, policy=policy):
                result = subprocess.run(
                    ["awk", "-v", f"version={version}", "-v", f"suite={suite}", "-v", f"priority={priority}", awk_program],
                    input=policy, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_clean_client_checks_dsc_from_signed_manifest_without_plain_header_grep(self):
        script = (ROOT / "scripts" / "verify-live-public-apt-client.sh").read_text()
        self.assertIn("mapfile -t descriptor_files < <(cut -f1 /evidence/source-artifacts.tsv", script)
        self.assertIn("done < /evidence/source-artifacts.tsv", script)
        self.assertNotIn('grep -Fx "Source:', script)
        self.assertNotIn('grep -Fx "Version:', script)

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
        fields = LIVE_APT.control_fields(
            "Origin: GetPatched\nSHA256:\n " + "a" * 64 + " 12 main/source/Sources.xz\n"
            "MD5Sum:\n " + "b" * 32 + " 12 ignored"
        )
        entries = LIVE_APT.signed_checksum_entries(fields, "sha256", 64)
        self.assertEqual(entries, {"main/source/Sources.xz": ("a" * 64, 12)})

    def test_malformed_signed_sha256_entry_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "malformed SHA256"):
            LIVE_APT.signed_checksum_entries({"sha256": "invalid 12 main/source/Sources.xz"}, "sha256", 64)

    def test_binary_version_must_match_exact_configured_target(self):
        packages = [{"version": "1.2.3+getpatched1"}, {"version": "1.2.3+getpatched1"}]
        self.assertEqual(LIVE_APT.configured_binary_version(packages, "1.2.3+getpatched1"),
                         "1.2.3+getpatched1")
        with self.assertRaisesRegex(ValueError, "configured target version"):
            LIVE_APT.configured_binary_version(packages, "1.2.3+getpatched2")

    def test_configured_version_check_rejects_malformed_alternate_revisions(self):
        expected = "1.2.3-1+getpatched1"
        for malformed in ("", "invalid", "1.2/invalid", "٠:1.2.3", "1.2.3-", "1.2.3-1:invalid"):
            with self.subTest(version=malformed), self.assertRaisesRegex(ValueError, "invalid Debian version"):
                LIVE_APT.matches_configured_version({"version": malformed}, expected)
        self.assertTrue(LIVE_APT.matches_configured_version({"version": f"0:{expected}"}, expected))
        self.assertFalse(LIVE_APT.matches_configured_version({"version": "1.2.3-1"}, expected))

    def test_explicit_binary_source_version_must_match_the_retrieved_source(self):
        version = "1.2.3+getpatched1"
        matching = {"version": version, "source": f"libexample ({version})"}
        self.assertEqual(LIVE_APT.configured_binary_version([matching], version), version)
        mismatched = {**matching, "source": "libexample (1.2.3)"}
        with self.assertRaisesRegex(ValueError, "different source version"):
            LIVE_APT.configured_binary_version([mismatched], version)

    def test_source_record_must_cover_every_configured_binary(self):
        expected = {"libarchive13", "libarchive-tools"}
        self.assertEqual(LIVE_APT.validate_source_binaries(
            {"binary": "libarchive13, libarchive-tools, libarchive-dev"}, expected
        ), {"libarchive13", "libarchive-tools", "libarchive-dev"})
        with self.assertRaisesRegex(ValueError, "every configured binary"):
            LIVE_APT.validate_source_binaries({"binary": "libarchive13, libarchive-dev"}, expected)

    def test_source_descriptor_archives_match_the_complete_signed_source_inventory(self):
        dsc = (
            "Source: example\nVersion: 1.0+getpatched1\nBinary: example-bin, example-dev\n"
            "Checksums-Sha256:\n " + "a" * 64 + " 20 example.orig.tar.gz\n"
            "Files:\n " + "b" * 32 + " 20 example.orig.tar.gz\n"
        )
        source = {
            "checksums-sha256": "\n" + "c" * 64 + " 100 example_1.0+getpatched1.dsc\n"
            + "a" * 64 + " 20 example.orig.tar.gz",
            "files": "\n" + "d" * 32 + " 100 example_1.0+getpatched1.dsc\n"
            + "b" * 32 + " 20 example.orig.tar.gz",
        }
        LIVE_APT.validate_source_descriptor(source, dsc, "example", "1.0+getpatched1", {"example-bin"})
        source["checksums-sha256"] = source["checksums-sha256"].replace("a" * 64, "e" * 64)
        with self.assertRaisesRegex(ValueError, "differ from the signed source index"):
            LIVE_APT.validate_source_descriptor(source, dsc, "example", "1.0+getpatched1", {"example-bin"})

    def test_source_descriptor_rejects_multiple_stanzas(self):
        descriptor = "Source: example\nVersion: 1.0\n\nSource: other\nVersion: 2.0\n"
        with self.assertRaisesRegex(ValueError, "exactly one Debian control paragraph"):
            LIVE_APT.validate_source_descriptor({}, descriptor, "example", "1.0", set())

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
        self.assertEqual(fields["package"], "libarchive")
        self.assertEqual(fields["checksums-sha256"], "\n" + "c" * 64 + " 4 libarchive.dsc")

    def test_deb822_parser_accepts_crlf_stanza_separators(self):
        stanzas = list(LIVE_APT.paragraphs("Package: first\r\n\r\nPackage: second\r\n"))
        self.assertEqual(stanzas, [{"package": "first"}, {"package": "second"}])

    def test_deb822_parser_accepts_mixed_case_and_valid_extension_names(self):
        fields = next(LIVE_APT.paragraphs("package: libexample \nVeRsIoN: 1.0\nX-Build_Info: present\n"))
        self.assertEqual(fields, {"package": "libexample", "version": "1.0", "x-build_info": "present"})

    def test_deb822_parser_rejects_case_insensitive_duplicate_fields(self):
        with self.assertRaisesRegex(ValueError, "duplicate field"):
            list(LIVE_APT.paragraphs("Package: libexample\nArchitecture: arm64\narchitecture: amd64\n"))

    def test_source_field_selects_source_name_not_binary_name(self):
        self.assertEqual(LIVE_APT.source_name({"package": "libgit2-28", "source": "libgit2 (0.28.4)"}), "libgit2")
        self.assertEqual(LIVE_APT.source_name({"package": "poppler"}), "poppler")

    def test_pool_paths_reject_traversal_and_preserve_debian_plus_signs(self):
        with self.assertRaisesRegex(ValueError, "unsafe artifact path"):
            LIVE_APT.safe_pool_path("pool/main/../../outside.deb")
        self.assertEqual(LIVE_APT.safe_pool_path("pool/main/l/libgit2_1+getpatched1_amd64.deb"),
                         "pool/main/l/libgit2_1%2Bgetpatched1_amd64.deb")


if __name__ == "__main__":
    unittest.main()
