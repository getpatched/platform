import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
import urllib.error
import urllib.request
from email.message import Message
from urllib.response import addinfourl
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "compare-release-candidates.py"
SPEC = importlib.util.spec_from_file_location("compare_release_candidates", SCRIPT)
COMPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COMPARE)
STAGE_SPEC = importlib.util.spec_from_file_location("stage_release", ROOT / "scripts" / "stage-release.py")
STAGE = importlib.util.module_from_spec(STAGE_SPEC)
STAGE_SPEC.loader.exec_module(STAGE)


class PrivateStagingManifest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.expected = {
            "source": "libarchive", "sourceVersion": "3.4.0-2ubuntu1.5+getpatched1",
            "sourceCommit": "a" * 40, "distribution": "focal", "architecture": "amd64",
            "targetId": "ubuntu-focal-amd64",
            "platformPolicySha256": "d" * 64,
            "publication": "runner local output", "packages": [{
                "name": "libarchive13_3.4.0-2ubuntu1.5+getpatched1_amd64.deb",
                "package": "libarchive13", "version": "3.4.0-2ubuntu1.5+getpatched1",
                "architecture": "amd64", "bytes": 123, "sha256": "b" * 64,
            }],
            "sourceFiles": [{
                "name": "libarchive_3.4.0-2ubuntu1.5+getpatched1.dsc", "bytes": 456, "sha256": "c" * 64,
            }],
        }
        build_provenance = {
            "source": "libarchive", "version": self.expected["sourceVersion"],
            "sourceCommit": self.expected["sourceCommit"], "targetId": self.expected["targetId"],
            "platformPolicySha256": self.expected["platformPolicySha256"],
        }
        source_provenance = {
            "source": "libarchive", "packageVersion": self.expected["sourceVersion"],
            "recipeCommit": self.expected["sourceCommit"], "targetId": self.expected["targetId"],
            "platformPolicySha256": self.expected["platformPolicySha256"],
        }
        self.provenance = {}
        for name, document in (("build-provenance.json", build_provenance), ("source-provenance.json", source_provenance)):
            path = self.root / name
            data = (json.dumps(document) + "\n").encode()
            path.write_bytes(data)
            self.provenance[name] = {"name": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        self.expected["provenanceFiles"] = list(self.provenance.values())
        self.expected_path = self.root / "expected.json"
        self.expected_path.write_text(json.dumps(self.expected))
        self.rebuilt_path = self.root / "rebuilt.json"
        self.rebuilt_path.write_text(json.dumps({**self.expected, "publication": "rebuilt"}))

    def test_matching_candidate_identity_and_hashes_pass(self):
        self.assertEqual(COMPARE.canonical(self.expected_path), COMPARE.canonical(self.rebuilt_path))

    def test_binary_hash_mismatch_is_rejected(self):
        altered = {**self.expected, "packages": [{**self.expected["packages"][0], "sha256": "c" * 64}]}
        self.rebuilt_path.write_text(json.dumps(altered))
        self.assertNotEqual(COMPARE.canonical(self.expected_path), COMPARE.canonical(self.rebuilt_path))

    def test_source_commit_or_candidate_name_mismatch_is_rejected(self):
        for field, value in (("sourceCommit", "d" * 40), ("sourceVersion", "3.4.0-2ubuntu1.5+getpatched2"), ("targetId", "ubuntu-jammy-amd64")):
            altered = {**self.expected, field: value}
            self.rebuilt_path.write_text(json.dumps(altered))
            self.assertNotEqual(COMPARE.canonical(self.expected_path), COMPARE.canonical(self.rebuilt_path))

    def test_source_package_hash_mismatch_is_rejected(self):
        altered = {**self.expected, "sourceFiles": [{**self.expected["sourceFiles"][0], "sha256": "d" * 64}]}
        self.rebuilt_path.write_text(json.dumps(altered))
        self.assertNotEqual(COMPARE.canonical(self.expected_path), COMPARE.canonical(self.rebuilt_path))

    def test_platform_policy_digest_mismatch_is_rejected(self):
        self.rebuilt_path.write_text(json.dumps({**self.expected, "platformPolicySha256": "e" * 64}))
        self.assertNotEqual(COMPARE.canonical(self.expected_path), COMPARE.canonical(self.rebuilt_path))
        policy = self.root / "packages.json"
        policy.write_bytes(b'{"targets": {}}\n')
        with self.assertRaisesRegex(RuntimeError, "verified candidate digest"):
            STAGE.load_verified_policy(policy, self.expected)
        matching = {**self.expected, "platformPolicySha256": hashlib.sha256(policy.read_bytes()).hexdigest()}
        self.assertEqual(STAGE.load_verified_policy(policy, matching), {"targets": {}})

    def test_provenance_candidates_are_hash_checked_and_bound_to_candidate_identity(self):
        candidates, paths = STAGE.validate_provenance_candidates(self.expected, self.root)
        self.assertEqual({item["name"] for item in candidates}, set(self.provenance))
        self.assertEqual(set(paths), set(self.provenance))
        document = json.loads(paths["source-provenance.json"].read_text())
        document["platformPolicySha256"] = "e" * 64
        paths["source-provenance.json"].write_text(json.dumps(document) + "\n")
        with self.assertRaisesRegex(RuntimeError, "failed local manifest verification"):
            STAGE.validate_provenance_candidates(self.expected, self.root)

    def test_registration_uses_verification_attempt_even_on_staging_rerun(self):
        workflow = (ROOT / ".github/workflows/private-staging.yml").read_text()
        self.assertIn("VERIFICATION_RUN_ATTEMPT: ${{ github.event.workflow_run.run_attempt }}", workflow)
        self.expected["packages"].append({
            **self.expected["packages"][0], "package": "libarchive-tools",
            "name": f"libarchive-tools_{self.expected['sourceVersion']}_amd64.deb",
        })
        for item in self.expected["packages"] + self.expected["sourceFiles"]:
            data = bytes(item["bytes"])
            (self.root / item["name"]).write_bytes(data)
            item["sha256"] = hashlib.sha256(data).hexdigest()
        self.expected_path.write_text(json.dumps(self.expected))
        env = {
            "VERIFICATION_RUN_ID": "789", "VERIFICATION_RUN_ATTEMPT": "2",
            "GITHUB_RUN_ID": "987", "GITHUB_RUN_ATTEMPT": "4",
            "GETPATCHED_RELEASE_ENDPOINT": "https://repo.getpatched.dev",
            "CANDIDATE_MANIFEST": str(self.expected_path),
            "BINARY_DIRECTORY": str(self.root), "SOURCE_DIRECTORY": str(self.root),
            "VENDOR_APT_REPORT": str(self.root),
        }
        policy = json.loads((ROOT / "packages.json").read_text())
        with patch.dict(os.environ, env, clear=True), patch("sys.argv", ["stage-release.py"]), \
                patch.object(STAGE, "load_verified_policy", return_value=policy), \
                patch.object(STAGE, "load_vendor_apt_report", return_value={}), \
                patch.object(STAGE, "call", side_effect=RuntimeError("stop at registration")) as request:
            with self.assertRaisesRegex(RuntimeError, "stop at registration"):
                STAGE.main()
        request.assert_called_once()
        body = request.call_args.kwargs["body"]
        self.assertEqual(body["verification_run_id"], 789)
        self.assertEqual(body["verification_run_attempt"], 2)

    def test_staging_downloads_the_complete_source_artifact_into_the_manifest_source_directory(self):
        producer = (ROOT / ".github/workflows/package-verification.yml").read_text()
        staging = (ROOT / ".github/workflows/private-staging.yml").read_text()
        self.assertIn('name: source-${{ matrix.package }}-${{ inputs.target_id }}-${{ github.run_id }}-${{ github.run_attempt }}', producer)
        self.assertIn('source_branch="$(python3 scripts/resolve-target-branch.py --target "$TARGET_ID")"', producer)
        self.assertIn('source_branch="$(python3 scripts/resolve-target-branch.py --target "$target_id")"', staging)
        self.assertIn('ref: ${{ needs.resolve-target.outputs.source_branch }}', producer)
        self.assertIn('fetch-depth: 1', producer)
        self.assertIn('git -C packaging fetch --unshallow --no-tags origin "refs/heads/$SOURCE_BRANCH"', producer)
        self.assertIn('git -C packaging cat-file -e "${SOURCE_COMMIT}^{commit}"', producer)
        self.assertIn('git -C packaging merge-base --is-ancestor "$SOURCE_COMMIT" FETCH_HEAD', producer)
        self.assertIn('git -C packaging checkout --detach "$SOURCE_COMMIT"', producer)
        self.assertIn('git clone --depth=1 --no-checkout --single-branch --branch "$source_branch"', staging)
        self.assertIn('git -C packaging fetch --unshallow --no-tags origin "refs/heads/$source_branch"', staging)
        self.assertIn('git -C packaging cat-file -e "${source_commit}^{commit}"', staging)
        self.assertIn('git -C packaging merge-base --is-ancestor "$source_commit" FETCH_HEAD', staging)
        self.assertIn('([0-9a-fA-F]{40})$', staging)
        self.assertIn('source_commit="${BASH_REMATCH[3],,}"', staging)
        self.assertIn('candidate.get("source") != package', staging)
        self.assertIn('candidate.get("targetId") != target', staging)
        self.assertIn('candidate_commit.lower() != source_commit', staging)
        self.assertIn('candidate.get("sourceVersion") != eligibility.get("sourceVersion")', staging)
        self.assertIn('candidate_commit.lower() != eligibility_commit.lower()', staging)
        self.assertIn('eligibility.get("source") != package', staging)
        self.assertNotIn('git -C packaging fetch --no-tags origin "$source_commit"', staging)
        self.assertIn('gh run download "$RUN_ID" --repo getpatched/platform --name "source-${package}-${target_id}-${RUN_ID}-${RUN_ATTEMPT}" --dir "$RUNNER_TEMP/candidate/source"', staging)
        self.assertIn('SOURCE_DIRECTORY: ${{ runner.temp }}/candidate/source', staging)
        self.assertIn('GETPATCHED_RELEASE_ENDPOINT: https://repo.getpatched.dev', staging)
        self.assertIn('ref: ${{ github.event.workflow_run.head_sha }}', staging)
        self.assertIn('ref: ${{ github.sha }}\n          path: staging-tooling\n          persist-credentials: false', staging)
        self.assertIn('VERIFIED_PLATFORM_POLICY: ${{ github.workspace }}/packages.json', staging)
        self.assertIn('success) python3 staging-tooling/scripts/stage-release.py ;;', staging)
        stock_check = staging.index("- name: Compare exact release binaries against signed vendor versions")
        registration = staging.index("- name: Register verified release and upload privately to R2")
        self.assertLess(staging.index("scripts/compare-release-candidates.py"), stock_check)
        self.assertLess(stock_check, registration)
        self.assertIn('staging-tooling/scripts/check-vendor-apt-versions.py', staging[stock_check:registration])
        self.assertIn('--candidate-manifest "$RUNNER_TEMP/candidate/release-candidates.json"', staging[stock_check:registration])
        self.assertIn('VENDOR_APT_OUTCOME: ${{ steps.vendor-versions.outcome }}', staging[registration:])
        self.assertIn('failure) python3 staging-tooling/scripts/stage-release.py --replay-only ;;', staging[registration:])
        self.assertEqual(staging.count('unset ACTIONS_ID_TOKEN_REQUEST_URL ACTIONS_ID_TOKEN_REQUEST_TOKEN'), 4)
        self.assertIn("inputs.stage_on_success && 'Verify' || 'Verification only'", producer)
        self.assertRegex(producer, r"stage_on_success:\n\s+description: .*\n\s+type: boolean\n\s+default: false")
        self.assertIn("startsWith(github.event.workflow_run.display_title, 'Verify ')", staging)
        self.assertRegex(
            staging,
            r"rebuild-and-stage:\n\s+if: >-\n\s+vars\.GETPATCHED_REPOSITORY_ENABLED == 'true' &&",
        )
        self.assertIn("libpng1\\.6|libgit2|tiff|poppler", staging)
        self.assertIn('eligibility.get("targetId") != target', staging)
        self.assertNotIn('target_id != "ubuntu-focal-amd64"', (ROOT / "scripts/stage-release.py").read_text())

    def test_vendor_report_matches_the_original_candidate_manifest_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = {"targetId": "debian-bookworm-amd64", "source": "poppler", "sourceVersion": "1.2.3",
                        "sourceCommit": "b" * 40, "platformPolicySha256": "a" * 64}
            data = json.dumps(manifest).encode()
            report = {"targetId": manifest["targetId"], "platformPolicySha256": manifest["platformPolicySha256"],
                      "candidate": {"source": "poppler", "sourceCommit": manifest["sourceCommit"], "version": "1.2.3",
                                    "manifestSha256": hashlib.sha256(data).hexdigest()}}
            (Path(directory) / "debian-bookworm-amd64.json").write_text(json.dumps(report))
            self.assertEqual(STAGE.load_vendor_apt_report(directory, manifest, data), report)
            with self.assertRaisesRegex(RuntimeError, "does not match"):
                STAGE.load_vendor_apt_report(directory, manifest, data + b"\n")

    def test_staging_accepts_architecture_independent_binaries_and_rejects_mismatches(self):
        item = {"name": "libpoppler-glib-doc_1.0_all.deb", "architecture": "all", "version": "1.0"}
        STAGE.validate_binary_candidate(item, "amd64", "1.0")
        for changed in (
            {**item, "architecture": "arm64", "name": "libpoppler-glib-doc_1.0_arm64.deb"},
            {**item, "name": "libpoppler-glib-doc_1.0_amd64.deb"},
            {**item, "name": "../libpoppler-glib-doc_1.0_all.deb"},
            {**item, "version": "2.0"},
        ):
            with self.subTest(candidate=changed), self.assertRaises(RuntimeError):
                STAGE.validate_binary_candidate(changed, "amd64", "1.0")

    def test_immediate_publication_retries_only_explicit_progress(self):
        responses = [(202, {"publication_in_progress": True}), (200, {"state": "public"})]
        with patch.object(STAGE, "time") as clock, patch.object(STAGE, "call", side_effect=responses) as call:
            self.assertEqual(STAGE.publish_with_progress("https://repo.getpatched.dev", "pilot", "publish-now", 2)["state"], "public")
            self.assertEqual(call.call_count, 2)
            clock.sleep.assert_called_once_with(5)
        with patch.object(STAGE, "time"), patch.object(STAGE, "call", return_value=(202, {"publication_in_progress": True})):
            with self.assertRaisesRegex(RuntimeError, "did not finish"):
                STAGE.publish_with_progress("https://repo.getpatched.dev", "pilot", "publish-now", 1)
        with patch.object(STAGE, "call", return_value=(202, {"state": "public"})):
            with self.assertRaisesRegex(RuntimeError, "unexpected HTTP"):
                STAGE.publish_with_progress("https://repo.getpatched.dev", "pilot", "publish-now", 1)

    def test_worker_requests_retry_transient_errors_but_not_conflicts(self):
        headers = Message()
        headers["content-type"] = "application/json"
        class JsonResponse(io.BytesIO):
            status = 200
            def __init__(self):
                super().__init__(b'{"state":"public"}')
                self.headers = headers
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        transient = urllib.error.HTTPError("https://repo.getpatched.dev", 503, "unavailable", headers, io.BytesIO(b"retry"))
        with patch.object(STAGE.PUBLISH, "request_token", return_value="test"), patch.object(STAGE.time, "sleep") as sleep, patch.object(
            STAGE.PUBLISH, "open_without_redirect", side_effect=[transient, JsonResponse()]
        ) as request:
            self.assertEqual(STAGE.call("https://repo.getpatched.dev/test", "POST", body={}), (200, {"state": "public"}))
            self.assertEqual(request.call_count, 2)
            sleep.assert_called_once_with(1)
        conflict = urllib.error.HTTPError("https://repo.getpatched.dev", 409, "conflict", headers, io.BytesIO(b"mismatch"))
        with patch.object(STAGE.PUBLISH, "request_token", return_value="test"), patch.object(STAGE.PUBLISH, "open_without_redirect", side_effect=conflict) as request:
            with self.assertRaisesRegex(RuntimeError, "HTTP 409"):
                STAGE.call("https://repo.getpatched.dev/test", "POST", body={})
            self.assertEqual(request.call_count, 1)

    def test_registration_reports_repository_preflight_failure_without_retry(self):
        endpoint = "https://repo.getpatched.dev/internal/releases"
        error = urllib.error.HTTPError(endpoint, 412, "precondition failed", Message(), io.BytesIO(b"upstream details"))
        with patch.object(STAGE.PUBLISH, "request_token", return_value="test"), patch.object(
            STAGE.PUBLISH, "open_without_redirect", side_effect=error
        ) as request:
            with self.assertRaisesRegex(RuntimeError, "release repository protection check failed.*Administration read.*bypass_actors"):
                STAGE.call(endpoint, "POST", body={})
            self.assertEqual(request.call_count, 1)

    def test_registration_honors_bounded_github_rate_limit_delay(self):
        endpoint = "https://repo.getpatched.dev/internal/releases"
        for wait in (60, 75, 3600):
            with self.subTest(wait=wait):
                if wait == 75:
                    endpoint += "/candidate/publish-sources"
                headers = Message()
                headers["Retry-After"] = str(wait)
                responses = [
                    urllib.error.HTTPError(endpoint, 429, "rate limited", headers, io.BytesIO(b"upstream details"))
                    for _ in range(3 if wait == 60 else 1)
                ]
                if wait == 75:
                    responses.append(urllib.error.HTTPError(endpoint, 409, "conflict", Message(), io.BytesIO()))
                with patch.object(STAGE.PUBLISH, "request_token", return_value="test"), patch.object(
                    STAGE.PUBLISH, "open_without_redirect", side_effect=responses
                ) as request, patch.object(STAGE.time, "sleep") as sleep:
                    message = {60: "Retry in at least 240 seconds", 75: "HTTP 409", 3600: "Retry in at least 3600 seconds"}[wait]
                    with self.assertRaisesRegex(RuntimeError, message):
                        STAGE.call(endpoint, "POST", body={})
                    if wait == 60:
                        self.assertEqual([call.args for call in sleep.call_args_list], [(60,), (120,)])
                        self.assertEqual(request.call_count, 3)
                    elif wait == 75:
                        sleep.assert_called_once_with(75)
                        self.assertEqual(request.call_count, 2)
                    else:
                        sleep.assert_not_called()
                        self.assertEqual(request.call_count, 1)

    def test_registration_honors_service_retry_after_without_rate_limit_backoff(self):
        endpoint = "https://repo.getpatched.dev/internal/releases"
        headers = Message()
        headers["Retry-After"] = "1"
        responses = [urllib.error.HTTPError(endpoint, 503, "unavailable", headers, io.BytesIO()) for _ in range(3)]
        responses.append(urllib.error.HTTPError(endpoint, 409, "conflict", Message(), io.BytesIO()))
        with patch.object(STAGE.PUBLISH, "request_token", return_value="test"), patch.object(
            STAGE.PUBLISH, "open_without_redirect", side_effect=responses
        ) as request, patch.object(STAGE.time, "sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "HTTP 409"):
                STAGE.call(endpoint, "POST", body={})
            self.assertEqual(request.call_count, 4)
            self.assertEqual([call.args for call in sleep.call_args_list], [(1,), (2,), (4,)])

    def test_authenticated_staging_does_not_follow_redirects(self):
        calls = []

        class FakeHTTPS(urllib.request.HTTPSHandler):
            location = "https://unexpected.invalid/"

            def https_open(self, request):
                calls.append(request.full_url)
                headers = Message()
                headers["location"] = self.location
                response = addinfourl(io.BytesIO(b""), headers, request.full_url, 302)
                response.msg = "redirect"
                return response

        build_opener = urllib.request.build_opener
        env = {"ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.actions.githubusercontent.com/request",
               "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fixture"}
        with patch.dict(os.environ, env), patch.object(urllib.request, "build_opener", side_effect=lambda *handlers: build_opener(*handlers, FakeHTTPS())):
            with self.assertRaisesRegex(RuntimeError, "refused an HTTP 302 redirect"):
                STAGE.call("https://repo.getpatched.dev/internal/releases", "POST", body={})
            self.assertEqual(calls, [env["ACTIONS_ID_TOKEN_REQUEST_URL"] + "?audience=getpatched-release-gateway"])
            calls.clear()
            FakeHTTPS.location = "https://[malformed-header"
            with patch.object(STAGE.PUBLISH, "request_token", return_value="fixture"):
                with self.assertRaisesRegex(RuntimeError, "refused an HTTP 302 redirect"):
                    STAGE.call("https://repo.getpatched.dev/internal/releases", "POST", body={})
            self.assertEqual(calls, ["https://repo.getpatched.dev/internal/releases"])

    def test_oidc_url_is_checked_before_requesting_a_token(self):
        for url in ("http://token.actions.githubusercontent.com/request", "https://other.invalid/request",
                    "https://token.actions.githubusercontent.com:8443/request"):
            with self.subTest(url=url), patch.dict(os.environ, {"ACTIONS_ID_TOKEN_REQUEST_URL": url}), patch.object(STAGE.PUBLISH, "open_without_redirect") as request:
                with self.assertRaisesRegex(RuntimeError, "GitHub Actions token service"):
                    STAGE.PUBLISH.request_token()
                request.assert_not_called()

    def test_release_endpoint_is_pinned_to_repository_hostname(self):
        self.assertEqual(STAGE.validate_endpoint("https://repo.getpatched.dev/"), "https://repo.getpatched.dev")
        for endpoint in ("http://repo.getpatched.dev", "https://getpatched.dev", "https://attacker.example", "https://repo.getpatched.dev/path"):
            with self.subTest(endpoint=endpoint), self.assertRaisesRegex(ValueError, "repo.getpatched.dev gateway"):
                STAGE.validate_endpoint(endpoint)

    def test_debian_source_filename_allowlist_accepts_normal_underscored_names(self):
        self.assertRegex("libarchive_3.4.0-2ubuntu1.5+getpatched1.dsc", r"^[A-Za-z0-9][A-Za-z0-9_.+~-]*$")
        self.assertNotRegex("../libarchive_3.4.0.dsc", r"^[A-Za-z0-9][A-Za-z0-9_.+~-]*$")


if __name__ == "__main__":
    unittest.main()
