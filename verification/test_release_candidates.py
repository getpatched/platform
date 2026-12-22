import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest
import sys
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/build-package.py"
SPEC = importlib.util.spec_from_file_location("getpatched_build_package", SCRIPT)
BUILD_PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD_PACKAGE)
ROOT = SCRIPT.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from platform_policy import package_target_policy, target_profile
from build_getpatched_advisory_feed import build_feed

TARGET_ID = "ubuntu-focal-amd64"
CONFIG = json.loads((ROOT / "packages.json").read_text())


def source_policy(source, target_id=TARGET_ID):
    package = package_target_policy(CONFIG, source, target_id)
    profile = target_profile(CONFIG, target_id)
    return {
        "source": source, "targetId": target_id,
        "baselineVersion": package["baselineVersion"], "packageVersion": package["packageVersion"],
        "baseVersion": package["baselineVersion"], "version": package["packageVersion"],
        "releaseSerial": package["releaseSerial"], "targetCve": package["targetCve"],
        "targetCves": package["targetCves"], "candidateStatus": package["candidateStatus"],
        "ubuntuProEsmCompatibility": package.get("ubuntuProEsmCompatibility", "not-applicable"),
        "sponsorDelayHours": package["releaseAccess"]["sponsorDelayHours"],
        "binaryPackages": package["binaryPackages"], "advisoryPackages": package["advisoryPackages"],
        "regressionPackages": package["regressionPackages"],
        "architecture": profile["architecture"],
        "release": profile["codename"], "codename": profile["codename"], "distribution": profile["distribution"],
        "releaseVersion": profile["releaseVersion"],
    }


class ReleaseCandidateOutput(unittest.TestCase):
    def test_build_environment_matrix(self):
        # Exercise only the argument parser, never the container filesystem operations.
        header, marker, _ = (ROOT/"build/package.sh").read_text().partition("trap 'chown")
        self.assertTrue(marker)
        for args in ([], ["verify","/build","1"], ["build-only","/build","1"],
                     ["build-only","/home/builder","1"], ["build-only","/build","4"],
                     ["build-only","/home/builder","4"]):
            env = subprocess.check_output(["bash","-c",header+'echo "$mode $build_root $jobs"',
                                           "recipe","0","0",*args],text=True)
            self.assertEqual(env.split(),args or ["verify","/build","1"])

    def test_build_comparisons_are_private_only(self):
        for option in (["--valgrind-dependency-only"], ["--build-root","/home/builder"], ["--build-jobs","4"],
                       ["--build-only","--build-root","/output"], ["--build-only","--build-jobs","8"]):
            with mock.patch.object(sys,"argv",["build-package","--source",".","--output",".",*option]), \
                    mock.patch("sys.stderr"), self.assertRaises(SystemExit) as error:
                BUILD_PACKAGE.main()
            self.assertEqual(error.exception.code, 2)
        for args in (["verify","/home/builder","1"], ["verify","/build","4"],
                     ["build-only","/output","1"], ["build-only","/build","8"]):
            result = subprocess.run(["bash",str(ROOT/"build/package.sh"),"0","0",*args],capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"Invalid build environment",result.stderr)

    def test_build_only_never_stages(self):
        with mock.patch.object(sys, "argv", ["build-package", "--source", ".", "--output", ".",
                                             "--build-only", "--stage-on-success"]), \
                mock.patch("sys.stderr"), self.assertRaises(SystemExit) as error:
            BUILD_PACKAGE.main()
        self.assertEqual(error.exception.code, 2)
        policy = dict(source="fixture", targetId=TARGET_ID, version="1", releaseSerial=1,
                      candidateStatus="development-verified-production-release-pending")
        with tempfile.TemporaryDirectory() as tmp, mock.patch("builtins.print"):
            with self.assertRaises(SystemExit) as held:
                BUILD_PACKAGE.stop_after_build(Path(tmp), policy, "a"*40)
            self.assertEqual(held.exception.code, 3)
            report = json.loads((Path(tmp)/"build-only-hold.json").read_bytes())
            self.assertEqual(report["status"], "hold")
            for key in ("releaseEligible", "verificationChecksPassed", "releaseAuthorized"):
                self.assertIs(report[key], False)
            with self.assertRaises(FileExistsError):
                BUILD_PACKAGE.stop_after_build(Path(tmp), policy, "a"*40)

    def test_zero_exit_with_error_evidence_is_blocked(self):
        for diagnostic in ["SKIP: case", "FAIL: case"]:
            evidence = mock.Mock(errors=[], automake={})
            evidence.observe.side_effect = lambda text: evidence.errors.append(text.strip())
            with self.assertRaisesRegex(RuntimeError, diagnostic):
                BUILD_PACKAGE.checked_run(["printf", "%s", diagnostic], evidence, timeout=5)

    def test_test_policy_checkout(self):
        from recipe_handoff import TOOLING
        for workflow in ("private-staging", "package-verification"):
            text = (ROOT / ".github/workflows" / (workflow + ".yml")).read_text()
            self.assertIn(f"repository: getpatched/actions\n          ref: {TOOLING}\n          path: evidence-tooling", text)
        with mock.patch.object(BUILD_PACKAGE, "run", return_value=mock.Mock(stdout="different")):
            with self.assertRaisesRegex(RuntimeError, "clean checkout"):
                BUILD_PACKAGE.load_test_policy(ROOT)

    def test_upstream_gate_on_every_build(self):
        script = SCRIPT.read_text()
        self.assertIn('recipe_path(output, "upstream-junit.xml")', script)
        self.assertIn("\n            summary = evidence.verify(output)", script)
        self.assertLess(script.index("summary = evidence.verify(output)"), script.index('"release-eligibility.json"'))
        build = (ROOT / "build/package.sh").read_text()
        self.assertLess(build.index("dpkg-buildpackage"), build.index("python3 /upstream_tests.py"))
        self.assertIn('bash -euo pipefail "$hook"', build)
        self.assertIn("test -s /reports/upstream-junit.xml", build)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "ci" / TARGET_ID
            folder.mkdir(parents=True)
            (folder / "dependencies.txt").write_text("cmake g++")
            self.assertEqual(BUILD_PACKAGE.hook_dependencies(root, TARGET_ID, upstream=True), ["cmake", "g++"])

    def test_pinned_fixture_inputs_are_checked_before_the_offline_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "ci" / TARGET_ID
            folder.mkdir(parents=True)
            helper = mock.Mock()
            assets = root / "assets"
            self.assertEqual(BUILD_PACKAGE.prepare_assets(root, TARGET_ID, assets, helper), [])
            helper.download_assets.assert_not_called()
            manifest = folder / "test-assets.json"
            manifest.write_text("{}")
            helper.load_assets.return_value = [{"name": "test-data.tar.gz"}]
            result = BUILD_PACKAGE.prepare_assets(root, TARGET_ID, assets, helper)
            helper.load_assets.assert_called_once_with(manifest.resolve())
            helper.download_assets.assert_called_once_with(result, assets)
            helper.download_assets.side_effect = ValueError("checksum mismatch")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                BUILD_PACKAGE.prepare_assets(root, TARGET_ID, assets, helper)
            manifest.unlink()
            manifest.symlink_to(root / "absent")
            with self.assertRaises(RuntimeError):
                BUILD_PACKAGE.prepare_assets(root, TARGET_ID, assets, helper)
        script = SCRIPT.read_text()
        self.assertIn("target=/test-assets,readonly", script)
        self.assertIn("target=/fixture_data.py,readonly", script)
        build = (ROOT / "build/package.sh").read_text()
        self.assertIn('python3 -I /fixture_data.py "$target"', build)
        self.assertLess(build.index("dpkg-source -b"), build.index("/fixture_data.py"))
        self.assertLess(build.index("/fixture_data.py"), build.index("dpkg-buildpackage"))

    def test_candidate_hook_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deb = root / "example.deb"
            deb.write_bytes(b"candidate")
            policy = dict(targetId=TARGET_ID, version="1", binaryPackages=["example"], regressionPackages=[])
            def check():
                BUILD_PACKAGE.installed_hooks("candidate", "linux/amd64", root, policy, [deb], root, mock.Mock(), root / "originals", mock.Mock())
            report = root / "installed-hooks.json"
            with mock.patch.object(BUILD_PACKAGE, "checked_run", side_effect=subprocess.TimeoutExpired("docker", 300)) as timed, \
                    mock.patch.object(BUILD_PACKAGE.subprocess, "run") as cleanup:
                with self.assertRaises(subprocess.TimeoutExpired):
                    check()
                command = timed.call_args.args[0]
                name = command[command.index("--name") + 1]
                cleanup.assert_called_once_with(["docker", "rm", "--force", name], timeout=60, check=False)
            with mock.patch.object(BUILD_PACKAGE, "checked_run", side_effect=[None, RuntimeError("bad consumer")]):
                with self.assertRaisesRegex(RuntimeError, "bad consumer"):
                    check()
            self.assertFalse(report.exists())
            with mock.patch.object(BUILD_PACKAGE, "checked_run", side_effect=lambda *a, **k: deb.write_bytes(b"changed")):
                with self.assertRaisesRegex(RuntimeError, "Candidate changed"):
                    check()
            self.assertFalse(report.exists())
            with mock.patch.object(BUILD_PACKAGE, "checked_run") as runner:
                check()
                self.assertEqual(runner.call_count, 2)
                for call, hook in zip(runner.call_args_list, ("smoke", "compatibility")):
                    command = call.args[0]
                    self.assertIn(f"/recipe/ci/{TARGET_ID}/{hook}.sh", command)
                    self.assertIn("none", command)
                    self.assertIn("candidate", command)
            self.assertEqual(json.loads(report.read_text())["sha256"], {deb.name: BUILD_PACKAGE.sha256(deb)})

    def test_distro_summary_required_on_exact_candidate(self):
        for result in ("missing", "failed", "passed"):
            with self.subTest(result=result), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                folder = root / "ci" / TARGET_ID
                folder.mkdir(parents=True)
                (folder / "autopkgtest.sh").touch()
                policy = dict(targetId=TARGET_ID, version="1", binaryPackages=["example"], regressionPackages=[])
                def simulate(command, *args, **kwargs):
                    if any("target=/reports" in arg for arg in command):
                        self.assertTrue(any("target=/originals,readonly" in arg for arg in command))
                        if result != "missing":
                            (root / "distro-results/autopkgtest-summary.txt").write_text(result)
                def validate(path):
                    if path.read_text() != "passed":
                        raise ValueError("failed distro test")
                    return ["cpp PASS"]
                def check():
                    BUILD_PACKAGE.installed_hooks("candidate", "linux/amd64", root, policy, [], root,
                                                  mock.Mock(), root / "originals", validate)
                report = root / "installed-hooks.json"
                with mock.patch.object(BUILD_PACKAGE, "checked_run", side_effect=simulate):
                    if result == "passed":
                        check()
                        self.assertEqual(json.loads(report.read_text())["distroTests"], ["cpp PASS"])
                    else:
                        with self.assertRaises((ValueError, RuntimeError)):
                            check()
                        self.assertFalse(report.exists())

    def test_hook_input_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "ci" / TARGET_ID
            folder.mkdir(parents=True)
            (folder / "smoke.sh").touch()
            with self.assertRaises(RuntimeError):
                BUILD_PACKAGE.hook_dependencies(root, TARGET_ID)
            (folder / "compatibility.sh").touch()
            deps = folder / "smoke-dependencies.txt"
            deps.write_text("gcc libc6-dev")
            self.assertEqual(BUILD_PACKAGE.hook_dependencies(root, TARGET_ID), ["gcc", "libc6-dev"])
            deps.write_text("--untrusted")
            with self.assertRaises(RuntimeError):
                BUILD_PACKAGE.hook_dependencies(root, TARGET_ID)

    def test_regression_packages_are_separate_from_release_candidates(self):
        runtime = Path("libarchive13_3.4.0-2ubuntu1.5+getpatched1_amd64.deb")
        runtime_tools = Path("libarchive-tools_3.4.0-2ubuntu1.5+getpatched1_amd64.deb")
        regression = Path("libarchive-dev_3.4.0-2ubuntu1.5+getpatched1_amd64.deb")
        release, test_only = BUILD_PACKAGE.separate_verified_packages(
            [runtime, runtime_tools, regression], ["libarchive13", "libarchive-tools"], ["libarchive-dev"]
        )
        self.assertEqual(release, [runtime, runtime_tools])
        self.assertEqual(test_only, [regression])

    def test_poppler_advisory_scan_scope_excludes_docs_binary(self):
        expected = source_policy("poppler")
        self.assertIn("libpoppler-glib-doc", expected["binaryPackages"])
        self.assertNotIn("libpoppler-glib-doc", expected["advisoryPackages"])
        candidate_feed = build_feed(CONFIG, {("poppler", TARGET_ID)})
        advisory = next(item for item in candidate_feed["vulns"] if item["id"] == "CVE-2025-52885")
        affected_names = {item["package"]["name"] for item in advisory["affected"]}
        self.assertEqual(affected_names, set(expected["advisoryPackages"]))
        image_id = "sha256:" + "a" * 64
        versions = {name: expected["baseVersion"] for name in expected["advisoryPackages"]}
        findings = [{"id": cve, "package": name} for cve in expected["targetCves"]
                    for name in expected["advisoryPackages"]]
        report = {
            "imageId": image_id,
            "scannedPackageVersions": versions,
            "findings": findings,
            "findingsById": expected["targetCves"],
        }
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with (mock.patch.object(BUILD_PACKAGE, "run", return_value=mock.Mock(stdout="")),
                  mock.patch.object(BUILD_PACKAGE.subprocess, "run", return_value=mock.Mock(
                      returncode=1, stdout=json.dumps(report), stderr=""))):
                result = BUILD_PACKAGE.run_getpatched_scan(
                    "baseline-image", image_id, "before", output, output,
                    "poppler", expected, output,
                )
            self.assertTrue(result["report"].is_file())
            self.assertEqual(json.loads(result["report"].read_text())["scannedPackageVersions"], versions)

            incomplete = {**report, "scannedPackageVersions": {key: value for key, value in versions.items()
                                                                  if key != expected["advisoryPackages"][0]}}
            with (mock.patch.object(BUILD_PACKAGE, "run", return_value=mock.Mock(stdout="")),
                  mock.patch.object(BUILD_PACKAGE.subprocess, "run", return_value=mock.Mock(
                      returncode=1, stdout=json.dumps(incomplete), stderr=""))):
                with self.assertRaisesRegex(RuntimeError, "expected advisory package"):
                    BUILD_PACKAGE.run_getpatched_scan(
                        "baseline-image", image_id, "before", output, output,
                        "poppler", expected, output,
                    )

    def test_advisory_packages_must_be_a_subset_of_generated_binaries(self):
        invalid = json.loads(json.dumps(CONFIG))
        invalid["packages"]["poppler"]["targets"][TARGET_ID]["advisoryPackages"].append("not-a-binary")
        with self.assertRaisesRegex(ValueError, "invalid advisory package scope"):
            package_target_policy(invalid, "poppler", TARGET_ID)

    def test_patched_scan_installs_interdependent_local_packages_together(self):
        containerfile = (ROOT / "build/patched-scan.Containerfile").read_text()
        build_script = SCRIPT.read_text()
        self.assertIn('(patched_context / "regression" / ".keep").touch()', build_script)
        local_deb_loop = containerfile.index('for binary in $BINARY_PACKAGES; do')
        local_install = containerfile.index('apt-get install -y --no-install-recommends $packages $regression_packages $HOOK_DEPENDENCIES;')
        version_check = containerfile.index('dpkg-query -W', local_install)
        self.assertLess(local_deb_loop, local_install)
        self.assertLess(local_install, version_check)
        self.assertNotIn('apt-get install -y --no-install-recommends "$package"', containerfile)

    def test_latest_public_focal_candidates_are_eligible_after_verification(self):
        runnable_candidates = {"libxml2", "libarchive", "libpng1.6", "libgit2", "tiff", "poppler", "c-ares", "brotli",
                               "curl", "expat", "python-msgpack"}
        self.assertTrue(runnable_candidates.issubset(CONFIG["packages"]))
        workflow = (ROOT / ".github/workflows/package-verification.yml").read_text()
        options = re.search(r"options: \[([^]]+)\]", workflow).group(1)
        self.assertEqual(set(item.strip() for item in options.split(",")), runnable_candidates)
        baseline_cli = (ROOT / "scripts/run-baseline.py").read_text()
        self.assertIn('"libgit2"', baseline_cli)
        self.assertIn('"c-ares"', baseline_cli)
        self.assertIn('"brotli"', baseline_cli)
        self.assertIn('"--build-arg", "REGRESSION_PACKAGES=" + " ".join(package["regressionPackages"])', baseline_cli)
        preflight = (ROOT / ".github/workflows/candidate-preflight.yml").read_text()
        for package, target in (("c-ares", "ubuntu-focal-amd64"), ("brotli", "ubuntu-focal-amd64")):
            self.assertIn(f"package: {package}\n            target_id: {target}", preflight)
        staging = (ROOT / ".github/workflows/private-staging.yml").read_text()
        self.assertIn("poppler|c-ares|brotli", staging)
        for source, package_record in CONFIG["packages"].items():
            for target_id, package in package_record["targets"].items():
                esm_compatibility = package.get("ubuntuProEsmCompatibility")
                if target_id.startswith("ubuntu-"):
                    self.assertEqual(esm_compatibility, "not-tested-out-of-scope", (source, target_id))
                if esm_compatibility is not None:
                    self.assertIn(esm_compatibility, {"not-tested-out-of-scope", "not-applicable"})
                policy = source_policy(source, target_id)
                validated_source, expected, profile = BUILD_PACKAGE.validate_release_policy(policy, CONFIG)
                self.assertEqual(validated_source, source)
                self.assertEqual(expected["baselineVersion"], package["baselineVersion"])
                self.assertEqual(expected["packageVersion"], package["packageVersion"])
                self.assertEqual(expected["targetCves"], package["targetCves"])
                self.assertEqual(profile["codename"], target_profile(CONFIG, target_id)["codename"])
                eligibility = BUILD_PACKAGE.release_eligibility(policy, "a" * 40)
                self.assertFalse(eligibility["verificationChecksPassed"])
                self.assertFalse(eligibility["releaseEligible"])
                self.assertEqual(eligibility["reason"], "target verification checks have not passed")
                eligibility = BUILD_PACKAGE.release_eligibility(
                    policy, "a" * 40, verification_checks_passed=True, publication_enabled=False, stage_on_success=True,
                )
                self.assertFalse(eligibility["releaseEligible"])
                self.assertEqual(eligibility["candidateStatus"], package["candidateStatus"])
                self.assertEqual(eligibility["candidateVerified"],
                                 package["candidateStatus"].startswith("development-verified"))
                if package["candidateStatus"] == "development-verified-production-release-pending":
                    self.assertEqual(eligibility["reason"], "repository publication is disabled for this target")
                eligibility = BUILD_PACKAGE.release_eligibility(policy, "a" * 40, verification_checks_passed=True, publication_enabled=True)
                self.assertFalse(eligibility["releaseEligible"])
                if package["candidateStatus"] == "development-verified-production-release-pending":
                    self.assertEqual(eligibility["reason"], "staging was not requested for this verification run")
                eligibility = BUILD_PACKAGE.release_eligibility(
                    policy, "a" * 40, verification_checks_passed=True, publication_enabled=True, stage_on_success=True,
                )
                verified = package["candidateStatus"] == "development-verified-production-release-pending"
                self.assertEqual(eligibility["releaseEligible"], verified)
                self.assertTrue(eligibility["verificationChecksPassed"])
                self.assertEqual(eligibility["supportScope"], target_id)
                self.assertEqual(eligibility["targetId"], target_id)
                self.assertEqual(eligibility["sourceCommit"], "a" * 40)
                self.assertEqual(eligibility["ubuntuProEsmCompatibility"], package.get("ubuntuProEsmCompatibility", "not-applicable"))
                expected_reason = None if verified else (
                    "sponsor-first release flow has not been verified"
                    if package["candidateStatus"] == "development-verified-sponsor-flow-pending"
                    else "candidate status is not approved for release"
                )
                self.assertEqual(eligibility["reason"], expected_reason)

    def test_package_identity_and_sponsor_policy_must_match_project_policy(self):
        for source, package_record in CONFIG["packages"].items():
            for target_id in package_record["targets"]:
                policy = source_policy(source, target_id)
                mismatched = {**policy, "baseVersion": "unexpected"}
                with self.assertRaisesRegex(RuntimeError, "Packaging policy disagrees with project configuration"):
                    BUILD_PACKAGE.validate_release_policy(mismatched, CONFIG)

    def test_candidate_export_follows_signed_client_verification_without_esm_gate(self):
        source = (SCRIPT.parents[0] / "build-package.py").read_text()
        verify_at = source.index('"--apt-sources-b64", build_sources')
        eligibility_at = source.index('"release-eligibility.json"')
        persist_at = source.rindex("persist_release_candidates(selected, binary_manifest")
        self.assertLess(verify_at, eligibility_at)
        self.assertLess(eligibility_at, persist_at)
        self.assertNotIn("require_release_compatibility", source)
        self.assertIn('publication_enabled=profile["repository"]["enabled"], stage_on_success=args.stage_on_success', source)

    def test_package_build_uses_local_resolver_mount_without_network_access(self):
        source = SCRIPT.read_text()
        self.assertIn("offline_resolver_config(temp)", source)
        self.assertIn("*offline_resolver_mount", source)
        self.assertIn('"--network", "none"', source)

    def test_reject_staging_off_main_before_job_selection(self):
        workflow = (ROOT / ".github/workflows/package-verification.yml").read_text()
        resolve = workflow.split("      - name: Resolve target runner", 1)[1].split("  release-approval:", 1)[0]
        shell = textwrap.dedent(resolve.split("        run: |\n", 1)[1].split('runner="$(', 1)[0])
        for ref, stage, code in (("refs/heads/topic", "true", 1), ("refs/tags/main", "true", 1),
                                 ("refs/heads/topic", "false", 0), ("refs/heads/main", "true", 0)):
            with self.subTest(ref=ref, stage=stage):
                result = subprocess.run(["bash", "-ec", shell], capture_output=True,
                                        env={**os.environ, "GITHUB_REF": ref, "STAGE": stage, "REQUEST_ID": ""})
                self.assertEqual(result.returncode, code)

    def test_verification_dispatch_only_opts_in_on_main(self):
        workflow = (ROOT / ".github/workflows/package-verification.yml").read_text()
        build_step = workflow.split("      - name: Build and verify without publishing binaries\n", 1)[1]
        build_step = build_step.split("\n      - name:", 1)[0]
        self.assertIn("STAGE_ON_SUCCESS: ${{ inputs.stage_on_success }}", build_step)
        shell = textwrap.dedent(build_step.split("        run: |\n", 1)[1])
        capture_arguments = 'cp() { :; }\npython3() { printf "%s\\n" "$@"; }\n'
        for ref, requested, eligible in (
            ("refs/heads/main", "true", True),
            ("refs/heads/main", "false", False),
            ("refs/heads/main", "", False),
            ("refs/heads/verify/candidate", "true", False),
            ("refs/tags/main", "true", False),
        ):
            with self.subTest(ref=ref, requested=requested):
                result = subprocess.run(
                    ["bash", "-e", "-c", capture_arguments + shell], check=True, capture_output=True, text=True,
                    env={**os.environ, "GITHUB_REF": ref, "STAGE_ON_SUCCESS": requested, "TARGET_ID": TARGET_ID},
                )
                self.assertEqual("--stage-on-success" in result.stdout.splitlines(), eligible)

    def test_private_staging_requires_explicit_release_eligibility(self):
        workflow = (SCRIPT.parents[1] / ".github/workflows/private-staging.yml").read_text()
        self.assertIn('test -s "$RUNNER_TEMP/candidate/release-eligibility.json"', workflow)
        self.assertIn('eligibility.get("releaseEligible") is not True', workflow)
        self.assertIn('eligibility.get("targetId") != target', workflow)
        self.assertIn('candidate.get("sourceVersion") != eligibility.get("sourceVersion")', workflow)
        self.assertIn('candidate_commit.lower() != eligibility_commit.lower()', workflow)
        self.assertIn('eligibility.get("supportScope") != target', workflow)
        self.assertIn('eligibility.get("candidateStatus") != "development-verified-production-release-pending"', workflow)
        self.assertIn('eligibility.get("candidateVerified") is not True', workflow)
        self.assertIn('eligibility.get("verificationChecksPassed") is not True', workflow)
        self.assertIn('"not-tested-out-of-scope" if target.startswith("ubuntu-")', workflow)
        self.assertIn('"not-applicable" if target.startswith("debian-")', workflow)
        self.assertIn('expected_esm is None or eligibility.get("ubuntuProEsmCompatibility") != expected_esm', workflow)

    def test_only_verified_selected_binaries_are_persisted_with_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / "build"
            output = root / "output"
            build.mkdir()
            output.mkdir()
            source = output / "source"
            source.mkdir()
            binary = build / "libarchive13_3.4.0-2ubuntu1.5+getpatched1_amd64.deb"
            binary.write_bytes(b"verified package bytes")
            source_files = {
                "libarchive_3.4.0-2ubuntu1.5+getpatched1.dsc": b"source descriptor",
                "libarchive_3.4.0.orig.tar.gz": b"upstream source",
                "libarchive_3.4.0.orig.tar.gz.asc": b"upstream source signature",
                "libarchive_3.4.0-2ubuntu1.5+getpatched1.debian.tar.xz": b"debian source",
            }
            for name, content in source_files.items():
                (source / name).write_bytes(content)
            policy_digest = BUILD_PACKAGE.sha256(BUILD_PACKAGE.ROOT / "packages.json")
            (output / "build-provenance.json").write_text(json.dumps({
                "source": "libarchive", "version": "3.4.0-2ubuntu1.5+getpatched1", "sourceCommit": "a" * 40,
                "targetId": TARGET_ID, "platformPolicySha256": policy_digest,
            }) + "\n")
            (output / "source-provenance.json").write_text(json.dumps({
                "source": "libarchive", "packageVersion": "3.4.0-2ubuntu1.5+getpatched1", "recipeCommit": "a" * 40,
                "targetId": TARGET_ID, "platformPolicySha256": policy_digest,
            }) + "\n")
            digest = BUILD_PACKAGE.sha256(binary)
            manifest = {"source": "libarchive", "targetId": TARGET_ID, "version": "3.4.0-2ubuntu1.5+getpatched1", "architecture": "amd64", "packages": [{
                "name": binary.name,
                "sha256": digest,
                "control": "Package: libarchive13\nVersion: 3.4.0-2ubuntu1.5+getpatched1\nArchitecture: amd64\nDepends: libc6\n",
            }]}

            profile = target_profile(CONFIG, TARGET_ID)
            BUILD_PACKAGE.persist_release_candidates(
                [binary], manifest, output, "libarchive", "3.4.0-2ubuntu1.5+getpatched1", "a" * 40, TARGET_ID, profile,
            )

            saved = output / "binary" / binary.name
            self.assertEqual(saved.read_bytes(), binary.read_bytes())
            report = json.loads((output / "release-candidates.json").read_text())
            self.assertEqual(report["publication"], "not published; runner-local candidates for a protected staging job")
            self.assertEqual(report["sourceCommit"], "a" * 40)
            self.assertEqual(report["targetId"], TARGET_ID)
            self.assertEqual(report["platformPolicySha256"], BUILD_PACKAGE.sha256(BUILD_PACKAGE.ROOT / "packages.json"))
            self.assertEqual({item["name"] for item in report["provenanceFiles"]}, {"build-provenance.json", "source-provenance.json"})
            self.assertTrue(all(item["sha256"] == BUILD_PACKAGE.sha256(output / item["name"]) for item in report["provenanceFiles"]))
            self.assertEqual(report["sourceFiles"], [{
                "name": name,
                "bytes": len(content),
                "sha256": BUILD_PACKAGE.sha256(source / name),
            } for name, content in sorted(source_files.items())])
            self.assertEqual(report["packages"], [{
                "name": binary.name,
                "package": "libarchive13",
                "version": "3.4.0-2ubuntu1.5+getpatched1",
                "architecture": "amd64",
                "bytes": len(b"verified package bytes"),
                "sha256": digest,
            }])

    def test_candidate_copy_is_rejected_when_it_differs_from_build_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / "build"
            output = root / "output"
            build.mkdir()
            output.mkdir()
            source = output / "source"
            source.mkdir()
            (source / "libxml2_2.9.10+getpatched1.dsc").write_bytes(b"descriptor")
            binary = build / "libxml2_2.9.10+getpatched1_amd64.deb"
            binary.write_bytes(b"tampered package")
            manifest = {"source": "libxml2", "targetId": TARGET_ID, "version": "2.9.10+getpatched1", "architecture": "amd64", "packages": [{
                "name": binary.name,
                "sha256": "0" * 64,
                "control": "Package: libxml2\nVersion: 2.9.10+getpatched1\nArchitecture: amd64\n",
            }]}
            with self.assertRaisesRegex(RuntimeError, "verified binary manifest"):
                BUILD_PACKAGE.persist_release_candidates(
                    [binary], manifest, output, "libxml2", "2.9.10+getpatched1", "b" * 40, TARGET_ID, target_profile(CONFIG, TARGET_ID),
                )


if __name__ == "__main__":
    unittest.main()
