import importlib.util
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "build-preview-apt.py"
SPEC = importlib.util.spec_from_file_location("build_preview_apt", SCRIPT_PATH)
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)


class PreviewAptContract(unittest.TestCase):
    def test_release_metadata_authenticates_all_four_suites(self):
        instant = datetime(2026, 11, 19, 12, 0, tzinfo=timezone.utc)
        suites = {"focal", "jammy", "bookworm", "trixie"}
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            with patch.object(BUILD, "build_package"), patch.object(BUILD, "run") as run:
                run.return_value.stdout = b"package-index\n"
                BUILD.build_repository(repository, now=instant)
            self.assertEqual({path.name for path in (repository / "dists").iterdir()}, suites)
            for suite in suites:
                with self.subTest(suite=suite):
                    dist = repository / "dists" / suite
                    release = (dist / "Release").read_text()
                    self.assertIn(f"Suite: {suite}\nCodename: {suite}\n", release)
                    self.assertIn("Date: Thu, 19 Nov 2026 12:00:00 +0000\n", release)
                    self.assertIn("Valid-Until: Thu, 26 Nov 2026 12:00:00 +0000\n", release)
                    self.assertIn("Architectures: amd64\nComponents: main\n", release)
                    indexes = [path for path in (dist / "main").rglob("*") if path.is_file()]
                    self.assertEqual(len(indexes), 6)
                    for index in indexes:
                        payload = index.read_bytes()
                        digest = hashlib.sha256(payload).hexdigest()
                        self.assertIn(f" {digest} {len(payload)} {index.relative_to(dist)}\n", release)

    def test_preview_version_rejects_non_native_or_path_like_values(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(ValueError, "valid native Debian version"):
                BUILD.build_package(Path(temporary), "../../etc/passwd")

    def test_binary_identity_parses_control_fields_by_name(self):
        control = (
            "Package: getpatched-preview-smoke\n"
            "Version: 0.1.0+preview1.123.1\n"
            "Architecture: all\n"
            "Description: harmless smoke package\n"
            " for repository checks\n"
        )
        self.assertEqual(
            BUILD.parse_binary_identity(control),
            ("getpatched-preview-smoke", "0.1.0+preview1.123.1", "all"),
        )

    def test_builder_refuses_to_delete_existing_output_contents(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "repository"
            output.mkdir()
            sentinel = output / "keep-me"
            sentinel.write_text("preserve")
            with self.assertRaisesRegex(ValueError, "must be empty"):
                BUILD.build_repository(output)
            self.assertEqual(sentinel.read_text(), "preserve")

    def test_test_package_is_fixed_version_arch_all_and_has_no_maintainer_hooks(self):
        package = ROOT / "preview" / "getpatched-preview-smoke"
        control = (package / "debian" / "control").read_text()
        changelog = (package / "debian" / "changelog").read_text()
        self.assertEqual(BUILD.package_version(), "0.1.0+preview1")
        self.assertIn("Architecture: all", control)
        self.assertIn("Rules-Requires-Root: no", control)
        self.assertFalse(any((package / "debian" / name).exists() for name in ("preinst", "postinst", "prerm", "postrm")))
        self.assertIn("harmless package", control.lower())
        self.assertIn("focal; urgency=low", changelog)

    def test_workflow_versions_package_paths_uniquely_for_each_run(self):
        workflow = (ROOT / ".github" / "workflows" / "preview-apt-smoke.yml").read_text()
        self.assertIn("0.1.0+preview1.${GITHUB_RUN_ID}.${GITHUB_RUN_ATTEMPT}", workflow)
        self.assertIn('--version "$version"', workflow)
        self.assertIn("getpatched-preview-smoke=$GETPATCHED_PREVIEW_VERSION", workflow)

    def test_preview_worker_has_only_the_dedicated_custom_domain_and_bucket(self):
        config = json.loads((ROOT / "worker" / "wrangler.preview.jsonc").read_text())
        self.assertEqual(config["name"], "getpatched-apt-preview")
        self.assertFalse(config["workers_dev"])
        self.assertEqual(config["routes"], [{"pattern": "preview.getpatched.dev", "custom_domain": True}])
        self.assertEqual(config["r2_buckets"], [{"binding": "PREVIEW", "bucket_name": "getpatched-apt-preview"}])

    def test_preview_publish_workflow_is_manual_main_only_and_isolated(self):
        workflow = (ROOT / ".github" / "workflows" / "preview-apt-smoke.yml").read_text()
        self.assertIn("pull_request:", workflow)
        self.assertIn("workflow_dispatch:", workflow)
        self.assertEqual(workflow.count("github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'"), 3)
        self.assertIn("if: github.event_name == 'pull_request' || github.ref == 'refs/heads/main'", workflow)
        self.assertIn("environment: getpatched-apt-preview", workflow)
        self.assertIn("secrets.GETPATCHED_PREVIEW_SIGNING_KEY_ARMORED", workflow)
        self.assertIn("secrets.GETPATCHED_PREVIEW_R2_SECRET_ACCESS_KEY", workflow)
        self.assertIn("secrets.CLOUDFLARE_PREVIEW_DEPLOY_TOKEN", workflow)
        self.assertIn("aws --version", workflow)
        self.assertRegex(workflow, r"- name: Check preview Worker and package scripts\n\s+run:\s*\|\n\s+aws --version")
        self.assertNotIn("awscli", workflow)
        self.assertIn("https://preview.getpatched.dev", workflow)
        self.assertNotIn("https://repo.getpatched.dev", workflow)
        self.assertNotIn("GETPATCHED_SIGNING_KEY_ARMORED", workflow)
        self.assertIn("--exclude 'dists/*/InRelease'", workflow)
        self.assertIn("--exclude 'dists/*/Release.gpg'", workflow)
        self.assertIn('repository_prefix="$bucket/runs/${GITHUB_RUN_ID}/${GITHUB_RUN_ATTEMPT}"', workflow)
        detached_upload = workflow.index('"$repository_prefix/dists/$suite/Release.gpg"')
        self.assertLess(workflow.index("--exclude 'dists/*/Release.gpg'"), detached_upload)
        self.assertLess(detached_upload, workflow.index('"$repository_prefix/dists/$suite/InRelease"'))
        self.assertIn('"$repository_prefix/dists/$suite/InRelease"', workflow)
        self.assertIn("repository_base=https://preview.getpatched.dev/runs/%s/%s", workflow)
        self.assertIn("$GETPATCHED_PREVIEW_REPOSITORY_BASE $GETPATCHED_PREVIEW_SUITE main", workflow)
        self.assertNotRegex(workflow, r'"\$bucket/(?:dists|pool)/')

    def test_clean_clients_match_configured_images_and_use_the_protected_environment(self):
        workflow = (ROOT / ".github" / "workflows" / "preview-apt-smoke.yml").read_text()
        verify_job = workflow.split("  verify-clean-client:\n", 1)[1]
        config = json.loads((ROOT / "packages.json").read_text())
        for target in config["targets"].values():
            self.assertIn(f"suite: {target['codename']}\n            image: {target['baseImage']}", verify_job)
        self.assertRegex(verify_job, r"apt-get install [^\n]*\bgpgv\b")
        self.assertIn("environment: getpatched-apt-preview", verify_job)
        self.assertNotIn("old-releases.ubuntu.com", verify_job)
        self.assertNotIn("sed -i", verify_job)
        self.assertNotIn("--retry-all-errors", verify_job)

    def test_partial_rerun_uses_the_successful_build_and_publication_outputs(self):
        workflow = (ROOT / ".github" / "workflows" / "preview-apt-smoke.yml").read_text()
        build, tail = workflow.split("  deploy-preview-worker:\n", 1)
        publication, client = tail.split("  verify-clean-client:\n", 1)
        self.assertIn("artifact_name=getpatched-preview-apt-unsigned-%s", build)
        self.assertIn("name: ${{ needs.build.outputs.artifact_name }}", publication)
        self.assertIn("package_version: ${{ needs.build.outputs.package_version }}", publication)
        self.assertIn("repository_base: ${{ steps.upload.outputs.repository_base }}", publication)
        self.assertIn("GETPATCHED_PREVIEW_VERSION: ${{ needs.publish-preview.outputs.package_version }}", client)
        self.assertIn("GETPATCHED_PREVIEW_REPOSITORY_BASE: ${{ needs.publish-preview.outputs.repository_base }}", client)
        self.assertNotIn("run_attempt", client)


if __name__ == "__main__":
    unittest.main()
