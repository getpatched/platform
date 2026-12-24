import json
import re
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class WorkerRouteConfig(unittest.TestCase):
    def test_site_and_repository_hosts_are_bound_as_custom_domains(self):
        config = json.loads((ROOT / "worker" / "wrangler.jsonc").read_text())
        routes = config["routes"]
        self.assertEqual(
            routes,
            [
                {"pattern": "getpatched.dev", "custom_domain": True},
                {"pattern": "repo.getpatched.dev", "custom_domain": True},
                {"pattern": "early.getpatched.dev", "custom_domain": True},
            ],
        )
        self.assertFalse(config["workers_dev"])
        self.assertEqual(config["vars"]["PUBLIC_ORIGIN"], "https://getpatched.dev")

    def test_snapshot_schedule_is_opt_in_until_repository_infrastructure_is_ready(self):
        workflow = (ROOT / ".github" / "workflows" / "repository-snapshot.yml").read_text()
        self.assertRegex(
            workflow,
            r"build-indexes:\n\s+if: >-\n\s+vars\.GETPATCHED_REPOSITORY_ENABLED == 'true' &&",
        )

    def test_snapshot_rollback_is_manual_and_requires_the_protected_signing_environment(self):
        workflow = (ROOT / ".github" / "workflows" / "repository-snapshot.yml").read_text()
        self.assertRegex(workflow, r"vars\.GETPATCHED_REPOSITORY_ENABLED == 'true' &&\n\s+\(github\.event_name != 'workflow_dispatch' \|\| github\.event\.inputs\.operation != 'rollback'\) &&")
        self.assertRegex(workflow, r"rollback:\n\s+if: >-\n(?:\s+.*\n){3}\s+github\.event\.inputs\.operation == 'rollback'")
        self.assertRegex(workflow, r"rollback:\n(?:.*\n){0,12}\s+environment: getpatched-signing")
        self.assertIn("rollback_target:", workflow)
        self.assertIn("options: [ubuntu-focal-amd64, ubuntu-jammy-amd64, debian-bookworm-amd64, debian-trixie-amd64]", workflow)
        self.assertIn("GETPATCHED_ROLLBACK_TARGET: ${{ inputs.rollback_target }}", workflow)
        self.assertIn("GETPATCHED_ROLLBACK_EXPECTED_ACTIVE_ID: ${{ inputs.rollback_expected_active_id }}", workflow)
        self.assertIn("GETPATCHED_ROLLBACK_EXPECTED_ACTIVE_ETAG: ${{ inputs.rollback_expected_active_etag }}", workflow)
        self.assertIn("python3 scripts/rollback-apt-snapshot.py", workflow)

    def test_snapshot_workflow_skips_signing_when_both_channels_are_unchanged(self):
        workflow = (ROOT / ".github" / "workflows" / "repository-snapshot.yml").read_text()
        self.assertIn('for suite in focal jammy bookworm trixie', workflow)
        self.assertIn('scripts/build-apt-snapshot.py --workflow-output "$GITHUB_OUTPUT"', workflow)
        self.assertIn("needs.build-indexes.outputs.failed_suites != '[]'", workflow)
        self.assertIn("needs.build-indexes.outputs.snapshot_ids != ''", workflow)
        self.assertIn("needs.build-indexes.outputs.snapshot_ids != '[]'", workflow)

    def test_manual_inventory_checks_every_suite_and_channel_without_assembly(self):
        workflow = (ROOT / ".github" / "workflows" / "repository-snapshot.yml").read_text()
        self.assertRegex(workflow, r"operation:\n\s+description:.*\n\s+type: choice\n\s+required: true\n\s+default: inventory\n\s+options: \[inventory, publish, rollback, prune\]")
        self.assertIn(
            "if: github.event_name == 'workflow_dispatch' && inputs.operation == 'inventory'\n"
            "        env:\n"
            "          CHECK_LIBXML2_PUBLIC: ${{ inputs.check_libxml2_public }}",
            workflow,
        )
        self.assertIn('args=(--suite "$suite" --channel both --inventory-only)', workflow)
        self.assertIn('if [[ "$suite" == focal && "$CHECK_LIBXML2_PUBLIC" == true ]]; then', workflow)
        self.assertIn('python3 scripts/build-apt-snapshot.py "${args[@]}"', workflow)
        self.assertIn("          done\n      - name: Install Ubuntu and Debian repository metadata tools", workflow)
        self.assertEqual(workflow.count("github.event_name != 'workflow_dispatch' || inputs.operation == 'publish'"), 3)
        self.assertNotIn("run: python3 scripts/build-apt-snapshot.py --suite focal --channel public --inventory-only", workflow)

    def test_snapshot_operations_queue_without_ineligible_runs(self):
        workflow = (ROOT / ".github" / "workflows" / "repository-snapshot.yml").read_text()
        concurrency = workflow.split("\nconcurrency:\n", 1)[1].split("\njobs:\n", 1)[0]
        self.assertIn("queue: max", concurrency)
        self.assertNotIn("cancel-in-progress: true", concurrency)
        group = concurrency.split("group: >-\n", 1)[1].split("\n  queue:", 1)[0]
        self.assertEqual(" ".join(group.split()), (
            "${{ github.event_name == 'workflow_dispatch' && inputs.operation == 'inventory' && "
            "'getpatched-repository-snapshot-inventory' || "
            "(github.ref == 'refs/heads/main' && vars.GETPATCHED_REPOSITORY_ENABLED == 'true' && "
            "(github.event_name == 'schedule' || "
            '(github.event_name == \'workflow_dispatch\' && contains(fromJSON(\'["publish","rollback","prune"]\'), inputs.operation)) || '
            "(github.event_name == 'workflow_run' && github.event.workflow_run.conclusion == 'success' && "
            "github.event.workflow_run.head_branch == 'main' && "
            "github.event.workflow_run.repository.full_name == 'getpatched/platform')) && "
            "'getpatched-repository-snapshots') || format('getpatched-repository-snapshot-skipped-{0}', github.run_id) }}"
        ))

    def test_snapshot_retention_is_weekly_or_manual_and_runs_in_the_protected_signing_environment(self):
        workflow = (ROOT / ".github" / "workflows" / "repository-snapshot.yml").read_text()
        self.assertIn('- cron: "25 3 * * 0"', workflow)
        self.assertRegex(workflow, r"snapshot-retention:\n(?:.*\n){0,16}\s+environment: getpatched-signing")
        self.assertIn("needs: [build-indexes, sign-and-publish]", workflow)
        self.assertIn("python3 scripts/retain-apt-snapshots.py --channel both", workflow)

    def test_worker_deployment_runs_on_main_push_and_keeps_manual_confirmation(self):
        workflow = (ROOT / ".github" / "workflows" / "worker-deploy.yml").read_text()
        self.assertRegex(workflow, r"push:\n\s+branches:\n\s+- main")
        self.assertRegex(workflow, r"push:\n\s+branches:\n\s+- main\n\s+paths:\n(?:\s+- .*\n)+")
        self.assertNotIn('.github/workflows/worker-deploy.yml', workflow)
        self.assertRegex(workflow, r"confirm_production:\n\s+description:.*\n\s+type: boolean\n\s+required: true\n\s+default: false")
        self.assertNotIn("GETPATCHED_WORKER_DEPLOY_ENABLED", workflow)
        self.assertEqual(workflow.count("github.ref == 'refs/heads/main'"), 3)
        self.assertEqual(workflow.count("github.event_name == 'push'"), 2)
        self.assertEqual(workflow.count("inputs.confirm_production == true"), 2)
        self.assertRegex(workflow, r"attest:\n\s+needs: verify\n")
        self.assertRegex(workflow, r"deploy:\n\s+needs: attest\n(?:.*\n){0,10}\s+environment: getpatched-worker-deploy")
        signing, deployment = workflow.split("  deploy:\n", 1)
        self.assertNotIn("secrets.", signing)
        self.assertNotIn("id-token: write", deployment)
        self.assertIn("github.ref_protected", signing)
        self.assertIn("subject-path: site/vex/*.json", signing)
        self.assertIn("scripts/vex.py --stage-current --bundle", deployment)
        self.assertIn("cloudflare/wrangler-action@953926a2e2182532811c01a25e53647d93bf07c0 # v4.1.3", workflow)
        self.assertIn('wranglerVersion: "4.151.3"', workflow)
        self.assertIn("secrets.CLOUDFLARE_API_TOKEN", workflow)
        self.assertIn("secrets.CLOUDFLARE_BOOTSTRAP_TOKEN", workflow)
        self.assertIn("secrets.CLOUDFLARE_ACCOUNT_ID", workflow)
        self.assertIn('"https://getpatched.dev${path}"', workflow)

    def test_worker_deployment_runs_clean_client_checks_for_each_published_target(self):
        workflow = (ROOT / ".github/workflows/worker-deploy.yml").read_text()
        _, check = workflow.split("  verify-public-apt:\n", 1)
        self.assertIn("needs: deploy", check)
        self.assertIn("uses: ./.github/workflows/verify-public-apt.yml", check)
        self.assertIn("live_vendor_sources: true", check)
        catalogue = json.loads((ROOT / "site/catalogue.json").read_text())
        published = {
            (package["source"], target_id)
            for package in catalogue["packages"]
            for target_id, target in package["targets"].items()
            if target["releaseStatus"] == "Published in the public signed APT repository"
        }
        configured = re.findall(r"- source: ([^\s]+)\n\s+target_id: ([^\s]+)", check)
        self.assertCountEqual(configured, published)
        # The verifier rejects a sponsor-first package unless it checks the finished promotion.
        policy = json.loads((ROOT / "packages.json").read_text())["packages"]
        promoted = re.findall(r"- source: ([^\s]+)\n\s+target_id: ([^\s]+)\n\s+promotion: true", check)
        self.assertCountEqual(promoted, [
            (source, target) for source, target in published
            if policy[source]["targets"][target]["releaseAccess"]["policy"] == "sponsor-first"])
        self.assertIn("verify_promotion: ${{ matrix.promotion == true }}", check)
        guide = (ROOT / "docs/public-apt.md").read_text()
        profiles = json.loads((ROOT / "packages.json").read_text())["targets"]
        documented = re.findall(r"^\| [^|]*?(\w+) \| `([^`]+)` \| `([^`]+)` \| `([^`]+)` \|$", guide, re.M)
        self.assertCountEqual(
            [(source, suite.lower(), version) for suite, source, _, version in documented],
            [(source, profiles[target]["codename"], policy[source]["targets"][target]["packageVersion"])
             for source, target in published])
        for suite, source, binary, _ in documented:
            target, = (t for s, t in published if s == source and profiles[t]["codename"] == suite.lower())
            self.assertIn(binary, policy[source]["targets"][target]["binaryPackages"])
            self.assertIn(f"{target.split('-')[0]}:{suite.lower()}:amd64", guide)
        verifier = (ROOT / ".github/workflows/verify-public-apt.yml").read_text()
        self.assertIn("  workflow_call:\n", verifier)
        self.assertIn("artifact_prefix: live-public-apt-${{ matrix.source }}-${{ matrix.target_id }}", check)
        self.assertIn("inputs.artifact_prefix || format('live-public-apt-{0}', inputs.source)", verifier)

    def test_pull_requests_replay_every_changed_pin_since_their_base(self):
        workflow = (ROOT / ".github/workflows/platform-quality.yml").read_text()
        self.assertIn("BEFORE_SHA: ${{ github.event.pull_request.base.sha || github.event.before }}", workflow)

    def test_r2_self_test_is_manual_main_only_and_does_not_enable_publication(self):
        workflow = (ROOT / ".github" / "workflows" / "r2-storage-self-test.yml").read_text()
        self.assertRegex(workflow, r"on:\n\s+workflow_dispatch:")
        self.assertIn("if: github.ref == 'refs/heads/main'", workflow)
        self.assertIn("environment: getpatched-index-build", workflow)
        self.assertIn("id-token: write", workflow)
        self.assertIn("python3 scripts/verify-r2-binding.py", workflow)
        self.assertNotIn("GETPATCHED_REPOSITORY_ENABLED", workflow)
        self.assertNotIn("secrets.", workflow)


if __name__ == "__main__":
    unittest.main()
