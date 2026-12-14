# Package-owned requests

Verification dispatch respects [reviewed holds](verification-status.md#retry-decision). If the handoff reports a hold, preserve the request evidence and stop. A new request ID does not change the underlying package evidence.

For community suggestions use [getpatched/requests](https://github.com/getpatched/requests). That queue publishes a public JSON feed on GitHub Pages for [requests](https://getpatched.dev/requests) and the [roadmap](https://getpatched.dev/roadmap). Its issue labels and votes confer no build or release authority. See [triage and evidence linking](https://github.com/getpatched/requests#triage).

The read-only [community evidence endpoint](https://getpatched.dev/api/community-evidence) matches the protected directory to active APT snapshots. It reports the exact version, CVEs, verified recipe commit and Platform run. Public entries require the signed index observation to match the active InRelease hash. Early entries require healthy active early metadata and an unexpired recorded sponsor window. The queue checks the linked verification run and rejects release observations older than 24 hours. An absent observation does not establish a release. Refresh from Platform main using the [directory workflow](https://github.com/getpatched/platform/actions/workflows/recipe-directory.yml), then run the [community sync](https://github.com/getpatched/requests/actions/workflows/sync.yml). Directory refresh can also start normal reconciliation of independently authorized package requests.

## Maintainer workflow

[Reconcile package requests](https://github.com/getpatched/platform/actions/workflows/package-requests.yml) reads the protected default branch of each public package in `packages.json`. It requests an hourly run and listens for successful direct recipe directory refreshes. The [workflow chain limit](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_run) can suppress events after long release chains. The hourly trigger is independent. Manual dispatch defaults to checking only. GitHub may delay scheduled events. Run it on Platform main with `dispatch=true` to process the same queue immediately.

## Request a verification

Before dispatch, confirm that both the installed runner and independent
validator support the exact target and selected checks. See the
[Debian verification queue](debian-verification.md) for known missing
coverage. A valid handoff identifies a successful package build only.

1. Merge the changes on the target's maintained branch through Package CI. Use a successful push run with the reviewed shared CI pin and its current, unexpired build inputs.
2. On the package default branch submit a PR for `requests/<target-id>.json`. Use the exact version, commit and attempt. The [libgit2 example](https://github.com/getpatched/packaging-libgit2/blob/13de4afac9045fcdcc4747e88813e1cbf32a28a5/requests/ubuntu-jammy-amd64.json) requests verification only.

```json
{
  "operation": "verify",
  "version": "1.1.0+dfsg.1-4.1ubuntu0.1+getpatched1",
  "commit": "dc0f86e4fd044a9436ae8b196a42fd18acab562f",
  "run": "https://github.com/getpatched/packaging-libgit2/actions/runs/49010709220/attempts/1"
}
```

3. If the default branch is also the build branch, change only `requests/` after the tested commit. Platform compares the remaining Git tree entries and ancestry. Package code runs only in the separate build workflow.
4. Follow [verification runs](https://github.com/getpatched/platform/actions/workflows/package-verification.yml) for the exact target and commit. Verification requests include the public run and attempt in the title. Remove processed requests through the next PR. New dispatches require a package run created within 14 days.

The reconciler serializes runs and checks recent dispatch history including queued, failed and cancelled runs. It stops on incomplete history. If a dispatch response is lost, check the exact title in Actions before retrying. Do not delete runs to reset the queue. Investigate failures and rerun the original Platform verification when appropriate. For a changed recipe submit a new push and request. Never retry a release without checking existing staging, immutable releases and active pointers.

## Request a release

Use the [protected package tag signer](package-tag-signing.md) for the
annotated tag. Its environment approval is separate from the exact object
approval below.

A package-side release request waits for the [final Platform release PR](release-on-merge.md). Prepare its read-only preflight after the prerequisites below. Merge only the approved promotion file to start automatic processing. Hourly and manual reconciliation require the same merged proof.

Use `operation` of `release` only with explicit release authorization. The package supplies no secrets, channel override, delay or build commands. Platform requires matching recipe and target policy, an enabled suite, an approved candidate, repository enablement, and a GitHub-verified annotated tag `getpatched/<target-id>/<version>` on the exact commit.

The [delegated release agent](package-tag-signing.md#delegated-release-policy) verifies the signed object and records `GETPATCHED_APPROVED_TAG_OBJECT` as `getpatched/packaging-<source>@<40-character-annotated-tag-object-SHA>` in the main-only `getpatched-index-build` environment. No separate personal tag approval is needed. Clear only the matching approval after successful staging. Only one tag is approved at a time. Preserve the Worker's independent signer, protection and immutable release checks.

For release dispatch only, configure `GETPATCHED_RELEASE_DISPATCH_TOKEN` in the same main-only environment. Use a dedicated short-lived fine-grained credential selected only for getpatched/platform with Actions read/write and metadata read. Never grant this credential to package repositories. The built-in workflow token can start verification but the observed bot dispatch did not create the downstream workflow-run event. [GitHub event restrictions](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)

The normal [protected staging and snapshot procedure](operations-runbook.md) still applies. Confirm the staging event after successful verification and inspect signed APT and immutable assets. A successful dispatch alone does not establish publication. The sponsor-first policy retains the full 168-hour minimum. Production restrictions apply to manual and automated operations.

## Check dispatch access after rotation

Run [Check release dispatch access](https://github.com/getpatched/platform/actions/workflows/check-release-dispatch.yml) manually on Platform main after provisioning or rotating the secret. No tag approval is needed. The job uses the dedicated credential to start a fixed [public APT client check](https://github.com/getpatched/platform/actions/workflows/verify-public-apt.yml) for Jammy amd64 libgit2. It accepts no inputs and cannot request staging. Look for the resulting run link in the dispatch log. Confirm that run passes its signature, immutable artifact, install and source checks separately.

A successful dispatch proves workflow access at that time. A queue dry run or a skipped duplicate does not test the credential. Rotate before expiry and repeat both checks. An actual release still requires explicit authorization and the exact signed tag.

## Required test evidence

A protected push must use the exact shared build workflow and tooling pin accepted by
[the handoff validator](../scripts/recipe_handoff.py). It must complete the upstream and installed evidence step, signed APT checks and required artifact upload. Platform separately runs the [installed regression runner](../verification/regression.py) on both versions. [The scanner](../scripts/getpatched-scan.py) verifies the reports against the exact image identities and configured CVEs. A CI-only package cannot use a smoke test to claim a security regression passed.

Keep the exact release request and approved tag in place until staging finishes. The [verification workflow](../.github/workflows/package-verification.yml) and [staging workflow](../.github/workflows/private-staging.yml) each read the current approval through a permissions-free job in the protected index environment. They independently check the public request, branch, version, tag, reviewed CI run, attempt and artifact digest. Staging compares the two proofs before registration. A direct staging dispatch cannot substitute for these inputs. Verification-only runs need no tag approval.
