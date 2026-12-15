# Platform verification work

For every completed verification-only run, follow [report replay](docs/independent-verification.md#replay-a-completed-verification).
Match the run, attempt and artifact to the exact candidate before accepting
evidence. A replay result never supplies missing installed outcomes.

Before merging a package patch, follow the [pre-merge evidence checklist](docs/debian-verification.md#pre-merge-evidence-checklist).
Keep missing coverage explicit. Protected push evidence alone cannot approve a PR tree.

For every package, follow [scanner reconciliation](docs/scanner-assessments.md).
Check assessmentGap, exact release hashes, scope per CVE and review deadline.
Preserve all raw findings. Never infer a fix from a version suffix, issue or VEX
file. Require independent evidence, a reviewed decision and verified deployed
signature before promotion. Renew on drift. Never override unrelated holds.

For a daily maintenance issue, start with [the maintenance runbook](docs/maintenance.md).
Confirm each signal independently. Record open questions explicitly. Keep
maintenance findings separate from community form decisions, verification
evidence and publication authority. Never edit the bot-managed report block.

Start with `python3 -B scripts/verification_status.py --check` and the [independent verification standard](docs/independent-verification.md). A successful consistency check can still report a hold. Do not spend time waiting for vendor-private QA or searching for Ubuntu Pro access.

Before repeating a failed verification, read [the retry decision](docs/verification-status.md#retry-decision) and check `verification/holds.json`. Run `python3 -B scripts/verification_hold.py SOURCE TARGET COMMIT` before dispatch. Stop on a held revision. Reopen through independent review only when applicable evidence or infrastructure has materially changed.

For a [community issue goal](https://github.com/getpatched/requests/blob/main/GOAL.md), bind the reviewed issue before changing anything. Follow [release on merge](docs/release-on-merge.md). Reserve the final Platform PR for one approved promotion file. Its merge starts publication. Never mix that file with code or bypass a missing approval.

Keep catalogue labels separate from release authorization. Never count source comparisons, routine builds or missing security results as a security pass. Obtain fresh independent review and wait for CI before merging changes.

For an authorized release, apply the [delegated tag policy](docs/package-tag-signing.md#delegated-release-policy). Use the trusted operator checkout to validate and record each exact tag without another personal approval prompt. Independently review each promotion, respect sequencing and verify the live client before continuing. Only merge a promotion with explicit authority to publish that target. Never infer publication authority from tag approval, an issue or a package request alone.

For each active patched recipe, check the daily maintenance report's `verificationGap`. Confirm signed vendor ordering before enrollment. Require the exact recipe revision and patch set in the independent review. Preserve holds. Keep unmodified baselines and superseded revisions out of the release queue.

Check for leftover task resources before starting and after finishing. Clean up only disposable resources owned by the task. Preserve source, evidence, review records and anything with uncertain ownership.
