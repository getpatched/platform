# Platform verification work

Start with `python3 -B scripts/verification_status.py --check` and the [independent verification standard](docs/independent-verification.md). A successful consistency check can still report a hold. Do not spend time waiting for vendor-private QA or searching for Ubuntu Pro access.

Before repeating a failed verification, read [the retry decision](docs/verification-status.md#retry-decision) and check `verification/holds.json`. Run `python3 -B scripts/verification_hold.py SOURCE TARGET COMMIT` before dispatch. Stop on a held revision. Reopen through independent review only when applicable evidence or infrastructure has materially changed.

Keep catalogue labels separate from release authorization. Never count source comparisons, routine builds or missing security results as a security pass. Obtain fresh independent review and wait for CI before merging changes.

Check for leftover task resources before starting and after finishing. Clean up only disposable resources owned by the task. Preserve source, evidence, review records and anything with uncertain ownership.
