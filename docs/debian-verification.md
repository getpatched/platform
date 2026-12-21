# Debian candidate verification

## Best effort reports and the website queue

The website groups exact-revision [best effort reports](reports/) under
Awaiting publication with a visible release hold and separate counts.
These reports describe available evidence. The targets remain pending
in security policy, maintenance and Package CI until independent review
accepts complete installed results. No report can create a download,
authorize a release, dismiss a scanner finding or override a hold.

For each report record the protected commit, versions, ordered patch
hashes, matched advisories, build and test archive digests, scanner
observations and remaining work. Add the precise identity and report
filename to [the display index](../site/best-effort.json). A new revision,
changed patch list or missing index removes the queue classification.
Review live status after deployment. Retain historical reports as evidence.

## Platform catalogue CI

Run `python3 scripts/patch_coverage.py` from the platform root to reproduce
the catalogue job summary. It checks every active target against policy
and reviewed evidence. Adding or reordering patches invalidates an old
review. Include build patches in the ordered hashes and follow-up
assessments in the advisory list.

For unresolved work, record the exact revision, version, hashes, advisory
list and missing evidence in `verification/pending.json`. Remove that entry
when importing the reviewed result. Existing holds stay separate. A green
catalogue check means the inventory is consistent. It grants no publication
authority and does not run the installed comparisons in package PRs.
The directory refresh also checks freshly collected recipes every four
hours. Drift produces a workflow warning so unrelated directory updates
can continue. Reconcile that revision in platform CI before claiming it.

## Pre-merge evidence checklist

For patch changes, keep the PR in draft while evidence is missing. Require
the exact proposed source tree, target, binary versions and hashes, ordered
patch hashes, and both installed comparisons for every selected advisory.
Check the [independent standard](independent-verification.md) and
[assessment procedure](scanner-assessments.md). Recheck after changes to
the candidate or its base. Keep release and signing authority separate.

This is a manual review requirement. The existing handoff accepts protected
pushes only. It cannot certify a proposed merge. Before requiring an automated
check across repositories, establish an independent verification path for PR
trees that has no publication permissions. Confirm it accepts a complete
candidate and rejects missing, stale or mismatched reports. Keep baseline
recipes, documentation and processed request cleanup possible. Never use a
status written by the package PR itself as independent approval.

For an attended check of a proposed tree, follow the
[read-only draft review](premerge.md). This works before the protected
push. Continue to require protected verification after an authorized merge.

## Scope on 14 December 2026

The nine patched targets outside the release policy were reviewed against
the [signed maintenance observations](https://github.com/getpatched/platform/actions/runs/49226904375).
Debian Trixie already supplies both ImageMagick fixes in
`8:7.1.1.43+dfsg1-1+deb13u15`. Keep the older GetPatched revision
[historical](https://github.com/getpatched/packaging-imagemagick/pull/10).
Check any new revision separately.

The remaining eight match their distribution source versions before the
GetPatched suffix. They enter policy as `unverified-development-candidate`.
Treat the linked push builds as package evidence only. None of these rows
authorizes signing, staging or publication.

| Source | Suite | Commit prefix | Push run | Build input artifact | Binary packages |
| --- | --- | --- | --- | --- | ---: |
| curl | Trixie | ed878e88f6 | [49115938838](https://github.com/getpatched/packaging-curl/actions/runs/49115938838) | 16677457705 | 3 |
| expat | Bookworm | ab9bed8d8a | [49070574602](https://github.com/getpatched/packaging-expat/actions/runs/49070574602) | 16657748200 | 3 |
| expat | Trixie | 42afa4ebae | [49070688305](https://github.com/getpatched/packaging-expat/actions/runs/49070688305) | 16658470819 | 3 |
| libarchive | Trixie | 5181555fdd | [49281267218](https://github.com/getpatched/packaging-libarchive/actions/runs/49281267218) | 16748896559 | 2 |
| libxml2 | Bookworm | 2db0612d22 | [49069817193](https://github.com/getpatched/packaging-libxml2/actions/runs/49069817193) | 16658056448 | 3 |
| libxml2 | Trixie | e01dc1e67b | [49069738385](https://github.com/getpatched/packaging-libxml2/actions/runs/49069738385) | 16658521007 | 3 |
| python-msgpack | Bookworm | f6aaaae1c8 | [49069752583](https://github.com/getpatched/packaging-python-msgpack/actions/runs/49069752583) | 16658146145 | 1 |
| python-msgpack | Trixie | 0777c39080 | [49069759109](https://github.com/getpatched/packaging-python-msgpack/actions/runs/49069759109) | 16657419925 | 1 |

Each entry uses attempt 1. The checks matched the protected branch tip,
executed workflow revision, GitHub artifact SHA-256, toolchain digest, source
file sizes and hashes, candidate version, binary list, upstream test minimum,
smoke and compatibility results. The archives contained signed repository
and source retrieval logs. The recorded paired scan flag describes Package
CI. The independent pass requires separate installed outcomes.

[Libarchive PR 37](https://github.com/getpatched/packaging-libarchive/pull/37)
switched to the approved Debian snapshot. All four source files retained
identical sizes and hashes. For Expat, Python msgpack and Trixie libxml2,
the scheduled drift workflow and the push build reference different commits.
Match the executed evidence step using [the handoff resolver](../scripts/recipe_handoff.py).

## What must change before verification

For Trixie curl, offline replay also checks the archived dpkg inventories
for one installed amd64 record per advisory binary, including curl and
libcurl4t64, at each expected version. Preserve both raw inventories.
This checks installed identity only. The two independent installed
advisory results and their review remain mandatory.

The current [installed runner](../verification/regression.py) and
[evidence validator](../scripts/getpatched-scan.py) have no matching
Debian paths for these eight targets. The libxml2 and libarchive paths
cover different Ubuntu checks. Curl, Expat and Python msgpack require
reviewed package support. Do not retry unchanged jobs, treat routine
builds as independent passes or wait for Ubuntu Pro.

1. Confirm both execution and independent validation cover the target
   and all selected advisories. Review the exact public source, recipe
   and current signed vendor ordering again. Resolve any newer vendor fix.
2. Follow the [verification-only procedure](package-requests.md#request-a-verification).
   Refresh expired evidence with a protected build. Review both installed
   executions and the signed client results using the
   [independent standard](independent-verification.md). Only then update
   the review pins, catalogue and approved policy through separate review.
3. Before release, confirm immutable releases, tag protection and Worker
   access. At this checkpoint the Worker could not confirm immutability on
   curl, Expat or Python msgpack. Keep the public-after-checks policy for
   these Debian targets. Focal libxml2 retains its sponsor window.
4. Follow [release on merge](release-on-merge.md) for one approved signed
   tag and promotion at a time. Verify signed source and binary listings,
   clean-client installation and the [live counts](https://getpatched.dev/releases).
   Refresh the directory after policy deployment and after first publication.
