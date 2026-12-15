# GetPatched independent verification standard, version 1

GetPatched can verify a backport from publicly available distribution sources
and its own installed-package evidence. It requires no Ubuntu Pro subscription,
access to ESM binaries or release of a vendor's internal QA results. Keep every
existing security, staging and publication requirement.

## Start here

### Replay a completed verification

Use the current Platform checkout with authenticated GitHub CLI read access.
Replace RUN_ID with the numeric ID of a successful **verification-only**
Platform run. Use the Platform ID even when Package CI has its own run ID.

```bash
python3 -B scripts/report_replay.py --run RUN_ID
```

[Replay installed verification evidence](../.github/workflows/report-replay.yml)
runs automatically after successful verification-only runs on Platform main.
The same workflow accepts a manual run ID or a Platform workflow call
with the string input `run_id`. It only needs contents and Actions read
access. All enrolled sources use this workflow. No package code runs.

The check matches the exact workflow, attempt, source, target, recipe
revision, ordered patches, versions, policy advisories and follow-ups.
It checks the GitHub digest and replays the archived primary and scanner
reports for both installed images. It rejects held revisions, missing or
duplicate reports, ambiguous identities and changed inputs. Retain the
run link, attempt, artifact ID, SHA-256 and exact recipe revision for review.
Platform quality also replays new or changed successful pins against the
reviewed snapshot and confirmation records.

A passing replay confirms consistency with the checked-in catalogue.
Separately compare the live protected recipe tip and inspect runner
applicability. Replay cannot create missing results, approve a package PR,
change status, stage or publish. If no qualifying run exists, identify
the missing evidence. If an archive expired or the catalogue differs,
resolve that discrepancy under the [retry policy](verification-status.md#retry-decision)
before attempting a fresh verification. Never substitute a Package CI
archive. Keep independent review and scanner assessment mandatory.

### Check the current inventory

From the Platform root, run `python3 -B scripts/verification_status.py --check`.
This reads the [review pins](../verification/reviews.json), [confirmation records](../evidence/independent-verification.json),
[catalogue](../site/verification-status.json), policy and [holds](../verification/holds.json).
Exit zero means those records are consistent. Read the count and hold lines.
Before any dispatch, also run the [exact revision check](verification-status.md#retry-decision).
Neither command approves a retry, build, release or change of status.

**Focal libpng remains on hold.** The original installed CVE-2025-65018
expectation was inconclusive twice. The candidate security checks never ran.
[Read the decision](verification-status.md#focal-decision-record) and stop.
Do not start another search for Ubuntu Pro evidence, repeat an unchanged run or
substitute success on another distribution.

## What counts as independent

The primary Platform invocation tests both installed images. The scanner
separately executes the same reviewed regression runner on those same images
with a new execution ID. Independent here means a separate execution.
It does not imply two different test implementations, two organizations or
independent authorship. Both executions can share a defect. A fresh reviewer
must inspect the evidence and its applicability before accepting a change.

| Required evidence | Acceptance rule |
| --- | --- |
| Provenance | Verify the Platform workflow, exact attempt, nonpublishing inputs, repository, head revision, conclusion, artifact ID and service digest. Match the reviewed runner and policy hashes. |
| Identity | Match source, target, architecture, distribution, release, original and candidate versions, recipe commit, source descriptor, manifest and ordered patch hashes. Cross-check build and source provenance. |
| Installed outcomes | Require distinct original and candidate image digests. Both phases in each execution share an ID. The two executions have different IDs. Every required CVE, including policy follow-ups, must be present in both phases in both executions. Require matching cases, successful reports and successful individual checks. Respect the runner's baseline expectations. |
| Scanner linkage | Verify both scan file hashes against the advisory comparison. Check image identities, policy, detailed findings and installed advisory package versions. Require every configured CVE and binary pair on the original and no target findings on the candidate. Keep unrelated findings visible. Match the retained scanner pair to the final scan's regression digests. |
| Existing checks | Require the full successful verification-only workflow, native and installed tests, paired scans, signed test repository and source retrieval. For enrolled targets retain the shared installed-runtime and binary matching requirements. |
| Acceptance | Require independent review, passing CI and no active hold. Keep release eligibility and signed public-index status separate. |

Both scans must use the same archived verification feed. Compare its SHA-256
and each phase's package inventory digest with the raw scan and the advisory
comparison. The scanner runs the pair again when scanning the candidate. Only the final
scanner pair remains in the archive. The earlier scan is bound to the same image
IDs and has its own file digest. Do not claim to have replayed missing raw reports.
The [installed-runtime checks](../scripts/installed_runtime.py) establish which
binaries were installed and used. They cannot supply a missing security outcome.

Public advisories, comparable patches, matching upstream archives, a clean
inventory scan, passing builds and an unrelated distro regression suite can
support review. None can replace any installed outcome. The [source comparison](verification-status.md#public-comparison-without-a-subscription)
remains useful even when there is no vendor-provided test result.

## Reopening without waiting for a vendor

1. **No material change** — stop with the existing hold. A new date, expired
   archive, different CI run ID or cosmetic recipe revision adds no evidence.
2. **New evidence** — a maintainer may propose an exact-version independent
   result from a trusted public or GetPatched build, or an infrastructure fix
   demonstrated with ordinary package tests. Record which missing outcome it
   addresses, source and binary hashes, architecture, installed runtime identity,
   reproducible origin, relevant report hashes and why the prior result changes.
   A source comparison or unsupported applicability exception is insufficient.
3. **Review before spending another run** — preserve the prior decision. A fresh
   reviewer must verify the new evidence, unchanged security expectations and any
   hold change in a PR. If accepted, run the existing full nonpublishing matrix
   with `stage_on_success=false`. Apply the [retry limit](verification-status.md#retry-decision).
   If a required result remains absent or inconclusive, stop and retain the hold.
   No external report alone can turn a failed Platform run into a pass.

## Recording and reproducing a decision

Use the [snapshot refresh procedure](verification-status.md#refreshing-the-reviewed-snapshot).
For each new review, inspect the run and its artifact on GitHub. Verify the
workflow path `.github/workflows/package-verification.yml` and the verification-only
title against the actual inputs. Confirm that the artifact belongs to this run
and attempt. Record `platformCommit` and `attempt`. At that exact Platform commit
compute `policySha256` from `packages.json` and `runnerSha256` from
`verification/regression.py`. Use the original file bytes. Review those pins
independently of the ZIP contents. Pin `scopeSha256` using the historical
policy bytes. With that commit's policy saved as `original-policy.json`,
run this from Platform root for the selected source and target. Confirm
the first hash matches `policySha256` before recording the second.

```sh
PYTHONPATH=scripts python3 -B - original-policy.json libpng1.6 ubuntu-focal-amd64 <<'PY'
import hashlib, json, pathlib, sys
from independent_evidence import scope_hash
from verification_status import reviewed_target
data = pathlib.Path(sys.argv[1]).read_bytes()
print(hashlib.sha256(data).hexdigest())
print(scope_hash(reviewed_target(dict(source=sys.argv[2], target=sys.argv[3]), json.loads(data))))
PY
```

Changing the current assessment cannot retroactively qualify an older run.
Never replace a historical scope pin with a digest from a different policy.

- `python3 -B scripts/verification_status.py --archives "$archive_dir"` rebuilds
  both the catalogue snapshot and confirmation records. Only use trusted,
  digest-pinned workflow archives. Inspect both diffs.
- Add `--check` to replay the archives and compare both outputs without writing.
  This reads saved reports without installing packages or rerunning the tests.
- With `--reuse-from`, only unchanged pins with a matching reviewed record may
  carry forward. Use a separate trusted checkout containing both outputs.
  Reuse preserves historical review and provides no new test execution.
- Without archives, `--check` checks internal consistency only. A digest cannot
  prove origin by itself. Reviewers must check the service metadata and raw
  evidence for any new decision before the artifacts expire.

The confirmation record binds the catalogue row using SHA-256 of sorted,
compact JSON. A separate scope digest covers versions, target identity, binary
and advisory package lists, CVE mappings and follow-up assessments. Changes
to that scope invalidate reuse. The record retains execution IDs, image
identities and file digests.
A baseline-only record explicitly leaves candidate and scanner evidence absent.
If the run stopped before assigning a paired execution ID, preserve the
original report's explicit `null` in `primary.id`. Omitting the field or
inventing an identifier is invalid. Confirmed pairs always require both IDs.
[Release preflight and reconciliation](release-on-merge.md) require the exact
independently confirmed record. Confirmation alone cannot authorize publication.
The signed tag, separate approval, merged promotion and all release checks still apply.
