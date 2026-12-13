# Verification status and when to stop

Read the [independent verification standard](independent-verification.md) for what counts as an installed result and how to proceed without vendor-private evidence. Run `python3 -B scripts/verification_status.py --check` to see the current reviewed count and holds offline.

**Stop here for Focal amd64 libpng1.6.** This recipe is build validated and on hold.
Both [the original run](https://github.com/getpatched/platform/actions/runs/49144112191)
and [its confirmation](https://github.com/getpatched/platform/actions/runs/49146525506)
stopped at the same installed baseline. Do not spend another session retrying
unchanged inputs. [Read the evidence](../EVIDENCE.md#focal-libpng16) first.

## Reading the catalogue

Verification describes the results for one source, target, recipe commit, pair
of versions and ordered patch digests. Binary access follows separate release
policy. The overview counts matched security passes against all reviewed rows,
including rows awaiting a current match. Development, baseline and historical
records outside that set do not increase the denominator.

| Display | Minimum evidence | What it permits |
| --- | --- | --- |
| Candidate | Selected patched recipe without a matching review | Source review |
| Build validated | Matching independent routine builds, native suite, installed smoke, compatibility, runtime and signed test APT evidence | Retain and improve the recipe |
| Vendor corroborated | Build validated plus an independently reviewed crosswalk of the complete fixes against applicable public distribution sources | Source confidence only |
| Security verified | Successful verification-only workflow, both installed phases with separate scanner confirmation, ordinary tests, paired scans and signed test repository checks | Consider under existing release policy |
| Released | Security verified and the exact policy version listed in a dated signed public APT index check | Consult the dated listing and release links |

A full Platform pass can stand on its own without a vendor comparison. The first
three levels carry **no verified security claim or binary authorization**.
No level writes release policy, grants staging or triggers publication. Historical
hosted verification and release links refer to the policy version. When the live
recipe or snapshot is absent or different, do not transfer a review to it.

## Retry decision

1. Check the [hold register](../verification/holds.json) **before** dispatching
   a workflow or beginning an investigation. From Platform root run

   ```sh
   python3 -B scripts/verification_hold.py libpng1.6 ubuntu-focal-amd64 9efc2651550b9bd1cc266596a37b762d2a1f5f06
   ```

   A nonzero exit means stop. Exit zero only means there is no recorded hold.
   The recipe handoff and current Platform workflow both check the register.
   Old workflow revisions can predate this check. Never rerun those to get around it.
2. For a new case use one nonpublishing run. Allow **at most one** independent
   confirmation with a stated reason, such as a corrected environment or evidence
   collector. Stop sooner when the evidence already explains the block.
   Record the exact source, target, revision, reason, run IDs and missing proof.
   After a repeated block commit the hold with the evidence in a reviewed PR.
   Registration is manual. A new commit alone is no reason to repeat the work.
3. Reopen only when a reviewer can point to **new applicable evidence** or a
   confirmed infrastructure correction that addresses the recorded gap. Explain
   what changed, preserve previous evidence and review any hold change in a PR.
   A cosmetic commit, an expired artifact, another package build, a vendor advisory
   or an unrelated distro pass is insufficient. Run the existing full matrix with
   `stage_on_success=false` only after review. Keep the release hold until all
   required original and candidate outcomes are independently confirmed.

### Focal decision record

`libpng1.6` on `ubuntu-focal-amd64` at `9efc2651550b9bd1cc266596a37b762d2a1f5f06`
compares `1.6.37-2` with `1.6.37-2+getpatched1`. [Routine CI](https://github.com/getpatched/packaging-libpng1.6/actions/runs/49144057873)
and the installed consumer agreed on binaries, loaded libraries and retrieved
source. All 32 native tests passed. The original met the CVE-2026-22695 and
CVE-2026-22801 expectations. **CVE-2025-65018 remains inconclusive on the original.**
Candidate security checks and the remaining paired security verification never ran.
The missing input is authoritative applicable evidence for the original installed
amd64 outcome, followed by independent candidate results and a complete Platform
pass. Ubuntu Pro access is neither a prerequisite nor an acceptance criterion.
Keep both patches and the follow-up. The [retired weekly diagnostic](https://github.com/getpatched/actions/pull/31)
used an older fixed revision. Upstream monitoring and mandatory checks remain.

### Public comparison without a subscription

The [reference manifest](../evidence/vendor-references/libpng-focal/references.json)
pins the four source descriptors, download URLs, SHA-256 digests and advisory scope.

| Distribution | CVE-2025-65018 | CVE-2026-22695 and CVE-2026-22801 |
| --- | --- | --- |
| Ubuntu Jammy | [1.6.37-3ubuntu0.1](https://ubuntu.com/security/notices/USN-7924-1) | [1.6.37-3ubuntu0.3](https://ubuntu.com/security/notices/USN-7963-1) |
| Debian Bullseye | [1.6.37-3+deb11u1](https://lists.debian.org/debian-lts-announce/2025/12/msg00007.html) | [1.6.37-3+deb11u2](https://lists.debian.org/debian-lts-announce/2026/02/msg00020.html) |

With the pinned packaging checkout in `../packaging-libpng1.6` run

```sh
python3 -B scripts/vendor_reference.py ../packaging-libpng1.6/targets/ubuntu/focal-amd64.json \
  evidence/vendor-references/libpng-focal --source libpng1.6 \
  --cve CVE-2025-65018 --cve CVE-2026-22695 --cve CVE-2026-22801
```

All four list the same upstream tarball (1,508,805 bytes, SHA-256
`ca74a0dace179a8422187671aee97dd3892b53e168627145271cad5b5ac81307`).
The tool checks pinned descriptor bytes, source, version and complete upstream
archive set. It does not authenticate OpenPGP signatures, establish distro patch
equivalence or test Focal binaries. Advisory mappings require human review.
The result includes `securityVerdict: null`.

To record vendor corroboration, first merge an independently reviewed comparison
of all fixes and follow-ups, distribution differences and applicability. Link that
PR in `review` in a JSON file beside the reference manifest. Include `source`,
`target`, `commit`, ordered `patches` digests, `referencesSha256` and a `crosswalk`
mapping every checked CVE to its evidence and rationale. Set `vendorReview` on
the review pin to that filename. The generator checks structure and binding.
Reviewers must verify the decision and linked PR. No such decision exists for Focal.

## Refreshing the reviewed snapshot

1. Check the Platform run title, repository, attempt, workflow revision,
   verification-only inputs and conclusion against GitHub. Pin one current record
   per reviewed target in [reviews.json](../verification/reviews.json) using the
   workflow artifact ID and service-provided SHA-256. Retain the original evidence
   according to existing retention policy. For partial builds include the paired
   comparison report and, if available, the public reference directory.
   Pin the exact Platform revision, attempt, policy and runner digests as
   [described here](independent-verification.md#recording-and-reproducing-a-decision).
2. Download ZIPs to a disposable directory. For each pin use
   `gh api "repos/getpatched/platform/actions/artifacts/$artifact/zip" > "$archive_dir/$run.zip"`.
   Check the artifact belongs to the named run. If expired, use a retained copy
   matching the digest. Never manufacture a pass or rerun a held target to refresh
   a download.
3. Run `python3 -B scripts/verification_status.py --archives "$archive_dir"`.
   If some archives have expired, add `--reuse-from /path/to/clean-base`
   pointing to a separate clean checkout of the last reviewed Platform commit.
   Verify that checkout against the trusted merged revision before reuse.
   Missing ZIPs can only carry forward existing rows with identical review pins,
   unchanged required CVE coverage and unchanged supporting comparison files.
   This preserves an existing review without claiming a fresh verification.
   A new or changed review needs its archive. A present ZIP must match its digest.
   Review the [independent execution records](../evidence/independent-verification.json),
   [snapshot](../site/verification-status.json), identity,
   evidence hashes and catalogue changes. The generator reads archives without
   extracting or executing them. Ordinary CI checks the committed snapshot offline.
4. Run `python3 -B -m unittest verification.test_verification_status verification.test_independent_evidence`
   and `node --test verification/test_recipe_directory.mjs`. Update STATUS and
   EVIDENCE, obtain fresh independent review and wait for CI. Site changes deploy
   on merge. Check the public summary, held row and dated index links. Clean up
   only disposable copies. Preserve required evidence.
