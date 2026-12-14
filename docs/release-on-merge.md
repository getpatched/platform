# Release one verified target by merging a PR

The final decision is a **single-file Platform PR**. A recipe merge supplies
the protected push required for verification. A package request supplies the
exact inputs. Neither authorizes publication alone. Never add a promotion to
an implementation, enrollment, evidence or documentation PR.

For new community work, start with the [issue goal](https://github.com/getpatched/requests/blob/main/GOAL.md).
Read [independent verification](independent-verification.md) and run
`python3 -B scripts/verification_status.py --check`. Check the exact revision
with `python3 -B scripts/verification_hold.py SOURCE TARGET COMMIT`.
Use public source, public upstream fixes and distribution evidence. Never
wait for Ubuntu Pro or private vendor QA. If mandatory evidence is missing,
[record the hold and reopening condition](verification-status.md#retry-decision).
Finish unrelated targets. No release PR for that revision.

## Prepare before the final merge

1. Review and test the recipe and package-specific hooks. Merge candidate work
   through protected CI. Use a successful push on the configured source
   branch, [request verification only](package-requests.md#request-a-verification)
   and independently review all installed outcomes for the exact build.
   Land reviewed pins, evidence, [scanner reconciliation and signed OpenVEX](scanner-assessments.md),
   status and policy first. Check the deployed document before requesting a tag. The exact commit,
   version and target must have a security-verified record backed by the
   successful run, reviewed attempt and unexpired artifact digest. Check
   `STATUS.md` and `EVIDENCE.md` for separate deployment and sponsor holds.
2. Check the intended channel, version ordering, immutable releases, tag
   protection, approved signer, Worker enrollment, environment access and
   [dispatch credential](package-requests.md#check-dispatch-access-after-rotation).
   Check for prior registrations and immutable releases. Preflight and PR
   validation also reject an existing public binary or source release for
   this version. Never reissue a version.
   Obtain release-specific authorization. Follow the [tag and request procedure](package-requests.md#request-a-release).
   The [delegated release agent](package-tag-signing.md#delegated-release-policy)
   records one exact verified tag without further maintainer confirmation. Keep that approval
   in place through staging. A release request now waits for its Platform PR.
3. From an up-to-date clean Platform checkout, set `SOURCE`, `TARGET` and
   `COMMIT` to the reviewed source name, target ID and full tested recipe SHA.
   Run the read-only preflight on protected main.

```sh
gh workflow run prepare-release.yml --repo getpatched/platform --ref main \
  -f source="$SOURCE" -f target="$TARGET" -f commit="$COMMIT"
```

4. Inspect the [successful run](https://github.com/getpatched/platform/actions/workflows/prepare-release.yml),
   including the public vendor report for every selected binary. Set `RUN`
   to its ID and `DIGEST` to the 64 hex digits in the `release-ready-` artifact
   name. This is the SHA-256 of the JSON file, distinct from the artifact ZIP
   digest. Use a fresh branch at that exact Platform base.

```sh
gh run download "$RUN" --repo getpatched/platform --name "release-ready-$DIGEST" --dir .
file="promotions/$SOURCE/$TARGET/$COMMIT.json"
printf '%s  %s\n' "$DIGEST" "$file" | shasum -a 256 -c -
git add -- "$file"
git diff --cached
```

5. Commit only that new file. Open a PR targeting Platform main. Include the
   issue, source and verification runs, review evidence, access policy, tag
   object, preflight and file digest. Require fresh independent review of the
   exact diff, all applicable CI and current release authorization. Tag
   approval alone never authorizes a promotion merge. For preparation-only
   tasks the maintainer must review and confirm the exact head before merge.
   When the maintainer explicitly instructs the agent to carry out publication
   for that target, the agent may perform the release merge within that scope
   without a second personal confirmation. It must inspect the independent
   review, resolve findings and confirm the exact reviewed head SHA.
   GitHub does not enforce the independent review count. Record the review
   outcome and exact SHA in the release log. The required
   `catalogue` check validates the protected preflight, file, base, current
   package request, tag reference, source tip and CI. It has no release
   credentials. A changed base needs a new preflight and review. Never edit
   the file by hand. Squash merge the reviewed head with
   `gh pr merge "$PR" --squash --match-head-commit "$REVIEWED_HEAD"` only
   when ready for real publication.

## What happens after merge

- [Reconciliation](https://github.com/getpatched/platform/actions/workflows/package-requests.yml)
  processes the added record on main. It checks the merged PR, parent,
  Git blob, approval, package CI, verification and policy. Hourly reconciliation
  can recover a missed event. No separate release dispatch is normally needed.
- [Verification](https://github.com/getpatched/platform/actions/workflows/package-verification.yml)
  rechecks the proof and runs the full matrix again. [Private staging](https://github.com/getpatched/platform/actions/workflows/private-staging.yml)
  independently rebuilds, checks identical hashes and installed tests, repeats the
  signed vendor comparison and compares the current proof including the promotion
  digest before registration. A manual staging request requires the same record.
  Clear the single tag approval after processing. After confirming staging has
  completed, retire the package request through a reviewed package PR. Keep
  the Platform promotion permanently. It reserves that source, target and
  version even if a later commit changes the recipe.
- Follow the [snapshot and release procedure](operations-runbook.md).
  The public route publishes eligible immutable assets and signed APT indexes.
  Sponsor-first releases keep the same bytes private for at least 168 hours
  from healthy early availability. Record the actual deadline. Let the existing
  schedulers promote them. Never poll for days or move the clock.
- The [directory workflow](https://github.com/getpatched/platform/actions/workflows/recipe-directory.yml)
  refreshes website data from signed observations. On its four-hour schedule
  or a manual refresh it also runs clean live-vendor clients for promoted versions
  listed in both public indexes. Inspect the install, source retrieval,
  immutable assets and provenance artifacts. The recipe commit and raw
  `packages.json` SHA-256 must match the promotion. A failed client check needs
  investigation and does not roll back a release. Record run URLs, hashes and
  observed channel in a reviewed evidence update. Refresh the [request mapping](https://github.com/getpatched/requests#triage)
  against the actual release run. A green merge alone proves no availability.

### When a public client hits a GitHub rate limit

Check the failed step and the exact message. An anonymous release lookup
can report an explicit GitHub API rate limit with HTTP 403 or 429 after
publication. Confirm that staging and the signed snapshot succeeded.
Respect any retry or reset time for the affected client. Retry just the
failed read-only client job on an available runner. For a directory run
with a successful refresh and only rate-limited clients, use
`gh run rerun RUN_ID --failed -R getpatched/platform`. Check the successful
attempt's client archive for exact installed versions and source retrieval.
Record its digest and attempt number. Do not redispatch signing, staging
or publication. Investigate other 403 responses separately, especially
Worker permission errors. A missing asset or signature mismatch needs
investigation before a retry.

## Preserve the sponsor observation

During an early window, scheduled snapshot runs periodically match the
authenticated healthy inventory to the Worker’s public early observation.
The Worker confirms both timestamps and the 168-hour interval before exposing
the deadline. The retained start is calculated from that deadline. Check
`sponsor-window-<promotion-file-sha256>` for `window.json`. It includes
the observed time, version, commit, deadline and asset hashes only. No
private binaries are uploaded. An absent observation never counts as proof.

Keep the exact file, artifact digest and successful snapshot run URL in the
reviewed release evidence before the artifact expires (90 days or the repository
limit). Store the unchanged JSON at
`evidence/sponsor-windows/<promotion-file-sha256>.json` in a separate reviewed PR.
The public client accepts that record or a digest-checked artifact from the
protected scheduled workflow. It compares immutable release publication time,
all recorded asset hashes, signed public indexes and provenance for the exact
recipe. Missing evidence blocks confirmation. Never reconstruct a lost
observation from the later public release.

## Stop, retry or withdraw

The scheduled and manual directory checks report pending releases separately.
Investigate an alert after two four-hour cycles from merge without the intended
public listing or a confirmed early window, or one cycle after a recorded sponsor
deadline without public indexes. These are monitoring thresholds only. They
neither change the sponsor clock nor authorize retries or publication.

Before removing, disabling or replacing a promoted version, review its final
outcome in a separate evidence PR. Add
`evidence/release-outcomes/<promotion-file-sha256>.json` with these fields.

| Field | Required record |
| --- | --- |
| `promotionSha256` | SHA-256 of the unchanged promotion JSON |
| `decision` | `published` after a successful signed public client check, or `withdrawn` after confirmed operator withdrawal |
| `evidence` | Full Platform Actions run URL for publication, or merged Platform PR URL documenting withdrawal |
| `reason` | Exact observed result and rationale, including any unresolved issue |

Reviewers must inspect the linked evidence and confirm the exact identity.
CI checks the fields and requires the same file on the base before a policy
transition. The record only retires superseded monitoring. It cannot grant
release eligibility, cancel an active job or remove a published version.
An unresolved version stays visible to monitoring even if its policy disappears.

Package CI must be at most 14 days old and all required artifacts unexpired.
If evidence expires before merge, refresh through the normal reviewed path.
Queued, failed and cancelled dispatches count in the history. Check Actions,
staging records, immutable releases and active pointers before recovery. Never
delete a run, edit an existing promotion or retry unchanged security evidence.
For a transient failure use the original run only after checking that its
revision and authorization remain current and no duplicate will result.
If inputs changed after merge, stop and review the next genuine candidate.
A lost trigger can be reconciled on main after checking the exact title in
Actions. A manual dispatch can process other authorized requests too.

To withdraw, cancel active verification and staging immediately and clear the
protected approval. Each workflow may already have captured its value. Inspect
registration and publication separately. Follow the operations runbook for
published records. Do not delete release history or reuse a tag.
