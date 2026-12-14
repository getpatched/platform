# Reviewing a scanner discrepancy

A raw distribution advisory can remain after a private version suffix and a
backport. [Trivy describes its package coverage](https://trivy.dev/docs/latest/scanner/vulnerability/).
A persistent label alone proves neither failure nor success. Keep the unfiltered
reports. Never dismiss a finding just because the baseline had it too.

## Verify the signed assessment

On the [release directory](https://getpatched.dev/releases), open Details and
download OpenVEX and Signature. The signature is a GitHub Sigstore attestation
over the exact files and [index](https://getpatched.dev/vex/index.json). Verify
each file with a current authenticated GitHub CLI. Use its original file name.
For example, the Bookworm TIFF document can be checked with

```sh
curl -fsSLO https://getpatched.dev/vex/49081658157.json
curl -fsSLO https://getpatched.dev/vex/bundle.json
gh attestation verify 49081658157.json --bundle bundle.json \
  --repo getpatched/platform --source-ref refs/heads/main \
  --signer-workflow getpatched/platform/.github/workflows/worker-deploy.yml \
  --deny-self-hosted-runners
```

Compare the exact package, version, architecture, distro and SHA-256 against
the installed package's original .deb. Inspect the selected CVE and evidence.
[OpenVEX](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md) statements
cover only the listed products. Check signed APT availability separately.
A candidate statement does not promise a release. The index records target
matches for shipped binaries, excluding build-only packages. The raw report
remains in the linked workflow archive for its retention period. Retain the
document, index and matching bundle together for offline records. Each distinct
document body has its own content-derived identifier. A corrected statement
therefore has a new identity even at the same run URL. The website
serves the current reviewed set and refreshes the bundle on deployment.
Expired reviews are historical evidence. The site marks them due until
the next deployment omits them from the active set. They never qualify
for fresh signatures or releases. Keep earlier bundles for historical use.

## Create or renew a review

1. Follow [independent verification](independent-verification.md) first. Use
   the exact reviewed run, commit, version, patch hashes and scope. Stop on
   any hold, missing test, unverified revision or inconclusive result. Missing
   vendor-private evidence does not require polling for Ubuntu Pro.
2. On a clean branch, after updating the review pins and independent evidence,
   run the following with the actual verification-only run ID. For renewal use
   a fresh temporary output directory and compare with the retained record.

   ```sh
   python3 -B scripts/verification_status.py --check
   python3 -B scripts/assessment.py observe --run "$RUN" --output verification/assessments
   ```

3. Review the original and candidate evidence, release binaries, installed
   comparisons, scope per CVE, source and vendor metadata. Account for every
   persistent pair, including sibling binaries outside the advisory scope.
   A new runtime finding, unexplained discrepancy, changed scope or missing
   package needs investigation. Keep the decision pending and the release
   blocked. Never expand a fixed statement to make a warning disappear.
   Review both `outsideScope` lists. Record each unchanged residual pair
   outside the selected advisories in `unchangedOutsideScope` only after
   confirming its exact baseline match. This records a pre-existing finding
   outside this patch's scope. It makes no claim that the finding is fixed
   or inapplicable. New pairs block the build even outside the patch scope.
4. Only after reconciliation, set the exact record's decision to
   `reconciled` for explained residual matches or `clear` for none. Write
   the evidence and limitations in `basis`. Set `reviewed` and `reviewBy`
   to ISO calendar dates, at most 90 days apart. Leave observed fields and
   their digest untouched. Renew on substantive changes, before a new
   release, or at expiry. A lapsed artifact needs fresh eligible verification
   before a new release. Preserve previous records in Git.

   ```sh
   python3 -B scripts/assessment.py replay --run "$RUN"
   python3 -B scripts/vex.py --write
   python3 -B scripts/vex.py
   ```

5. Review the generated files, including deleted or superseded documents.
   Move documents outside the active set out of the site in the same PR.
   Require independent review, CI and a successful main deployment before
   [release preflight](release-on-merge.md). A separate job signs the
   documents with GitHub OIDC. It has no package signing or deployment key.
   The deploy job verifies every subject against the exact protected revision.
   Tag preparation, preflight and promotion check the live signatures.
   Preflight replays the pinned evidence. The promotion binds the assessment
   digest. Both the release build and staging rebuild compare the before
   and after Trivy pair inventories for shipped packages, vendor OSV record
   IDs, package-aware findings, scanner and database, package set and hashes.
   Other security, vendor and sponsor gates
   remain in force. No global exclusion or Trivy ignore list is used.

## Daily follow-up

The existing [maintenance workflow](maintenance.md) checks signed inventory,
deployed document bytes, public immutable binary hashes and exact recipe
identity alongside vendor advisories, upstream releases and CI. It flags
reviews within 14 days of expiry. For candidates outside the public index it
also checks the pinned archive digest, identity and expiry with seven days'
warning. A review date never extends artifact retention. Review changes in the normal per-package
issue. While a successor awaits verification, monitoring continues for each
version in the reviewed inventory, including the previous published build.
After a pin changes, the daily job also checks each public release against
the signed index. A public version without coverage appears on the website
with review unavailable and triggers an incomplete maintenance report.
Use archived evidence for that exact version to investigate.
An unavailable signature, stale evidence or unknown result needs an
explicit next check. Never republish to repair an evidence download. This
job does not build packages or perform fresh scans. A pull request preview
validates its proposed files locally before signatures exist. This unsigned
preview cannot write issues. Scheduled and manual runs check the live
signature of every document. A database or report
change is compared when new verification results are reviewed or staged.

## Initial reconciliation on 14 December 2026

The 12 confirmed records have evidence for their exact binaries. Five
retain raw matches for the selected CVEs. The Bookworm TIFF build in
[49081658157](https://github.com/getpatched/platform/actions/runs/49081658157)
covers CVE-2025-61144 only. [Trixie](https://github.com/getpatched/platform/actions/runs/49071861821)
also covers CVE-2026-52490. Both pin the same scanner database. Both
installed comparisons and the package-aware reports pass. The unchanged
raw package/CVE pairs number two and four respectively. Both advisories
concern the tiffcrop tool provided by libtiff-tools. The reviewed mappings
exclude the accompanying libtiff6 runtime. No library fix or fix for
CVE-2025-61143 is claimed. These records supersede the broad Debian TIFF
hold only for their exact evidence.

Jammy libgit2 retains six raw pairs and each Debian Poppler release
retains fourteen. The records limit claims to independently reviewed binary
scope. All eight previously public releases matched their immutable binary
hashes at assessment. Sponsor access requirements and the Focal libpng
hold remain separate.
