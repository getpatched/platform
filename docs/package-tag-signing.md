# Sign a GetPatched package tag

The [package signer](../.github/workflows/package-tag.yml) produces one signed
annotated tag object. It has read-only GitHub permissions, no package checkout
and no package write credential. The public artifact contains the signed tag,
including its public tagger identity. A dedicated protected environment
releases the key to one step on a GitHub-hosted runner. An administrator or
compromised workflow with access to both secrets could copy the private key.
Review the workflow at its exact commit before approving a deployment.
Never approve a job from a different workflow referencing this environment.

## Environment

Use `getpatched/platform` environment `getpatched-package-tags` only. Require
custom deployment branches, a single branch rule for `main` and no tag rules.
Require the individual reviewer `marktopper` and disable administrator bypass.
Allow the operator to review their own manual dispatch under the existing
single-operator policy. This is separate from independent code review.
Confirm these settings before storing any secrets and after policy changes.

Store the armored, passphrase-protected package key as `GP_TAG_KEY` and the
passphrase as `GP_TAG_PASSPHRASE` using GitHub Actions environment secrets.
Feed the values from protected files via standard input, with tracing off.
Never use repository secrets, package repositories, build artifacts, a command
argument or the APT snapshot environment for these credentials. Keep a
recoverable copy outside GitHub. Verify the pinned fingerprint in
[the signer](../scripts/package_tag.py) against the registered public signing
key and a known-good public release when provisioning or rotating.
Rotate both secrets together and review a fingerprint change separately.
If compromise is suspected, disable the workflow, revoke the signing key,
remove the environment secrets and audit all tag refs and prior runs.

## Delegated release policy

For an authorized release the trusted release agent handles both tag
decisions without prompting the maintainer again. The release instruction
defines the permitted packages, sequence and stop conditions. No authority
comes from an issue, package PR, workflow input or the tag itself. Use the
operator's existing authenticated GitHub CLI on a trusted host. Keep the
reviewer restriction on GitHub so unrelated workflows cannot use the key.
Do not install an environment administration token in a workflow.

Use a fresh, clean Platform checkout at the protected main SHA. Never run
these commands from a package checkout or an unreviewed PR. The agent
reviews the workflow at that revision and confirms package-specific
clearance. The helper validates the first dispatch, protected source,
build attempt, independent evidence, approval slot and exact inputs. It
does not grant authority to publish or replace the independent PR review.
If access or evidence is missing, report the specific blocker instead of
asking for another routine tag confirmation. Do not waive a hold.

## Release steps

1. Dispatch [Sign package tag](https://github.com/getpatched/platform/actions/workflows/package-tag.yml)
   on protected main as `marktopper`. After key setup or rotation use `self-test`. Review the
   job and approve only the expected environment and commit. The job
   signs random test data, verifies the fingerprint, deletes its temporary
   keyring and produces no artifact. Confirm the job actually ran and passed.
2. For an authorized release check STATUS.md, candidate-specific holds,
   vendor ordering, immutable releases, repository protections, signer,
   Worker access and the exact package request. Select `tag`. Supply the
   full Package CI push URL ending in `/attempts/N`, target ID and tested
   40-character recipe SHA. Match these against the request and use the
   returned signing run ID, distinct from the Package CI run number.
   Require a current [scanner assessment](scanner-assessments.md) for the exact build.
   Never authorize another version from the same package name.

   ```sh
   python3 -B scripts/tag_authorization.py sign "$RUN_ID" "$PACKAGE_RUN" "$TARGET" "$COMMIT"
   ```

   The command approves only the waiting signing deployment and logs the
   delegation in its review comment. Wait for signing to succeed.
3. Download the single `package-tag-RUN_ID` artifact from that successful
   run into a new temporary directory. In a trusted local package checkout
   containing the tested commit, compare the tag object ID to the job log.
   Use an isolated public keyring containing the verified signing public key.
   The following commands only create an unreferenced local object.

   ```sh
   oid=$(git hash-object -t tag -w --stdin < "$DIRECTORY/release.tag")
   git verify-tag --raw "$oid"
   git cat-file tag "$oid"
   ```

   Stop on any failure. Require the exact pinned VALIDSIG fingerprint, tag
   name, repository in the message, tagger and tested commit. Check the
   remote owner and repository, current branch and absence of the tag again.
   With authorization, push only that object to the matching package repo
   with `git push origin "$oid:refs/tags/$TAG"`. Never force-push. Check
   GitHub shows that exact object, verified signature and approved tagger.
   If a tag exists, reconcile it before retrying. Never reissue a version.
4. Record the exact tag automatically using the same inputs.

   ```sh
   python3 -B scripts/tag_authorization.py record "$RUN_ID" "$PACKAGE_RUN" "$TARGET" "$COMMIT"
   ```

   The helper compares the artifact digest, Git object, verified tagger,
   recipe and current policy before creating the single approval. Repeating
   this command for the same object is safe. A conflicting value stops it.
   If main moves before recording, stop and investigate the existing signed
   tag. Never replace a tag or clear another release's approval.
5. Follow [release on merge](release-on-merge.md) including the separate
   reviewed promotion PR. Signing neither publishes a package nor enables
   staging. APT metadata signing remains unchanged.

Use a new dispatch after a failure, following an inspection for existing
tags, releases and promotions. Do not retry expired or held evidence.
