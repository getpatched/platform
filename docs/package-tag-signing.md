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

## Operator steps

1. Dispatch [Sign package tag](https://github.com/getpatched/platform/actions/workflows/package-tag.yml)
   on protected main as `marktopper`. Start with `self-test`. Review the
   job and approve only the expected environment and commit. The job
   signs random test data, verifies the fingerprint, deletes its temporary
   keyring and produces no artifact. Confirm the job actually ran and passed.
2. For an authorized release check STATUS.md, candidate-specific holds,
   vendor ordering, immutable releases, repository protections, signer,
   Worker access and the exact package request. Select `tag`. Supply the
   full Package CI push URL ending in `/attempts/N`, target ID and tested
   40-character recipe SHA. Review these against the request before
   approving the environment. Only approve the exact protected workflow.
   Debian TIFF remains excluded pending the documented reconciliation.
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
4. Follow [release on merge](release-on-merge.md). The operator must still
   approve the exact tag object in the separate index-build environment and
   review the final promotion PR. Signing neither publishes a package nor
   enables staging. APT metadata signing remains unchanged.

Use a new dispatch after a failure, following an inspection for existing
tags, releases and promotions. Do not retry expired or held evidence.
