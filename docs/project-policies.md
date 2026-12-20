# Project policies

This document describes how to contribute to GetPatched, report security issues, handle archive signing keys, and understand the project's support scope. Package-specific licence notices remain authoritative for each source and binary package.

## Contributing

Use the public repositories under [`getpatched`](https://github.com/getpatched). For platform changes, open a pull request against `getpatched/platform`; package changes belong in the corresponding packaging repository. Keep changes focused and include tests or a clear reason tests do not apply. Never put credentials, private signing material, sponsor binaries, or production data in source, commits, CI artifacts, or logs.

Package contributions must preserve upstream and distribution copyright/licence notices, document patches with DEP-3 headers, and include provenance and regression evidence. Do not claim a vulnerability is fixed based only on a version string or an empty scanner result. Releases require maintainer review and the protected verification and signing workflows.

## Security reporting

Please report suspected vulnerabilities privately through GitHub's **Report a vulnerability** feature on the affected `getpatched` repository. As of 28 October 2026, this feature is enabled on `getpatched/platform`, `getpatched/packaging-libxml2`, and `getpatched/packaging-libarchive`; settings are per repository and should be rechecked before use. A separate private contact route has not been published. If private reporting is unavailable on a repository, do not post vulnerability details in a public issue; the maintainers must publish a verified private contact route before inviting confidential reports through another channel. Include the affected repository/package and version, impact, reproduction steps, and any proposed fix. Do not include secrets or real sponsor credentials in a report.

The maintainers will acknowledge reports as capacity permits, coordinate a fix and disclosure timeline with the reporter, and publish a public advisory after a fix or coordinated disclosure decision. GetPatched is a small maintenance project and does not promise a response-time SLA. Reports about upstream packages should also be sent to the relevant upstream security team when appropriate.

## Archive signing keys

The APT archive signing key is separate from package build and publication credentials. Keep its private material only in the protected signing environment; never store it in GitHub source, build artifacts, R2, runner caches, or logs. Signing workflows must accept only bounded, hash-verified metadata and must not parse or build package sources while the private key is available.

The two-year RSA-4096 archive key is held in the protected `getpatched-signing` environment. Its public key and primary fingerprint are published at [`/keys/getpatched-archive-key.asc`](https://getpatched.dev/keys/getpatched-archive-key.asc) and [`/keys/getpatched-archive-key-fingerprint.txt`](https://getpatched.dev/keys/getpatched-archive-key-fingerprint.txt); verify the fingerprint over an independent channel before trusting it. The public Focal amd64 snapshot is signed and active; the 11 December live check matched fingerprint `B991ED931616E1DDA7CFA9CBA319D07C93A4EDCD` to the independently pinned value and verified the signed indexes. No key-rotation drill is claimed. If compromise is suspected, stop signing and publication, revoke or replace the key, publish the revocation/new key instructions, and document affected metadata.

## Support scope

Verification and publication status are package- and target-specific; do not infer support for every target from the live Focal amd64 channel. Consult the current [catalogue](../site/catalogue.json), [status](../STATUS.md), and [evidence](../EVIDENCE.md) before making a support claim. Ubuntu 20.04 is outside standard support. Ubuntu Pro/ESM and upgrades from GetPatched packages to Canonical ESM packages remain outside this pilot unless the package target explicitly documents otherwise. Package recipes and platform policy are target-scoped by distribution, release, and architecture. A target is not supported or publishable until its exact pinned source, builder, scans, regressions, APT client path, and repository Worker/snapshot routing have passed and platform policy explicitly enables its repository.

Current build and install checks run inside Linux containers for the target distribution and architecture. Containers use the runner's host kernel. Consult the recipe target and its CI evidence for the tested userspace. A kernel version or configuration needs its own test evidence before GetPatched can claim compatibility with it.

Each release is supported only to the extent documented by its package metadata, source, regression evidence, and publication status. Selected package targets may be sponsor-first for seven days; every active individual GitHub Sponsors tier qualifies, with no tier allowlist or minimum amount. A one-time sponsorship qualifies only while GitHub reports it active. Access ends when GitHub reports the sponsorship inactive. A signed end-of-billing-cycle cancellation webhook immediately invalidates cached early-channel entitlements; active-only reconciliation also runs every 15 minutes, and expired sponsor snapshots fail closed. Organization sponsorships are not yet mapped to an authorized GitHub user and therefore do not grant access; membership alone never grants access. A package shown as a candidate or development build is not a production security fix or support commitment.

## Licensing

After a separately approved transition, [channel terms](../LICENSES/GETPATCHED-CHANNEL-1.md) restrict official binary downloads to active individual GitHub sponsors at any tier for 168 hours from verified sponsor availability. Credentials are personal and access ends with eligibility. Software licenses govern use and redistribution from first delivery. Source, recipes and notices stay public. GetPatched-authored contributions remain MIT licensed. Preserve third-party rights and notices. Historical version 1.2 records retain their original terms.

The Worker keeps the current version 1.2 flow by default. Before switching or rolling back, reconcile all prepared releases and finish outstanding early windows. Inventory legacy records without a stored policy digest. Hold those for individual reconciliation against original evidence before migration. Never infer their policy from a newer release.

Migrate catalogue validation for historical rows, review every target, test the catalogue and account page, and arrange credential replacement with sponsors. Enable only in a coordinated rollout by matching `SPONSOR_CHANNEL_SHA256` to the approved channel terms digest. Before activation, a separately approved transition can set `SPONSOR_TRANSITION_SHA256` to the same digest. This offers an optional second checkbox when creating a replacement. Install it and verify access before revoking the old device. Only explicit dual acceptance preserves the same credential across both modes, with the original 90-day lifetime and sponsor checks. Credentials that only accepted the old terms need replacement at activation. Remove the transition setting before switching. Changing the setting back requires restoring the corresponding catalogue and credentials. Do not rewrite historical release records.

### Per-file licence metadata

Declare third-party files, including patches derived from upstream code, in
`licensing.fileLicenses` in `package-manifest.json`. Use the actual recipe
`path`, such as `patches/example.patch`. Each entry must use exactly one
of these fields.

- Use `spdx` for a single identifier from the manifest schema's allowlist.
- Use `spdxExpression` for combinations such as `(MIT OR ISC) AND BSD-2-Clause`.
  The recipe validator accepts allowlisted identifiers, uppercase `AND` and
  `OR` with one space on each side, and balanced parentheses with no spaces
  just inside them. Limits are 256 characters, 64 tokens and eight levels of
  nesting. The validator rejects `+`, `WITH` and `LicenseRef-`.

An entry can include a `licenseFile` and a non-empty `notices` list. Each
notice requires a `licenseFile` path and a nonblank `scope` describing the
part it covers. Only the entry's own `licenseFile` can be `null` for
compatibility. Paths must resolve to files inside the recipe. Declare each
resolved path once and each notice file and scope pair once per entry.

The schema checks structure. The recipe validator also checks expression
grammar and file presence. Maintainers still review the applicable licences.
Verify new identifiers against the [SPDX list](https://spdx.org/licenses/)
and update both `schemas/package-manifest.schema.json` and
`SUPPORTED_FILE_LICENSE_IDS` in `scripts/package_recipe.py`.
