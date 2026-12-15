# GetPatched platform

[Request a package or a public CVE fix](https://getpatched.dev/requests#new) · [Browse requests and vote](https://getpatched.dev/requests) · [Roadmap](https://getpatched.dev/roadmap) · [Private vulnerability reports](https://github.com/getpatched/platform/security/advisories/new)

Public source and reproducible packaging, with a signed APT archive for selected maintained packages.

The public signed APT repository serves libarchive, libgit2, and Poppler on Ubuntu Focal amd64 and libgit2 on Ubuntu Jammy amd64. Focal libxml2 uses a seven-day sponsor window. Public binaries are hosted on immutable GitHub Releases. Private staging uses Cloudflare R2. [Install public packages and retrieve source](docs/public-apt.md) · [Live APT verification](EVIDENCE.md#sponsor-release-queue--11-december-2026)

This is an implementation in progress. No package is claimed fixed or supported until its release evidence is published.

The current verification record and open acceptance gates are indexed in [`EVIDENCE.md`](EVIDENCE.md); see [`STATUS.md`](STATUS.md) for the latest checkpoint.

## Maintainer handbook

Start with [daily maintenance](docs/maintenance.md) for existing packages.
The [daily run](https://github.com/getpatched/platform/actions/workflows/package-maintenance.yml)
tracks upstream and distribution changes, public advisory records and current
Package CI. It updates [maintenance issues](https://github.com/getpatched/platform/issues?q=is%3Aissue+%22Maintenance%22+in%3Atitle)
without changing packages or release decisions.

Use the [community issue goal](https://github.com/getpatched/requests/blob/main/GOAL.md) and [release on merge guide](docs/release-on-merge.md). Only the final approved Platform promotion PR starts release automation. Candidate merges supply evidence.

Start with the [GetPatched handbook](https://github.com/getpatched/docs) to [validate a recipe](https://github.com/getpatched/docs/blob/main/guides/setup.md), [add a package](https://github.com/getpatched/docs/blob/main/guides/packages.md), [backport a patch](https://github.com/getpatched/docs/blob/main/guides/patches.md) or [run package tests](https://github.com/getpatched/docs/blob/main/guides/testing.md). The [release guide](https://github.com/getpatched/docs/blob/main/guides/releases.md) explains how to request independent verification and which approvals a release needs.

## Source preflight

`python3 scripts/inspect-ubuntu.py` records the currently published focal source-package metadata from Launchpad, descriptor hashes, and archive checksums/sizes from the source descriptors. It downloads small descriptors, uses no credentials, and does not mutate the archive. Descriptor signatures are not verified by this helper; archive bytes must be verified against the recorded hashes when imported. Its JSON output is suitable for saving as preflight evidence.

## Candidate baseline scans

On a disposable Linux Docker host, run `python3 scripts/run-baseline.py --package libxml2 --output evidence/baseline-libxml2` (or `libarchive`). The helper installs the exact current public candidate, fails if the archive candidate changes, and retains the unfiltered Trivy report, identified packages, database hashes and reusable `scanner-db/` snapshot. It creates and removes its own baseline image and temporary scan directory. Base/scanner images remain available to the disposable runner until that runner is destroyed.

Reuse the snapshot with `--database-snapshot PATH/TO/scanner-db` and a fresh output directory; this disables database updates. Before/after remediation comparisons must use the same snapshot and scanner, and preserve their raw reports. The manual `Candidate baseline scans` workflow stores JSON and database snapshots as separate immutable run artifacts for 30 days; retain the matching snapshot with final release evidence before that expiry. These artifacts contain public baseline reports and public vulnerability databases, never GetPatched binary builds.

The raw baseline scan may not identify the target CVE in Trivy; it still preserves the full vendor report and package inventory. Do not read an empty Trivy target list as evidence of a fix. Trivy's OS-package scanner follows distribution advisory sources and does not provide a custom feed for GetPatched's backported dpkg packages, so the platform also publishes a versioned OSV-format feed at `advisories/getpatched-osv.json` and a public scanner: `python3 scripts/getpatched-scan.py --status-file /var/lib/dpkg/status --release focal --architecture amd64`. It reads installed dpkg records, uses Debian version ordering, reports findings with exit status 1, reports a clean target scan with 0, and rejects malformed or policy-mismatched feeds with 2. Its report includes the feed, package-policy and status-file hashes. The package verification workflow runs this scanner against the actual baseline and patched container status databases, binds reports to the image IDs, requires every target CVE on the baseline and none on the patched package, and retains both scan reports. Raw Trivy JSON remains separately untouched. Ubuntu's OSV assessment is also retained; GetPatched's finding status reflects the exact installed backport and regression evidence, not a change to Canonical's advisory data.

## Development package verification

GetPatched can verify installed original and candidate packages independently of vendor-private test results. Read the [independent verification standard](docs/independent-verification.md) and run `python3 -B scripts/verification_status.py --check` for the reviewed decisions and outstanding holds.

Before retrying a failed target, [check the hold and read the stop rule](docs/verification-status.md). Build validation and vendor comparisons preserve useful work without granting a security pass or binary access.

First prepare the [pinned evidence-tooling checkout](docs/operations-runbook.md#release-test-evidence-and-cancellation). Clone the public recipe repository `getpatched/packaging-libxml2` or `getpatched/packaging-libarchive` and check out its `getpatched/focal` branch. Schema-version-3 `package-manifest.json` points to one file per target, such as `targets/ubuntu/focal-amd64.json`; `patches/metadata.json` binds each patch to an explicit target and exact source version or Debian-version range, with CVEs only on security patches. The target's supported-source-version allowlist and build evidence remain mandatory even when a patch has a range. The builder downloads the pinned Ubuntu source package, checks each file, extracts it in the pinned focal build container, then applies selected recipe patches while preserving Ubuntu's original Debian packaging. The pre-recipe full-source snapshot remains on each package repository's `legacy` branch. With a clean, committed recipe checkout and a disposable Linux Docker host, run `python3 scripts/build-package.py --source /path/to/packaging-checkout --target ubuntu-focal-amd64 --output build/output`.

The current recipes support one exact Focal source version each. The target file records the base, output version, and release serial; a same-base rebuild advances `+getpatched1` to `+getpatched2`, while every additional distribution source version or architecture needs its own target pin and passing applicability/regression evidence. A version range by itself is never treated as proof that a patch applies.

Every active individual GitHub Sponsors tier qualifies for sponsor-first targets; there is no tier allowlist or minimum amount. Organization sponsorships are not yet supported because the service cannot securely map one to a specific GitHub user; organization membership alone never grants access. A one-time sponsorship qualifies only while GitHub reports it active. Official early binaries may be used privately and commercially, but GetPatched does not permit redistribution of its official early-channel binaries until public promotion; upstream and distribution license rights remain intact. Access ends when GitHub reports the sponsorship inactive; copies already downloaded cannot be recalled. GetPatched-authored code, schemas, recipes, patches, tests, and documentation are MIT-licensed from day one. On public promotion, GetPatched-authored contributions in the official binaries are MIT; upstream and distribution licenses and notices continue to apply. See each package's versioned `LICENSES/GETPATCHED-EARLY-ACCESS-1.2.md`.

The build dependencies come from the official Ubuntu archive snapshot recorded in `packages.json`. The base and trust-bundle images are pinned by digest. The helper records the resulting builder image ID, installed toolchain and Debian `.buildinfo`; native package compilation/testing runs with networking disabled. It requires a reproduced installed-baseline regression before building, then installs its own outputs for patched regressions, consumer checks and Debian version comparisons. It assembles the actual `.deb`, `.dsc` and source tarballs into a temporary focal archive, signs it with the reusable APT metadata signer and an ephemeral test key, then asks a clean pinned focal client to verify `InRelease`/`Release.gpg`, install the exact binary packages, and fetch the source package through `deb-src`. The archive and key are discarded; no test binary is published.

The manual `Package build and installed regressions` workflow performs paired GetPatched, Trivy and Canonical OSV scans plus the signed APT client smoke test. Its JSON artifacts include before/after GetPatched scan reports and their feed/status hashes, both unmodified Trivy reports, exact OSV requests/responses, scan identity/database sidecars, the advisory comparison and temporary signed-repository smoke summary. Candidate binaries stay out of public workflow artifacts. The workflow defaults to verification only. The release reconciler sets `stage_on_success` after the approved Platform promotion merges. Manual staging requires the same merged proof. A successful opted-in verification can trigger `Private binary staging`: the protected workflow rebuilds the exact source commit, compares candidate hashes, then submits the verified binaries and public source to the Worker for private R2 staging. That path is disabled until its repository variable, Worker endpoint/bucket, OIDC trust and protected environment secrets are configured. Development backports are not releases: production signing, storage, access and promotion gates must still pass.

### Installed consumer evidence

For enrolled package targets, the package verification workflow also runs the
[shared package CI](https://github.com/getpatched/actions) on the same recipe
commit. Focal amd64 libpng is the first target. The workflow pins the tooling
in [installed_runtime.py](scripts/installed_runtime.py) and checks the package
selection, source files and patches against Platform policy. The recipe handoff
requires the same tooling revision for those targets.

The `installed-runtime-*` artifact records two independent clean installations.
It contains the ordinary consumer results, loaded library and package hashes,
build inputs, native test counts, signed test APT reports and paired scan inventories.
Use the shared tooling's `scripts/runtime_proof.py` with the recorded checkouts
and regenerated recipe policy to recheck the archive. Verify its GitHub digest first.

This separate build can report both versions even if the original security
baseline blocks the release build. Its evidence cannot satisfy an installed
security regression or authorize staging. After a successful Platform build,
the workflow requires the same source commit, target, policy and exact binary
names, versions, architectures and SHA-256 values in both builds.

## Static website generation

The public Worker deployment builds the homepage, package directory, package pages, CVE and patch HTML, robots.txt and sitemap.xml with `node scripts/static-site.mjs` in a disposable checkout. The command replaces the homepage template in that checkout. Never commit generated output. Use `node scripts/static-site.mjs --check-live` for a read-only comparison. GitHub Actions checks hourly at minute 17 UTC and runs the protected deployment only for a changed snapshot. A failed scheduled fetch leaves the previous site online. Pushes and manual repairs use --candidate with the live directory for matching policy or checked-out recipes during a policy transition or outage. If the old feeds fail, these builds keep the live homepage loader until the next successful scheduled refresh. Check the deployment workflow if the snapshot lags. GitHub schedules can be delayed.

The homepage counts and three newest builds are a snapshot. Check /releases for live availability. Themed media, JSON and badges still use the Worker. Recipe-only entries carry no release or verification claim. The recipe directory refresh runs separately every four hours and after signed APT publication, so recipe-only changes may take nearly five hours to appear. These jobs do not authorize package publication.

## Public catalogue preview

`site/` contains the homepage, the searchable [patch and release catalogue](https://getpatched.dev/releases) and [Our method](https://getpatched.dev/method). Preview the static files with `python3 -m http.server 8765 --bind 127.0.0.1 --directory site`, then open `http://127.0.0.1:8765/`, `http://127.0.0.1:8765/releases.html` and `http://127.0.0.1:8765/method.html`. The static server lacks the Worker's extensionless routes and release feed, so it displays the unavailable state and the bundled catalogue.

The Worker serves `/api/public-releases` from the same public evidence as the media pages. It matches active public snapshots to signed index observations and orders builds by recorded public publication time in UTC. The homepage shows the three most recent public builds. On both pages, Releases counts the union of Sponsor releases and Public releases by source, target and version. A build moves from sponsor-only to public once public evidence arrives and can never count in both channels. The combined count is unavailable if either feed fails. CVE and distribution totals describe public releases only. Only versions matching current policy contribute to the distinct CVE count. Other revisions link to their own release details and carry `cves: null`. If inventory is incomplete, the page withholds totals. The catalogue combines publications and matching policy records by source, target and version. Public builds appear first. Sponsor early access requires an exact, unexpired early record from `/api/community-evidence`. Policy alone never establishes availability. Development includes baselines and unreleased candidates. Historical covers retired targets and other patch revisions. Expand Details for verification, package policy, signed index observations and source links. Old `#process` and `#about` bookmarks open `/method`. These views do not authorize releases.

The terminal and self-hosted DM Sans and DM Mono fonts come from [GetPatched art](https://github.com/getpatched/art/tree/694f23ea84553e87f0595c2e1003a2ace84d17a7/assets). The terminal is encoded as WebP with `cwebp -q 92 -m 6 -metadata none terminal.png -o site/terminal.webp`. Font licenses accompany the files.

The public catalogue and source links are available at [getpatched.dev](https://getpatched.dev). The production workflow deploys automatically after verified pushes to `main`. See the operations runbook for deployment and package-release requirements.

`scripts/generate-apt-index.py` can sign a freshly generated immutable snapshot when passed an isolated `GNUPGHOME` and its full signing fingerprint. It emits and verifies both `InRelease` and `Release.gpg`, exports the public key beside the repository, and refuses unsafe key fingerprints or missing keys. Keep the long-lived private signing key in the protected `getpatched-signing` environment; never send it through the release Worker or store it in R2. The public key and primary fingerprint are published at [`/keys/getpatched-archive-key.asc`](https://getpatched.dev/keys/getpatched-archive-key.asc) and [`/keys/getpatched-archive-key-fingerprint.txt`](https://getpatched.dev/keys/getpatched-archive-key-fingerprint.txt); verify the fingerprint over an independent channel before trusting it. A protected two-job workflow builds unsigned indexes in a no-key job, then signs and publishes hash-checked metadata in a separate job using the builder's exact snapshot IDs. Wrangler declares custom domains for `getpatched.dev`, `repo.getpatched.dev`, and `early.getpatched.dev`; the Worker and static site are deployed. The public Focal and Jammy snapshots are signed. [Production verification](EVIDENCE.md)

## Release state worker (integration in progress)

`worker/` contains the current R2-backed release-state adapter and Cloudflare Cron Triggers for sponsor reconciliation every 15 minutes and release reconciliation every minute. It uses conditional R2 writes for compare-and-swap state updates, checks a successful package-verification Actions run, binds that run to the exact signed tag and source commit on the configured package branch, uploads staged immediate-public assets to draft GitHub Releases, reads them back to check SHA-256, and publishes only when GitHub immutable releases are enabled. The reconciler audits already-published release bytes against the recorded hashes. Configure the private R2 binding and two Cloudflare Worker secrets before enabling package release operations: `GITHUB_ACTIONS_TOKEN` needs Actions read access only on `getpatched/platform`; `GITHUB_RELEASE_TOKEN` needs Contents read/write and Administration read on the packaging repositories authorized for production releases. See the [credential scope instructions](docs/operations-runbook.md#deployment-gates) when adding a repository. The release adapter uses the configured release credentials directly. The sponsor integration uses short-lived GitHub App installation tokens when configured. `GITHUB_TOKEN` is a temporary compatibility fallback; remove it after both purpose-specific secrets are configured. Keep optional `RELEASE_ADMIN_TOKEN` unset for routine operations. Do not put token values in this repository or a public workflow log.

The Worker has an authenticated, bounded R2 staging upload endpoint that accepts only manifest-listed assets, derives create-only keys, streams bytes to R2 with SHA-256 validation, and supports integrity-checked retries. It also implements signed sponsorship-cancellation webhook intake, scheduled GitHub Sponsors reconciliation for every active individual sponsor across all tiers (including one-time sponsorships only while GitHub reports them active), GitHub OAuth with state and PKCE, hashed seven-day sessions, revocable per-device APT credentials, sponsor-only asset serving, and an admin-gated transition that starts the exact 168-hour clock after every private asset passes R2 checksum/metadata readback. Organization sponsorships are not yet mapped to a user and therefore do not grant access. The Worker serves the public catalogue and `/account` portal through a static-assets binding. The first live sponsor window and its scheduled public eligibility deadline are recorded in [the release evidence](evidence/production-apt-libxml2-sponsor-window-20261207.json).

See [`docs/operations-cost.md`](docs/operations-cost.md) for the current usage-based hosting estimate and pricing references. It is a planning model, not approval to enable paid Cloudflare Workers service.

See [`docs/project-policies.md`](docs/project-policies.md) for contribution guidance, private security reporting, archive signing-key handling, support scope, and the current licensing position. See [`docs/operations-runbook.md`](docs/operations-runbook.md) for build, deployment, release, rollback, and recovery procedures.
