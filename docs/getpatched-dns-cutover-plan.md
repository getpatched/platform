# GetPatched Cloudflare and DNS setup

Status updated on 11 December 2026. `getpatched.dev` is delegated to Cloudflare in the Diderichsen account; the nameserver cutover is complete and must not be repeated. The production Worker serves a signed Focal amd64 APT snapshot. A read-only check at approximately 07:40 UTC confirmed the live `InRelease` signature against the independently pinned fingerprint, verified signed `Packages.xz` and `Sources.xz` sizes/hashes, and fetched the public `libgit2-28` package URL. The anonymous early-channel metadata route remains denied. See [STATUS.md](../STATUS.md) and [EVIDENCE.md](../EVIDENCE.md) for target and schedule status.

## Verified account and domain state

- Cloudflare account: Diderichsen (`c2e600736a5bb19e12ab38b0c7efbe71`).
- Cloudflare zone: `getpatched.dev` (`7115be62cf0e3f9e2642b30ab0082183`).
- Cloudflare-assigned authoritative nameservers: `kia.ns.cloudflare.com` and `terin.ns.cloudflare.com`; public delegation matches.
- The authoritative `.dev` RDAP record reports initial registration on 26 October 2026 at 14:54 UTC. This is a newly registered domain, not a transfer of the former `apt.to` zone; no legacy `getpatched.dev` registrar export is expected from before registration.
- Wrangler provisions the Worker custom domains `getpatched.dev`, `repo.getpatched.dev`, and `early.getpatched.dev`. The live root and `/account` routes passed smoke checks after deployment.
- The public `repo.getpatched.dev/dists/focal/InRelease` route returned HTTP 200 and passed signature verification in the latest live check; signed index contents matched their SHA-256 values and sizes. The public `libgit2-28` package URL returned HTTP 200. An unauthenticated HEAD request to `early.getpatched.dev/dists/focal/InRelease` returned HTTP 401, as required. This does not establish authenticated sponsor access or the real 168-hour promotion.
- R2 bucket `getpatched-release-staging` exists in this account, has no custom domain, and has its public `r2.dev` endpoint disabled. The deployed Worker currently serves verified public snapshot and package objects from the private storage path. Do not rely on the historical October bucket-size observation as current inventory.
- Historical predeployment checks at 06:18 UTC showed no `getpatched-release-gateway` script. The Worker was subsequently created by the initial deployment run and verified by a successful follow-up run using the ongoing deployment token.
- The account-wide Domains page confirms `getpatched.dev` is Active and the separate, superseded `apt.to` zone has invalid nameservers. No `getpatched.dev` mail, verification, or service records are currently configured; add such records only if those services become part of this project. Do not copy or alter `apt.to` records as a substitute.
- The website's HTTPS routes, deployed Worker's private R2 binding, and public Focal archive signature/index path are verified live. Sponsor-authenticated access and the real promotion deadline remain unverified.

## Deployment gates

`.github/workflows/worker-deploy.yml` verifies and deploys the Worker and static site when a push to `main` changes one of the paths listed in that workflow. Its `getpatched-worker-deploy` environment is limited to `main` and does not require a human reviewer under the maintainer's single-operator policy. Manual dispatch from `main` remains available with `confirm_production=true`. Package signing also has no required human reviewer; signed-tag identity checks, build verification, and publication controls remain in force.

Deployment history and continuing checks:

1. Initial Worker creation required product-level Workers `Admin` plus `Workers Routes Write` limited to `getpatched.dev`, according to Cloudflare's current [Workers roles guidance](https://developers.cloudflare.com/workers/authorization/workers/). The temporary seven-day token was used, then revoked; its `CLOUDFLARE_BOOTSTRAP_TOKEN` GitHub secret was deleted. No product-level `Admin` credential remains in CI.
2. Routine deployment uses `CLOUDFLARE_API_TOKEN` with Workers `Editor` and `Workers Routes Write` limited to `getpatched.dev`. Cloudflare does not currently support per-Worker roles for Custom Domains, so the ongoing Editor role applies across the account. Follow-up deployment succeeded using this token alone. Do not copy credentials into Git, logs or artifacts.
3. The deployed Worker has its private R2 binding and expected archive routes. Configure runtime secrets only through the intended Cloudflare secret mechanism. Production publication is enabled for verified, approved releases; keep the private bucket and all signing, eligibility, scan, and source-provenance gates intact.
4. Website HTTPS routes, site/account pages, and public/early response boundaries have been checked. Continue recording workflow and endpoint evidence in `EVIDENCE.md` and update `STATUS.md`.

## Current blockers and next actions

- Initial Worker bootstrap is complete. The temporary account-level Workers `Admin` token has been revoked and its GitHub environment secret removed; a second successful deployment confirmed the ongoing token works.
- Sponsor-authenticated APT access remains untested until a sponsor account is available. The public Focal APT metadata route and package artifacts are live and signed; anonymous early access remains denied with HTTP 401.
- The snapshot workflow's cron was moved off quarter-hour marks and its active state was reset, but no scheduled run appeared at the 07:37 UTC slot. This is a GitHub Actions scheduled-event delivery issue, not DNS. No further nameserver change is needed.
- No pre-registration `getpatched.dev` zone export exists to restore. Do not copy records from the former `apt.to` zone or add guessed routes.

Do not enable package publication as part of the Worker setup.
