# Isolated public APT preview

The preview channel tests repository delivery with a harmless package named `getpatched-preview-smoke`. It uses only `preview.getpatched.dev`, the `getpatched-apt-preview` R2 bucket, and a dedicated signing key. The read-only Worker serves Focal, Jammy, Bookworm, and Trixie amd64 indexes, the preview key, and this package's source and binary files. Every workflow run and attempt has an immutable path under `/runs/<run-id>/<attempt>/`. Each `InRelease` references files in that attempt. The workflow never writes to production or sponsor storage and never creates a production release record.

## Cloudflare and GitHub setup

Provisioning completed on 5 Dec 2026. Worker `getpatched-apt-preview` serves the custom domain `preview.getpatched.dev`, binds only the `getpatched-apt-preview` bucket as `PREVIEW`, and has `workers.dev` disabled. The bucket's public access remains disabled. The GitHub Actions environment `getpatched-apt-preview` is restricted to `main` and contains the preview deployment, bucket upload, signing secrets, endpoint, and signing fingerprint. Secret values must not be copied into this runbook or ordinary logs.

The preview-only RSA-3072 signing key is stored owner-only in Authstore and configured in the protected environment. Keep it separate from production and sponsor signing material. The R2 S3 credential is Object Read & Write for only `getpatched-apt-preview` and has a 30-day lifetime. The temporary Cloudflare deploy token also has a 30-day lifetime; its Workers Routes Edit permission is restricted to the `getpatched.dev` zone, while Workers Scripts Edit is account-scoped rather than limited to one Worker. It is stored only in Authstore and the protected GitHub environment.

   | Type | Name | Configuration |
   | --- | --- | --- |
   | Secret | `CLOUDFLARE_PREVIEW_DEPLOY_TOKEN` | Temporary preview deploy token |
   | Secret | `CLOUDFLARE_PREVIEW_ACCOUNT_ID` | Cloudflare account ID |
   | Secret | `GETPATCHED_PREVIEW_R2_ACCESS_KEY_ID` | R2 key scoped to this bucket |
   | Secret | `GETPATCHED_PREVIEW_R2_SECRET_ACCESS_KEY` | R2 secret scoped to this bucket |
   | Secret | `GETPATCHED_PREVIEW_SIGNING_KEY_ARMORED` | Preview-only private signing key |
   | Variable | `GETPATCHED_PREVIEW_R2_ENDPOINT` | Account R2 S3 endpoint |
   | Variable | `GETPATCHED_PREVIEW_SIGNING_FINGERPRINT` | Full preview-key fingerprint |

Cloudflare documents that a Worker custom domain requires an active zone and a Worker, and that Wrangler can configure the domain in its routes configuration. R2 S3 credentials can be limited to Object Read & Write for selected buckets. See [Workers Custom Domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/), [Workers permissions](https://developers.cloudflare.com/workers/authorization/workers/), and [R2 S3 credentials](https://developers.cloudflare.com/r2/get-started/s3/).

## Run and verify

The `Publish isolated preview APT smoke package` workflow has a `pull_request` build-only path and a manual `workflow_dispatch` path on `main`. The manual path builds one version of the test package for the attempt, deploys the preview Worker, then signs each suite's `Release` and `InRelease` with the preview key. It uploads package files and indexes to the attempt's unique bucket prefix before uploading either signature format for each suite. Clean Focal, Jammy, Bookworm, and Trixie amd64 clients each verify the preview key, compare the detached and inline signed metadata, load the binary and source indexes through APT, install and run the exact package, and retrieve its matching source. Passing this smoke check verifies preview delivery. Production publication requires its own candidate, signing, and live-client checks.

The original Focal-only workflow verified the preview fingerprint, `InRelease`, installation, and source retrieval on 5 December. [Focal smoke run](https://github.com/getpatched/platform/actions/runs/47493264185)

The four-suite workflow passed all clean clients on 12 December. Both signatures, 24 index hashes, and the smoke package and source files were also verified independently from the public preview host. [Four-suite smoke run](https://github.com/getpatched/platform/actions/runs/48973968500/attempts/1) · [Verification evidence](../EVIDENCE.md#signed-apt-preview-on-four-suites--12-december-2026-utc)

Fetch metadata from `https://preview.getpatched.dev/runs/<run-id>/<attempt>/dists/<suite>/InRelease`. The unscoped preview path `/dists/focal/InRelease` returns HTTP 404. Focal's curl 7.68 lacks `--retry-all-errors`. The Worker accepts `%2B` for the `+` in the smoke package version.

A retried client uses the URL and package version from the successful publication job. If publication itself retries, it uses the successful build's artifact and uploads it to the new attempt's path. A full workflow retry builds and publishes a new package version. [GitHub Actions reruns](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs)

The 5 December run [47479804800](https://github.com/getpatched/platform/actions/runs/47479804800) and inventory [47493738405](https://github.com/getpatched/platform/actions/runs/47493738405) are historical; they predate production APT publication. As of the read-only 11 December check at approximately 07:40 UTC, the public Focal `InRelease` signature verified against the pinned archive key, signed index hashes/sizes matched, and public package URLs were reachable. The currently published Focal source releases are libarchive, libgit2, and Poppler. Anonymous early-channel `InRelease` remains HTTP 401. This verifies the public channel, not authenticated sponsor access or public promotion after the actual 168-hour deadline.

The synthetic smoke package remains preview-only. Public Focal libarchive and libgit2 binary records now appear in the signed production index. Consumer scouting is recorded in [EVIDENCE.md](../EVIDENCE.md); no downstream project met the exact distro/architecture and installation-workflow criteria at the latest check.
