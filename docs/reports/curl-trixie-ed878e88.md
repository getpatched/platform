# Best effort security review of curl for Debian 13

**15 December 2026 · CVE-2026-94266 · Trixie amd64**

**Fix unconfirmed. Keep this candidate awaiting verification.** The source
backport addresses the same library files as upstream and the package passed
compatibility tests. The available results do not establish that the installed
candidate prevents the password disclosure described by curl. This review
does not authorize publication or support dismissing the scanner findings.

## Platform installed check

Platform now has an installed curl branch for this advisory, gated by
`targetCves`. The candidate uses a synthetic `.netrc` and a loopback-only
HTTP server whose relative redirect sends `/start` to `/final`. That phase
passes only when `%{url_effective}` contains no credentials. The baseline
records whether that advisory outcome was observed. The stored result keeps
the outcome and the credential-free final URL.

The test id is `CVE-2026-94266-netrc-redirect-effective-url`, the id named
by [packaging-curl pull request 1](https://github.com/getpatched/packaging-curl/pull/1).
This recipe commit does not yet list a `CVE-2026-94266-*` test, so the
fallback applies. A later commit that names exactly one such id is read from
`patches/metadata.json`.

A verification-only run was started by hand:
[run 49553349471, attempt 1](https://github.com/getpatched/platform/actions/runs/49553349471).
`stage_on_success` was false. It does not require the packaging-curl pull
request to merge. The `package (curl)` job failed in `prepare_assets` before
any installed regression:

`ValueError: Test assets must use an approved HTTPS origin`

Recipe `ci/debian-trixie-amd64/test-assets.json` points at `deb.debian.org`
orig tarballs. The workflow still checks out getpatched/actions at
`48d581a498b3b174ac10feb9079562f602d015db`, whose asset checker allows only
`download.gnome.org` and `gitlab.freedesktop.org`. Actions `main` later
accepts those Debian pool URLs, in
[6163154b16a5467df5c128d57c448e8cb101d7f7](https://github.com/getpatched/actions/commit/6163154b16a5467df5c128d57c448e8cb101d7f7).
Platform `main` uses the older pin, so this failure is not specific to the
new curl classifier. The installed baseline and candidate comparison did not
run. curl and debian-trixie-amd64 were already enrolled. This review still
does not confirm the fix or authorize publication.

| Reviewed input | Identity |
| --- | --- |
| Debian baseline | `8.14.1-2+deb13u7` |
| GetPatched candidate | `8.14.1-2+deb13u7+getpatched1` |
| Recipe | [ed878e88f61c9242cf6e159dd7fdf69c72791b0b](https://github.com/getpatched/packaging-curl/tree/ed878e88f61c9242cf6e159dd7fdf69c72791b0b) |
| Protected Package CI | [Run 49115938838, attempt 1](https://github.com/getpatched/packaging-curl/actions/runs/49115938838) |

## What the public evidence establishes

[curl's advisory](https://curl.se/docs/CVE-2026-94266.html) rates this
password disclosure as low severity. [Debian's tracker](https://security-tracker.debian.org/tracker/CVE-2026-94266)
listed the baseline as vulnerable on the review date. Both identify the
[same upstream fix](https://github.com/curl/curl/commit/7a6bd027d0de2b6857472d35da090ef60cc29f19).

I checked the [ordered patch metadata](https://github.com/getpatched/packaging-curl/blob/ed878e88f61c9242cf6e159dd7fdf69c72791b0b/patches/metadata.json)
against the recipe files and compared the production changes with upstream.
Both touch four library files. The changed lines differ in three files.
The recipe describes a manual backport. The comparison establishes common
scope but leaves behavioral equivalence unresolved. The second patch changes
test timing only.

| Order | Patch | SHA-256 |
| --- | --- | --- |
| 1 | CVE-2026-94266-debian.patch | `bfd729d32ec7b96f5a9d29fac39d0c8f8361c42c95cb96ada8924a65ed127083` |
| 2 | test1510-distinct-idle-times.patch | `3eab9afd330c9c8d59ddfb1c26885076223d556c774cd4d3a96455af952a4331` |

## What the tests and scans show

The [build evidence](../../EVIDENCE.md) records OpenSSL and GnuTLS suites,
18 follow-up cases, installation from a signed test repository, source
retrieval and compatibility checks. The installed smoke test copies a local
file. I found no record of the upstream advisory regression identifier in
the four source coverage summaries or the 18-case JUnit report. This does
not rule out equivalent coverage under another name.

Trivy 0.70.0 recorded the same advisory for **curl, libcurl4t64 and
libcurl4-openssl-dev** in both scans. These are three package matches for
one advisory. The comparison listed zero new findings and zero findings
removed. A persistent version-based match alone cannot determine whether
a backport works. All three matches remain unresolved in this review.

I matched both downloaded archives to their GitHub SHA-256 digests.

| Artifact | SHA-256 |
| --- | --- |
| [Build inputs 16677457705](https://github.com/getpatched/packaging-curl/actions/runs/49115938838/artifacts/16677457705) | `7686f2be9e2abf1214686efca38d6c62585d99c521cd9a04c773965489cc03cb` |
| [Test results 16678315184](https://github.com/getpatched/packaging-curl/actions/runs/49115938838/artifacts/16678315184) | `8e8b3ab2a72f787800fa8df62b33cb02a8cadd193667db5f185691dc23fc7ce3` |

GitHub may require sign-in for downloads and archives can expire.

## What would change the decision

No qualifying Platform verification run was recorded for this revision.
[Run 49553349471](https://github.com/getpatched/platform/actions/runs/49553349471)
stopped while loading Debian test assets and never compared the installed
images. Require reviewed primary and scanner results for the same installed
baseline and candidate images, with distinct execution IDs and matching
binary identities. Apply [report replay](../independent-verification.md), reconcile
the [scanner findings](../scanner-assessments.md) and obtain independent
acceptance before changing status. Reassess if the revision, versions,
ordered patches or advisory scope change.
