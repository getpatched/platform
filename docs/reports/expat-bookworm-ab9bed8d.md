# Best effort security review of expat for Debian Bookworm

**15 December 2026 · debian-bookworm-amd64 · Security verification incomplete**

**Release on hold.** The candidate passed the recorded package checks.
The available evidence does not establish that the installed fixes work.
This desk review authorizes neither publication nor dismissal of scanner findings.

| Input | Reviewed identity |
| --- | --- |
| Debian baseline | `2.5.0-1+deb12u5` |
| GetPatched candidate | `2.5.0-1+deb12u5+getpatched2` |
| Protected recipe | [ab9bed8d8a5ece29795fb2dd544e2d6b07e202bf](https://github.com/getpatched/packaging-expat/tree/ab9bed8d8a5ece29795fb2dd544e2d6b07e202bf) |
| Package CI | [Run 49070574602, attempt 1](https://github.com/getpatched/packaging-expat/actions/runs/49070574602) |

## Advisory findings

The archived scanner reports flagged the following binary packages for each
advisory in **both** versions. The comparison recorded zero new findings
and zero removed findings. Matching results leave the effect of this
backport unresolved. The Debian links describe vendor packages separately.

| Advisory | Binary packages flagged in both scans |
| --- | --- |
| [CVE-2026-117610](https://security-tracker.debian.org/tracker/CVE-2026-117610) | expat, libexpat1, libexpat1-dev |
| [CVE-2026-41080](https://security-tracker.debian.org/tracker/CVE-2026-41080) | expat, libexpat1, libexpat1-dev |

## Build and patch checks

I compared the protected push revision, target and versions with the build
manifest and test evidence. The test record reports 1 against a
minimum of 1. Smoke and compatibility checks passed. These checks
establish build and compatibility evidence only.

I matched the ordered patch list with the [recipe metadata](https://github.com/getpatched/packaging-expat/blob/ab9bed8d8a5ece29795fb2dd544e2d6b07e202bf/patches/metadata.json)
and verified the SHA-256 of each file at that revision.

| Order | Patch | SHA-256 |
| --- | --- | --- |
| 1 | [CVE-2026-117610.patch](https://github.com/getpatched/packaging-expat/blob/ab9bed8d8a5ece29795fb2dd544e2d6b07e202bf/patches/CVE-2026-117610.patch) | `365988ba0fb36bf8fde4792a4288e0f5bc466411b50b888de960bb6aa3a6a5a9` |
| 2 | [CVE-2026-41080.patch](https://github.com/getpatched/packaging-expat/blob/ab9bed8d8a5ece29795fb2dd544e2d6b07e202bf/patches/CVE-2026-41080.patch) | `e783729ff8f8e0dc145ed4565c0738b9e04507fd5b7f3bb2ddf3a5b294dc0276` |

I verified both archive hashes against GitHub's artifact metadata.
Downloads may require authentication and can expire.

| Artifact | SHA-256 |
| --- | --- |
| [package-build-inputs · 16657748200](https://github.com/getpatched/packaging-expat/actions/runs/49070574602/artifacts/16657748200) | `1bcc09a1e4c3cb12fae5ca8c1f613b28c2ca20355a1bb0175447e42a5cc76fd4` |
| [package-test-results · 16658321499](https://github.com/getpatched/packaging-expat/actions/runs/49070574602/artifacts/16658321499) | `0d9f02ac177742541d077a9a66de11043722cb6a2b458779fb454926c1123f29` |

## Evidence still required

Both selected advisories need independent installed results. The historical branch does not validate both on current main.

No matching independent Platform run was available at review time. Require
two reviewed installed executions on the same baseline and candidate images
covering every advisory above. Confirm the [archived reports](../independent-verification.md)
and [scanner assessment](../scanner-assessments.md) before release. A change
to the recipe, versions, patches or advisory scope requires a new review.
