# Best effort security review of libarchive for Debian Trixie

**15 December 2026 · debian-trixie-amd64 · Security verification incomplete**

**Release on hold.** The candidate passed the recorded package checks.
The available evidence does not establish that the installed fixes work.
This desk review authorizes neither publication nor dismissal of scanner findings.

| Input | Reviewed identity |
| --- | --- |
| Debian baseline | `3.7.4-4+deb13u1` |
| GetPatched candidate | `3.7.4-4+deb13u1+getpatched1` |
| Protected recipe | [5181555fddc9d8c8a3d309df1484e6c6b193076f](https://github.com/getpatched/packaging-libarchive/tree/5181555fddc9d8c8a3d309df1484e6c6b193076f) |
| Package CI | [Run 49281267218, attempt 1](https://github.com/getpatched/packaging-libarchive/actions/runs/49281267218) |

## Advisory findings

The archived scanner reports flagged the following binary packages for each
advisory in **both** versions. The comparison recorded zero new findings
and zero removed findings. Matching results leave the effect of this
backport unresolved. The Debian links describe vendor packages separately.

| Advisory | Binary packages flagged in both scans |
| --- | --- |
| [CVE-2026-16517](https://security-tracker.debian.org/tracker/CVE-2026-16517) | libarchive-tools, libarchive13t64 |

## Build and patch checks

I compared the protected push revision, target and versions with the build
manifest and test evidence. The test record reports 5 against a
minimum of 5. Smoke and compatibility checks passed. These checks
establish build and compatibility evidence only.

I matched the ordered patch list with the [recipe metadata](https://github.com/getpatched/packaging-libarchive/blob/5181555fddc9d8c8a3d309df1484e6c6b193076f/patches/metadata.json)
and verified the SHA-256 of each file at that revision.

| Order | Patch | SHA-256 |
| --- | --- | --- |
| 1 | [CVE-2026-16517.patch](https://github.com/getpatched/packaging-libarchive/blob/5181555fddc9d8c8a3d309df1484e6c6b193076f/patches/CVE-2026-16517.patch) | `77711b224330d6491831497136f627dcf3871de72f93e2e7e550d57553fbfc5c` |

I verified both archive hashes against GitHub's artifact metadata.
Downloads may require authentication and can expire.

| Artifact | SHA-256 |
| --- | --- |
| [package-build-inputs · 16748896559](https://github.com/getpatched/packaging-libarchive/actions/runs/49281267218/artifacts/16748896559) | `0468efbeff193b7cc9ade2188369c10f744d23d92a03e0930322febe691bc0ca` |
| [package-test-results · 16748493968](https://github.com/getpatched/packaging-libarchive/actions/runs/49281267218/artifacts/16748493968) | `f396dd2458b03eb6b0b1f2d24762fc47cca0cd0bf872c9cab7e2f343e68dab5c` |

## Evidence still required

Missing paired installed reports and the exact source provenance comparison required by this target.

No matching independent Platform run was available at review time. Require
two reviewed installed executions on the same baseline and candidate images
covering every advisory above. Confirm the [archived reports](../independent-verification.md)
and [scanner assessment](../scanner-assessments.md) before release. A change
to the recipe, versions, patches or advisory scope requires a new review.
