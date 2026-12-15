# Best effort security review of libxml2 for Debian Bookworm

**15 December 2026 · debian-bookworm-amd64 · Security verification incomplete**

**Release on hold.** The candidate passed the recorded package checks.
The available evidence does not establish that the installed fixes work.
This desk review authorizes neither publication nor dismissal of scanner findings.

| Input | Reviewed identity |
| --- | --- |
| Debian baseline | `2.9.14+dfsg-1.3~deb12u6` |
| GetPatched candidate | `2.9.14+dfsg-1.3~deb12u6+getpatched1` |
| Protected recipe | [2db0612d222b4d0000be91e47575491e8fafd445](https://github.com/getpatched/packaging-libxml2/tree/2db0612d222b4d0000be91e47575491e8fafd445) |
| Package CI | [Run 49069817193, attempt 1](https://github.com/getpatched/packaging-libxml2/actions/runs/49069817193) |

## Advisory findings

The archived scanner reports flagged the following binary packages for each
advisory in **both** versions. The comparison recorded zero new findings
and zero removed findings. Matching results leave the effect of this
backport unresolved. The Debian links describe vendor packages separately.

| Advisory | Binary packages flagged in both scans |
| --- | --- |
| [CVE-2026-6653](https://security-tracker.debian.org/tracker/CVE-2026-6653) | libxml2, libxml2-dev, libxml2-utils |

## Build and patch checks

I compared the protected push revision, target and versions with the build
manifest and test evidence. The test record reports 3 against a
minimum of 3. Smoke and compatibility checks passed. These checks
establish build and compatibility evidence only.

I matched the ordered patch list with the [recipe metadata](https://github.com/getpatched/packaging-libxml2/blob/2db0612d222b4d0000be91e47575491e8fafd445/patches/metadata.json)
and verified the SHA-256 of each file at that revision.

| Order | Patch | SHA-256 |
| --- | --- | --- |
| 1 | [CVE-2026-6653-debian.patch](https://github.com/getpatched/packaging-libxml2/blob/2db0612d222b4d0000be91e47575491e8fafd445/patches/CVE-2026-6653-debian.patch) | `cb8ace38d864e912a69307c33f1f931042bf1df83cd0c2d3c526c1a9348a5021` |

I verified both archive hashes against GitHub's artifact metadata.
Downloads may require authentication and can expire.

| Artifact | SHA-256 |
| --- | --- |
| [package-build-inputs · 16658056448](https://github.com/getpatched/packaging-libxml2/actions/runs/49069817193/artifacts/16658056448) | `b5bb101ee43a21c2535487d68fc8cdffee6d0165e76be144d2418eb21e088989` |
| [package-test-results · 16658580321](https://github.com/getpatched/packaging-libxml2/actions/runs/49069817193/artifacts/16658580321) | `79af9ad4e91c190b080e4a8e8d8cd5f365a9324319a4f1d678e2e313bebcd6cd` |

## Evidence still required

No independent Debian reports covering this patch list. Existing Ubuntu checks cover different advisories.

No matching independent Platform run was available at review time. Require
two reviewed installed executions on the same baseline and candidate images
covering every advisory above. Confirm the [archived reports](../independent-verification.md)
and [scanner assessment](../scanner-assessments.md) before release. A change
to the recipe, versions, patches or advisory scope requires a new review.
