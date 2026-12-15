# Best effort security review of libxml2 for Debian Trixie

**15 December 2026 · debian-trixie-amd64 · Security verification incomplete**

**Release on hold.** The candidate passed the recorded package checks.
The available evidence does not establish that the installed fixes work.
This desk review authorizes neither publication nor dismissal of scanner findings.

| Input | Reviewed identity |
| --- | --- |
| Debian baseline | `2.12.7+dfsg+really2.9.14-2.1+deb13u3` |
| GetPatched candidate | `2.12.7+dfsg+really2.9.14-2.1+deb13u3+getpatched4` |
| Protected recipe | [e01dc1e67b3070101a3d6914dab4d35904dcb837](https://github.com/getpatched/packaging-libxml2/tree/e01dc1e67b3070101a3d6914dab4d35904dcb837) |
| Package CI | [Run 49069738385, attempt 1](https://github.com/getpatched/packaging-libxml2/actions/runs/49069738385) |

## Advisory findings

The archived scanner reports flagged the following binary packages for each
advisory in **both** versions. The comparison recorded zero new findings
and zero removed findings. Matching results leave the effect of this
backport unresolved. The Debian links describe vendor packages separately.

| Advisory | Binary packages flagged in both scans |
| --- | --- |
| [CVE-2026-6653](https://security-tracker.debian.org/tracker/CVE-2026-6653) | libxml2, libxml2-dev, libxml2-utils |
| [CVE-2026-76781](https://security-tracker.debian.org/tracker/CVE-2026-76781) | libxml2, libxml2-dev, libxml2-utils |
| [CVE-2026-86141](https://security-tracker.debian.org/tracker/CVE-2026-86141) | libxml2, libxml2-dev, libxml2-utils |
| [CVE-2026-86144](https://security-tracker.debian.org/tracker/CVE-2026-86144) | libxml2, libxml2-dev, libxml2-utils |

## Build and patch checks

I compared the protected push revision, target and versions with the build
manifest and test evidence. The test record reports 3 against a
minimum of 3. Smoke and compatibility checks passed. These checks
establish build and compatibility evidence only.

I matched the ordered patch list with the [recipe metadata](https://github.com/getpatched/packaging-libxml2/blob/e01dc1e67b3070101a3d6914dab4d35904dcb837/patches/metadata.json)
and verified the SHA-256 of each file at that revision.

| Order | Patch | SHA-256 |
| --- | --- | --- |
| 1 | [CVE-2026-6653-debian.patch](https://github.com/getpatched/packaging-libxml2/blob/e01dc1e67b3070101a3d6914dab4d35904dcb837/patches/CVE-2026-6653-debian.patch) | `cb8ace38d864e912a69307c33f1f931042bf1df83cd0c2d3c526c1a9348a5021` |
| 2 | [CVE-2026-86144-debian-trixie.patch](https://github.com/getpatched/packaging-libxml2/blob/e01dc1e67b3070101a3d6914dab4d35904dcb837/patches/CVE-2026-86144-debian-trixie.patch) | `0d15fe9c3bec8a16bc9b04b336d2c370b71c187ae1edc35ddf804c39f4b80ca9` |
| 3 | [CVE-2026-76781-debian-trixie.patch](https://github.com/getpatched/packaging-libxml2/blob/e01dc1e67b3070101a3d6914dab4d35904dcb837/patches/CVE-2026-76781-debian-trixie.patch) | `6d766e92f757c1217d34ba60ee981f3ade595a9e4c25afa555c8b63172c3385d` |
| 4 | [CVE-2026-86141-debian-trixie.patch](https://github.com/getpatched/packaging-libxml2/blob/e01dc1e67b3070101a3d6914dab4d35904dcb837/patches/CVE-2026-86141-debian-trixie.patch) | `000df16e82e7d4eb232cdbb2811ed5b8fa091b8815f142069d7df6cba5d9d4c2` |

I verified both archive hashes against GitHub's artifact metadata.
Downloads may require authentication and can expire.

| Artifact | SHA-256 |
| --- | --- |
| [package-build-inputs · 16658521007](https://github.com/getpatched/packaging-libxml2/actions/runs/49069738385/artifacts/16658521007) | `cad4f16b0a90f3cc1322113239cba8b62d7e81f33b2b40484a7d4c812e272240` |
| [package-test-results · 16658042113](https://github.com/getpatched/packaging-libxml2/actions/runs/49069738385/artifacts/16658042113) | `69f3540d1f8b7190f31efbb3b6629c4e0c3960ef4850c0f57026ef6de6235ab6` |

## Evidence still required

No independent Debian reports covering this patch list. Existing Ubuntu checks cover different advisories.

No matching independent Platform run was available at review time. Require
two reviewed installed executions on the same baseline and candidate images
covering every advisory above. Confirm the [archived reports](../independent-verification.md)
and [scanner assessment](../scanner-assessments.md) before release. A change
to the recipe, versions, patches or advisory scope requires a new review.
