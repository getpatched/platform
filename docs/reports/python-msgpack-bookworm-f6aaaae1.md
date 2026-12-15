# Best effort security review of python-msgpack for Debian Bookworm

**15 December 2026 · debian-bookworm-amd64 · Security verification incomplete**

**Release on hold.** The candidate passed the recorded package checks.
The available evidence does not establish that the installed fixes work.
This desk review authorizes neither publication nor dismissal of scanner findings.

| Input | Reviewed identity |
| --- | --- |
| Debian baseline | `1.0.3-2` |
| GetPatched candidate | `1.0.3-2+getpatched1` |
| Protected recipe | [f6aaaae1c8cd86bfdbe4bec4dff6dc31c50d5235](https://github.com/getpatched/packaging-python-msgpack/tree/f6aaaae1c8cd86bfdbe4bec4dff6dc31c50d5235) |
| Package CI | [Run 49069752583, attempt 1](https://github.com/getpatched/packaging-python-msgpack/actions/runs/49069752583) |

## Advisory findings

The archived scanner reports flagged the following binary packages for each
advisory in **both** versions. The comparison recorded zero new findings
and zero removed findings. Matching results leave the effect of this
backport unresolved. The Debian links describe vendor packages separately.

| Advisory | Binary packages flagged in both scans |
| --- | --- |
| [CVE-2026-57585](https://security-tracker.debian.org/tracker/CVE-2026-57585) | python3-msgpack |

## Build and patch checks

I compared the protected push revision, target and versions with the build
manifest and test evidence. The test record reports 117 against a
minimum of 1. Smoke and compatibility checks passed. These checks
establish build and compatibility evidence only.

I matched the ordered patch list with the [recipe metadata](https://github.com/getpatched/packaging-python-msgpack/blob/f6aaaae1c8cd86bfdbe4bec4dff6dc31c50d5235/patches/metadata.json)
and verified the SHA-256 of each file at that revision.

| Order | Patch | SHA-256 |
| --- | --- | --- |
| 1 | [CVE-2026-57585.patch](https://github.com/getpatched/packaging-python-msgpack/blob/f6aaaae1c8cd86bfdbe4bec4dff6dc31c50d5235/patches/CVE-2026-57585.patch) | `d575faba0e535ec865e4186f1232ae76f9e0c26df2865a843ef5dc75959f5ae5` |

I verified both archive hashes against GitHub's artifact metadata.
Downloads may require authentication and can expire.

| Artifact | SHA-256 |
| --- | --- |
| [package-build-inputs · 16658146145](https://github.com/getpatched/packaging-python-msgpack/actions/runs/49069752583/artifacts/16658146145) | `d9c0d88faa5d6b3a2529d176c6d7babcde89e71b4449f9df8c13f5c94fafc9c5` |
| [package-test-results · 16658505045](https://github.com/getpatched/packaging-python-msgpack/actions/runs/49069752583/artifacts/16658505045) | `e9d81741de05e031d98ff25096e5a85248ea3e7ff74f68060a6f6ee7d9997299` |

## Evidence still required

Module identity validation is available. Both installed executions and advisory comparison are missing.

No matching independent Platform run was available at review time. Require
two reviewed installed executions on the same baseline and candidate images
covering every advisory above. Confirm the [archived reports](../independent-verification.md)
and [scanner assessment](../scanner-assessments.md) before release. A change
to the recipe, versions, patches or advisory scope requires a new review.
