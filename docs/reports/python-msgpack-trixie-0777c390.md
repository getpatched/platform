# Best effort security review of python-msgpack for Debian Trixie

**15 December 2026 · debian-trixie-amd64 · Security verification incomplete**

**Release on hold.** The candidate passed the recorded package checks.
The available evidence does not establish that the installed fixes work.
This desk review authorizes neither publication nor dismissal of scanner findings.

| Input | Reviewed identity |
| --- | --- |
| Debian baseline | `1.0.3-3` |
| GetPatched candidate | `1.0.3-3+getpatched1` |
| Protected recipe | [0777c39080b56ae34a09df955ae13682c5d08f7f](https://github.com/getpatched/packaging-python-msgpack/tree/0777c39080b56ae34a09df955ae13682c5d08f7f) |
| Package CI | [Run 49069759109, attempt 1](https://github.com/getpatched/packaging-python-msgpack/actions/runs/49069759109) |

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

I matched the ordered patch list with the [recipe metadata](https://github.com/getpatched/packaging-python-msgpack/blob/0777c39080b56ae34a09df955ae13682c5d08f7f/patches/metadata.json)
and verified the SHA-256 of each file at that revision.

| Order | Patch | SHA-256 |
| --- | --- | --- |
| 1 | [CVE-2026-57585.patch](https://github.com/getpatched/packaging-python-msgpack/blob/0777c39080b56ae34a09df955ae13682c5d08f7f/patches/CVE-2026-57585.patch) | `d575faba0e535ec865e4186f1232ae76f9e0c26df2865a843ef5dc75959f5ae5` |

I verified both archive hashes against GitHub's artifact metadata.
Downloads may require authentication and can expire.

| Artifact | SHA-256 |
| --- | --- |
| [package-build-inputs · 16657419925](https://github.com/getpatched/packaging-python-msgpack/actions/runs/49069759109/artifacts/16657419925) | `58a1c9cef49ef9ea46712818afbb5d3c8853ebcd2fcd6846c35d989e67dc8f07` |
| [package-test-results · 16658041281](https://github.com/getpatched/packaging-python-msgpack/actions/runs/49069759109/artifacts/16658041281) | `dd533c6726150f1d8c713933745afd004c037c124c34c73674dce41cb7d4bcdb` |

## Evidence still required

Module identity validation is available. Both installed executions and advisory comparison are missing.

No matching independent Platform run was available at review time. Require
two reviewed installed executions on the same baseline and candidate images
covering every advisory above. Confirm the [archived reports](../independent-verification.md)
and [scanner assessment](../scanner-assessments.md) before release. A change
to the recipe, versions, patches or advisory scope requires a new review.
