# Best effort security review of expat for Debian Trixie

**15 December 2026 · debian-trixie-amd64 · Security verification incomplete**

**Release on hold.** The candidate passed the recorded package checks.
The available evidence does not establish that the installed fixes work.
This desk review authorizes neither publication nor dismissal of scanner findings.

| Input | Reviewed identity |
| --- | --- |
| Debian baseline | `2.9.0-1~deb13u1` |
| GetPatched candidate | `2.9.0-1~deb13u1+getpatched2` |
| Protected recipe | [42afa4ebae2c0f7aecc93b5ab3708d5e8517c946](https://github.com/getpatched/packaging-expat/tree/42afa4ebae2c0f7aecc93b5ab3708d5e8517c946) |
| Package CI | [Run 49070688305, attempt 1](https://github.com/getpatched/packaging-expat/actions/runs/49070688305) |

## Advisory findings

The archived scanner reports flagged the following binary packages for each
advisory in **both** versions. The comparison recorded zero new findings
and zero removed findings. Matching results leave the effect of this
backport unresolved. The Debian links describe vendor packages separately.

| Advisory | Binary packages flagged in both scans |
| --- | --- |
| [CVE-2026-113351](https://security-tracker.debian.org/tracker/CVE-2026-113351) | expat, libexpat1, libexpat1-dev |
| [CVE-2026-117610](https://security-tracker.debian.org/tracker/CVE-2026-117610) | expat, libexpat1, libexpat1-dev |

## Build and patch checks

I compared the protected push revision, target and versions with the build
manifest and test evidence. The test record reports 1 against a
minimum of 1. Smoke and compatibility checks passed. These checks
establish build and compatibility evidence only.

I matched the ordered patch list with the [recipe metadata](https://github.com/getpatched/packaging-expat/blob/42afa4ebae2c0f7aecc93b5ab3708d5e8517c946/patches/metadata.json)
and verified the SHA-256 of each file at that revision.

| Order | Patch | SHA-256 |
| --- | --- | --- |
| 1 | [CVE-2026-117610.patch](https://github.com/getpatched/packaging-expat/blob/42afa4ebae2c0f7aecc93b5ab3708d5e8517c946/patches/CVE-2026-117610.patch) | `365988ba0fb36bf8fde4792a4288e0f5bc466411b50b888de960bb6aa3a6a5a9` |
| 2 | [CVE-2026-113351.patch](https://github.com/getpatched/packaging-expat/blob/42afa4ebae2c0f7aecc93b5ab3708d5e8517c946/patches/CVE-2026-113351.patch) | `5f96db31ebc26cb6543a44ec661bfd5f3174f7758d27353e3dcfdf3adb22bc45` |

I verified both archive hashes against GitHub's artifact metadata.
Downloads may require authentication and can expire.

| Artifact | SHA-256 |
| --- | --- |
| [package-build-inputs · 16658470819](https://github.com/getpatched/packaging-expat/actions/runs/49070688305/artifacts/16658470819) | `b98fc6dadb1caa9cd2a8654612d0584d627a85f99aa5ed2780f0e29ea27265d5` |
| [package-test-results · 16657752292](https://github.com/getpatched/packaging-expat/actions/runs/49070688305/artifacts/16657752292) | `de106f2812939eb3b68bd0666e08b06bdf2e3ab5d293d7f530caadb8de4f68f3` |

## Evidence still required

Both selected advisories need independent installed results. The historical branch does not validate both on current main.

No matching independent Platform run was available at review time. Require
two reviewed installed executions on the same baseline and candidate images
covering every advisory above. Confirm the [archived reports](../independent-verification.md)
and [scanner assessment](../scanner-assessments.md) before release. A change
to the recipe, versions, patches or advisory scope requires a new review.
