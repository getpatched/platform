# Install public GetPatched packages

Run these commands in Bash on a supported Ubuntu or Debian amd64 client with `curl`, `gpg`, and `sudo` available. On Ubuntu, keep the Main and Universe package sources enabled for dependencies. GetPatched's Focal packages target the public Ubuntu archive. If your system uses Ubuntu Pro or ESM, check Canonical's package and security coverage before opting in to a GetPatched version. [Support scope](project-policies.md)

| Distribution | Source package | Example binary | Published version |
| --- | --- | --- | --- |
| 20.04 Focal | `libarchive` | `libarchive-tools` | `3.4.0-2ubuntu1.5+getpatched1` |
| 20.04 Focal | `libgit2` | `libgit2-28` | `0.28.4+dfsg.1-2ubuntu0.1+getpatched1` |
| 20.04 Focal | `poppler` | `poppler-utils` | `0.86.1-0ubuntu1.7+getpatched1` |
| 20.04 Focal | `libxml2` | `libxml2-utils` | `2.9.10+dfsg-5ubuntu0.20.04.10+getpatched1` |
| 20.04 Focal | `tiff` | `libtiff-tools` | `4.1.0+git191117-2ubuntu0.20.04.14+getpatched2` |
| 22.04 Jammy | `libgit2` | `libgit2-1.1` | `1.1.0+dfsg.1-4.1ubuntu0.1+getpatched1` |
| Debian 12 Bookworm | `poppler` | `poppler-utils` | `22.12.0-2+deb12u3+getpatched1` |
| Debian 12 Bookworm | `tiff` | `libtiff-tools` | `4.5.0-6+deb12u5+getpatched1` |
| Debian 13 Trixie | `poppler` | `poppler-utils` | `25.03.0-5+deb13u4+getpatched1` |
| Debian 13 Trixie | `tiff` | `libtiff-tools` | `4.7.0-3+deb13u3+getpatched3` |

## Configure the signed archive

Verify the archive fingerprint through a trusted copy of the GetPatched policy before running the setup. The script checks the OS and architecture and accepts exactly one primary public key with the expected fingerprint. APT uses that key only for the GetPatched source. [Pinned fingerprint](../site/keys/getpatched-archive-key-fingerprint.txt)

Adding this source makes its packages eligible during normal APT upgrades.

```bash
(
  set -euo pipefail
  . /etc/os-release
  case "$ID:${VERSION_CODENAME:-}:$(dpkg --print-architecture)" in
    ubuntu:focal:amd64|ubuntu:jammy:amd64|debian:bookworm:amd64|debian:trixie:amd64) suite="$VERSION_CODENAME" ;;
    *) printf 'Use an Ubuntu Focal or Jammy, or Debian Bookworm or Trixie, amd64 client.\n' >&2; exit 1 ;;
  esac

  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  curl --fail --silent --show-error --proto '=https' \
    https://getpatched.dev/keys/getpatched-archive-key.asc -o "$tmp/archive.asc"
  gpg --batch --show-keys --with-colons "$tmp/archive.asc" |
    awk -F: -v expected=B991ED931616E1DDA7CFA9CBA319D07C93A4EDCD '
      $1 == "pub" { count++; primary=1 }
      $1 == "sub" { primary=0 }
      $1 == "sec" || $1 == "ssb" { private=1 }
      $1 == "fpr" && primary { fingerprint=$10; primary=0 }
      END { exit !(count == 1 && !private && fingerprint == expected) }
    '
  gpg --batch --dearmor --output "$tmp/archive.gpg" "$tmp/archive.asc"
  sudo install -d -m 0755 /etc/apt/keyrings
  sudo install -m 0644 "$tmp/archive.gpg" /etc/apt/keyrings/getpatched.gpg
  printf 'Types: deb deb-src\nURIs: https://repo.getpatched.dev\nSuites: %s\nComponents: main\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/getpatched.gpg\n' "$suite" |
    sudo tee /etc/apt/sources.list.d/getpatched.sources >/dev/null
  sudo apt-get update
)
```

## Install a package and retrieve source

This example uses Jammy's libgit2. Substitute the binary, source and exact version from your row. Check that `apt-cache policy` lists the version under `https://repo.getpatched.dev`. Review the simulated transaction and proceed only if it preserves newer vendor updates and requires no downgrades or package removals.

```bash
binary=libgit2-1.1
source_package=libgit2
version=1.1.0+dfsg.1-4.1ubuntu0.1+getpatched1

(
  set -euo pipefail
  policy=$(LC_ALL=C apt-cache policy "$binary")
  printf '%s\n' "$policy"
  candidate=$(awk '$1 == "Candidate:" { print $2 }' <<< "$policy")
  if [ "$candidate" != "$version" ]; then
    printf 'The configured APT sources do not select %s. Review the available versions.\n' "$version" >&2
    exit 1
  fi
  sudo apt-get --simulate install --no-remove "$binary=$version"
  read -r -p 'Proceed with this installation? [y/N] ' answer
  case "$answer" in
    y|Y|yes|YES) ;;
    *) exit 0 ;;
  esac
  sudo apt-get --assume-yes -o APT::Get::allow-downgrades=false \
    install --no-remove "$binary=$version"
  dpkg-query -W -f='${Version}\n' "$binary"
)
```

Run source retrieval as your regular user in a writable directory. `dpkg-dev` provides the extractor if it is missing.

```bash
apt-get source "$source_package=$version"
```

On 12 December 2026, clean clients kept their default Ubuntu archives and APT priorities. They verified both `InRelease` and `Release.gpg` against the pinned key, checked the signed indexes and artifact hashes, installed the exact binaries, and retrieved matching source. [Focal libarchive](https://github.com/getpatched/platform/actions/runs/48930654190) · [Focal libgit2](https://github.com/getpatched/platform/actions/runs/48930656681) · [Focal Poppler](https://github.com/getpatched/platform/actions/runs/48930659199) · [Jammy libgit2](https://github.com/getpatched/platform/actions/runs/48930661779)

On 24 December 2026, clean clients made the same checks for [TIFF on Focal, Bookworm and Trixie, and Poppler on Bookworm and Trixie](https://github.com/getpatched/platform/actions/runs/51476000271). Focal libxml2 passed after its sponsor window [on 14 December](https://github.com/getpatched/platform/actions/runs/49283573630).
