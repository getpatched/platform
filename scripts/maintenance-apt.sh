#!/usr/bin/env bash
# Runs inside the pinned distro image. Read only current authenticated source indexes.
set -euo pipefail
export LC_ALL=C
. /etc/os-release
test "$ID" = "$1"
test "$VERSION_CODENAME" = "$2"
test "$(dpkg --print-architecture)" = "$3"
shift 3
case "$ID" in
  ubuntu)
    base=https://archive.ubuntu.com/ubuntu
    security=https://security.ubuntu.com/ubuntu
    if [[ $(dpkg --print-architecture) == arm64 ]]; then
      base=https://ports.ubuntu.com/ubuntu-ports
      security=$base
    fi
    sections="main universe restricted multiverse"
    ;;
  debian)
    base=https://deb.debian.org/debian
    security=https://deb.debian.org/debian-security
    sections="main contrib non-free non-free-firmware"
    ;;
  *) exit 2 ;;
esac
mkdir /tmp/indexes
printf 'deb-src %s %s %s\n' "$base" "$VERSION_CODENAME" "$sections" \
    "$base" "$VERSION_CODENAME-updates" "$sections" \
    "$security" "$VERSION_CODENAME-security" "$sections" > /tmp/current.list
opts=(-o Dir::Etc::sourcelist=/tmp/current.list -o Dir::Etc::sourceparts=- \
      -o Dir::State::lists=/tmp/indexes -o Acquire::https::CaInfo=/tmp/ca.crt)
apt-get "${opts[@]}" -o Acquire::Retries=2 -o APT::Update::Error-Mode=any update >&2
for pocket in "$VERSION_CODENAME" "$VERSION_CODENAME-updates" "$VERSION_CODENAME-security"; do
  files=(/tmp/indexes/*_dists_"${pocket}"_InRelease)
  test "${#files[@]}" -eq 1
  hash=$(sha256sum "${files[0]}")
  printf 'INDEX\t%s\t%s\n' "$pocket" "${hash%% *}"
done
for source in "$@"; do
  records=$(apt-cache "${opts[@]}" showsrc --only-source "$source")
  newest=
  while read -r version; do
    dpkg --validate-version "$version"
    if [[ -z "$newest" ]] || dpkg --compare-versions "$version" gt "$newest"; then
      newest=$version
    fi
  done < <(awk '/^Version: / {print $2}' <<< "$records")
  printf 'SOURCE\t%s\t%s\n' "$source" "${newest:-missing}"
done
