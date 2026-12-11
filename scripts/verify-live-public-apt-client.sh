#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
[[ "$GETPATCHED_SUITE" =~ ^[a-z0-9]+$ ]]
mkdir -p /etc/ssl/certs
cp /tmp/getpatched-runner-ca.crt /etc/ssl/certs/ca-certificates.crt
chmod 0644 /etc/ssl/certs/ca-certificates.crt
rm -f /etc/apt/sources.list.d/*
cp /tmp/getpatched-sources.list /etc/apt/sources.list
apt-get update
apt-get install --yes --no-install-recommends dpkg-dev

read -r -a packages <<< "$GETPATCHED_BINARY_PACKAGES"
: > /etc/apt/preferences.d/getpatched-public.pref
for package in "${packages[@]}"; do
  printf "Package: %s\nPin: origin \"repo.getpatched.dev\"\nPin-Priority: 990\n\n" "$package" \
    >> /etc/apt/preferences.d/getpatched-public.pref
done

mkdir -m 1777 /tmp/getpatched-package-downloads
cd /tmp/getpatched-package-downloads
for package in "${packages[@]}"; do
  policy="$(apt-cache policy "$package")"
  printf '%s\n' "$policy"
  printf '%s\n' "$policy" | grep -Fq "Candidate: $GETPATCHED_VERSION"
  printf '%s\n' "$policy" | awk -v version="$GETPATCHED_VERSION" -v suite="$GETPATCHED_SUITE" '
    NF == 2 && $2 ~ /^[0-9]+$/ {
      in_candidate = ($1 == version && $2 == "990")
      next
    }
    NF == 3 && $1 == "***" && $3 ~ /^[0-9]+$/ {
      in_candidate = ($2 == version && $3 == "990")
      next
    }
    in_candidate && $2 == "https://repo.getpatched.dev" && $3 == suite "/main" {
      found = 1
    }
    END { exit !found }
  '
  apt-get download "${package}=${GETPATCHED_VERSION}"
done

deb_files=()
while IFS=$'\t' read -r package filename expected_size expected_sha256; do
  test -n "$package"
  [[ "$package" =~ ^[a-z0-9][a-z0-9+.-]*$ ]]
  [[ "$filename" =~ ^[A-Za-z0-9.+_~-]+\.deb$ ]]
  actual_size="$(stat -c %s -- "$filename")"
  actual_sha256="$(sha256sum -- "$filename" | cut -d" " -f1)"
  test "$actual_size" = "$expected_size"
  test "$actual_sha256" = "$expected_sha256"
  deb_files+=("./$filename")
done < /evidence/binary-artifacts.tsv
test "${#deb_files[@]}" -eq "${#packages[@]}"
apt-get install --yes --no-install-recommends "${deb_files[@]}"

for package in "${packages[@]}"; do
  installed="$(dpkg-query -W -f="\${Version}" "$package")"
  test "$installed" = "$GETPATCHED_VERSION"
  dpkg-query -W -f="\${db:Status-Status} \${Version}\\n" "$package" \
    | grep -Fx "installed $GETPATCHED_VERSION"
done

mkdir -m 1777 /tmp/getpatched-source
cd /tmp/getpatched-source
apt-get source "${GETPATCHED_SOURCE}=${GETPATCHED_VERSION}"
extracted="$(find . -mindepth 1 -maxdepth 1 -type d -name "${GETPATCHED_SOURCE}-*" -print -quit)"
test -n "$extracted"
mapfile -t descriptor_files < <(cut -f1 /evidence/source-artifacts.tsv | grep -E '\.dsc$')
test "${#descriptor_files[@]}" -eq 1
test -f "${descriptor_files[0]}"
# The metadata verifier checked the descriptor's source/version. The exact
# signed-index hash check below authenticates the descriptor retrieved by apt.
while IFS=$'\t' read -r filename expected_size expected_sha256; do
  test -n "$filename"
  [[ "$filename" =~ ^[A-Za-z0-9.+_~-]+$ ]]
  actual_size="$(stat -c %s -- "$filename")"
  actual_sha256="$(sha256sum -- "$filename" | cut -d" " -f1)"
  test "$actual_size" = "$expected_size"
  test "$actual_sha256" = "$expected_sha256"
done < /evidence/source-artifacts.tsv

mapfile -t expected_source_files < <(cut -f1 /evidence/source-artifacts.tsv | sort)
mapfile -t downloaded_source_files < <(find . -maxdepth 1 -type f -printf "%f\n" | sort)
test "${expected_source_files[*]}" = "${downloaded_source_files[*]}"
printf "%s\n" \
  "source=$GETPATCHED_SOURCE" \
  "version=$GETPATCHED_VERSION" \
  "installed_packages=${packages[*]}" \
  "source_retrieval=passed" > /evidence/client-result.txt
