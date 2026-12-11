#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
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
  printf '%s\n' "$policy" | grep -Fq "990 https://repo.getpatched.dev"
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
dsc="$(find . -mindepth 1 -maxdepth 1 -type f -name "*.dsc" -print -quit)"
test -n "$dsc"
grep -Fx "Source: $GETPATCHED_SOURCE" "$dsc"
grep -Fx "Version: $GETPATCHED_VERSION" "$dsc"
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
