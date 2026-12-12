#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C
[[ "$GETPATCHED_SUITE" =~ ^[a-z0-9]+$ ]]
mkdir -p /etc/ssl/certs
cp /tmp/getpatched-runner-ca.crt /etc/ssl/certs/ca-certificates.crt
chmod 0644 /etc/ssl/certs/ca-certificates.crt
printf 'Acquire::https::CAInfo "/etc/ssl/certs/ca-certificates.crt";\n' > /etc/apt/apt.conf.d/99getpatched-ca
live_vendor_sources="${GETPATCHED_LIVE_VENDOR_SOURCES:-${GETPATCHED_LIVE_UBUNTU_SOURCES:-false}}"
if [[ "$live_vendor_sources" == true ]]; then
  cp /tmp/getpatched-sources.list /etc/apt/sources.list.d/getpatched.list
  required_priority=
  apt-get update --error-on=any
else
  rm -f /etc/apt/sources.list.d/*
  cp /tmp/getpatched-sources.list /etc/apt/sources.list
  required_priority=990
  apt-get update
  if [[ -s /evidence/vendor-inrelease.sha256 ]]; then
    sha256sum --check --strict /evidence/vendor-inrelease.sha256
  fi
fi
sha256sum --check --strict /evidence/public-inrelease.sha256
if [[ "$live_vendor_sources" != true ]]; then
  apt-get install --yes --no-install-recommends dpkg-dev
fi

read -r -a packages <<< "$GETPATCHED_BINARY_PACKAGES"
if [[ -n "$required_priority" ]]; then
  : > /etc/apt/preferences.d/getpatched-public.pref
  for package in "${packages[@]}"; do
    printf "Package: %s\nPin: origin \"repo.getpatched.dev\"\nPin-Priority: %s\n\n" "$package" "$required_priority" \
      >> /etc/apt/preferences.d/getpatched-public.pref
  done
fi

mkdir -m 1777 /tmp/getpatched-package-downloads
cd /tmp/getpatched-package-downloads
package_versions=()
for package in "${packages[@]}"; do
  policy="$(apt-cache policy "$package")"
  printf '%s\n' "$policy"
  printf '%s\n' "$policy" | awk -v version="$GETPATCHED_VERSION" -v suite="$GETPATCHED_SUITE" -v priority="$required_priority" '
    $1 == "Candidate:" { candidate = $2; next }
    NF == 2 && $2 ~ /^[0-9]+$/ {
      in_candidate = ($1 == version && (priority == "" || $2 == priority))
      next
    }
    NF == 3 && $1 == "***" && $3 ~ /^[0-9]+$/ {
      in_candidate = ($2 == version && (priority == "" || $3 == priority))
      next
    }
    in_candidate && $2 == "https://repo.getpatched.dev" && $3 == suite "/main" {
      found = 1
    }
    END { exit !(candidate == version && found) }
  '
  package_version="${package}=${GETPATCHED_VERSION}"
  package_versions+=("$package_version")
done

install_options=(--yes --no-remove -o APT::Get::allow-downgrades=false)
if [[ "$live_vendor_sources" == true ]]; then
  for package_version in "${package_versions[@]}"; do
    apt-get --simulate install "${install_options[@]}" "$package_version"
  done
  archive_cache=(-o "Dir::Cache::archives=$PWD")
  apt-get --download-only install "${archive_cache[@]}" "${install_options[@]}" "${package_versions[@]}"
else
  for package_version in "${package_versions[@]}"; do
    apt-get download "$package_version"
  done
fi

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
if [[ "$live_vendor_sources" == true ]]; then
  apt-get --no-download install "${archive_cache[@]}" "${install_options[@]}" "${package_versions[@]}"
else
  apt-get install "${install_options[@]}" --no-install-recommends "${deb_files[@]}"
fi

for package in "${packages[@]}"; do
  installed="$(dpkg-query -W -f="\${Version}" "$package")"
  test "$installed" = "$GETPATCHED_VERSION"
  dpkg-query -W -f="\${db:Status-Status} \${Version}\\n" "$package" \
    | grep -Fx "installed $GETPATCHED_VERSION"
done

if [[ "$live_vendor_sources" == true ]]; then
  apt-get install "${install_options[@]}" --no-install-recommends dpkg-dev
fi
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
