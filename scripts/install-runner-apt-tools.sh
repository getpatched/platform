#!/usr/bin/env bash
set -euo pipefail

# These Ubuntu 24.04 jobs only need packages from the runner's signed Ubuntu sources.
ubuntu_sources=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -s "$ubuntu_sources" ]]; then
  printf 'Missing Ubuntu runner APT sources: %s\n' "$ubuntu_sources" >&2
  exit 1
fi

apt_options=(
  -o "Dir::Etc::sourcelist=$ubuntu_sources"
  -o Dir::Etc::sourceparts=-
)
sudo apt-get "${apt_options[@]}" update --error-on=any
sudo apt-get "${apt_options[@]}" install --yes --no-install-recommends "$@"
