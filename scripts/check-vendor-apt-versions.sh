#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

expected_distribution=$1
expected_suite=$2
expected_architecture=$3
. /etc/os-release
test "$ID" = "$expected_distribution"
test "$VERSION_CODENAME" = "$expected_suite"
test "$(dpkg --print-architecture)" = "$expected_architecture"

lists=/tmp/getpatched-vendor-apt-lists
mkdir -m 0755 "$lists"
apt_options=(-o "Dir::State::lists=$lists")
apt-get "${apt_options[@]}" update --error-on=any >&2
shopt -s nullglob
indexes=("$lists"/*_InRelease)
((${#indexes[@]} > 0))
for index in "${indexes[@]}"; do
  digest=$(sha256sum "$index")
  printf 'INDEX\t%s\t%s\n' "${index##*/}" "${digest%% *}"
done

while IFS=$'\t' read -r source binary getpatched_version; do
  dpkg --validate-version "$getpatched_version"
  policy=$(apt-cache "${apt_options[@]}" policy "$binary")
  candidate=$(awk '$1 == "Candidate:" { print $2 }' <<< "$policy")
  available=$(apt-cache "${apt_options[@]}" madison "$binary")
  highest=
  while IFS='|' read -r _ version _; do
    version=${version//[[:space:]]/}
    test -n "$version" || continue
    dpkg --validate-version "$version"
    if [[ -z "$highest" ]] || dpkg --compare-versions "$version" gt "$highest"; then
      highest=$version
    fi
  done <<< "$available"

  if [[ -z "$highest" ]]; then
    ordering=missing
  elif dpkg --compare-versions "$getpatched_version" gt "$highest"; then
    ordering=newer
  elif dpkg --compare-versions "$getpatched_version" eq "$highest"; then
    ordering=equal
  else
    ordering=older
  fi
  printf 'PACKAGE\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$source" "$binary" "$getpatched_version" "${candidate:-(none)}" "${highest:-(none)}" "$ordering"
done < /audit/inputs.tsv
