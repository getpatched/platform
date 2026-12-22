#!/bin/bash
set -euo pipefail
ulimit -c 0
case "${3:-verify}" in
    verify|build-only) readonly mode="${3:-verify}" ;;
    *) echo "Invalid build mode" >&2; exit 2 ;;
esac
readonly build_root="${4:-/build}" jobs="${5:-1}"
case "$mode:$build_root:$jobs" in
    verify:/build:1|build-only:/build:[14]|build-only:/home/builder:[14]) ;;
    *) echo "Invalid build environment" >&2; exit 2 ;;
esac
trap 'chown -R "$1:$2" /output' EXIT
mkdir -p "$build_root" /output/source
descriptors=(/originals/*.dsc)
if [[ ${#descriptors[@]} -ne 1 || ! -f "${descriptors[0]}" ]]; then
  echo "Expected exactly one pinned Debian source descriptor" >&2
  exit 1
fi
cd /originals
dpkg-source -x "${descriptors[0]}" "$build_root"/source
cp /originals/*.orig.tar.* "$build_root"/
cd "$build_root"/source
target="$(python3 -c 'import json; print(json.load(open("/package-policy.json"))["targetId"])')"
python3 /materialize-package.py --recipe /recipe --source "$build_root"/source --target "$target" \
  --policy /package-policy.json --provenance /source-provenance.json \
  --source-provenance /output/source-provenance.json
dpkg-query -W -f='${binary:Package}\t${Version}\t${Architecture}\n' > /output/build-toolchain.tsv
if [[ "$mode" == verify ]]; then
    python3 /verification/regression.py --recipe /recipe --policy /output/package-policy.json --phase baseline --output /output/baseline-regression.json
fi
dpkg-source --before-build .
dpkg-source -b .
export DEB_BUILD_OPTIONS="check parallel=$jobs"
if [[ -f /test-assets/test-data.tar.gz ]]; then
    python3 -I /fixture_data.py "$target"
fi
dpkg-buildpackage -b -us -uc -j"$jobs"
config="/recipe/ci/$target/upstream-tests.json"
hook="/recipe/ci/$target/upstream.sh"
if [[ -f "$config" || -f "$hook" ]]; then
    dpkg-source --before-build .
    mkdir -p /reports
    if [[ -f "$config" ]]; then
        python3 /upstream_tests.py --config "$config" --report /reports/upstream-junit.xml
    else
        bash -euo pipefail "$hook"
    fi
    test -s /reports/upstream-junit.xml
    test ! -L /reports/upstream-junit.xml
    cp /reports/upstream-junit.xml /output/
fi
cp "$build_root"/*.buildinfo /output/
dpkg -i "$build_root"/*.deb
if [[ "$mode" == verify ]]; then
    python3 /verification/regression.py --recipe /recipe --policy /output/package-policy.json --phase patched --output /output/patched-regression.json
fi
base="$(python3 -c 'import json; print(json.load(open("/output/package-policy.json"))["baseVersion"])')"
expected="$(python3 -c 'import json; print(json.load(open("/output/package-policy.json"))["version"])')"
serial="$(python3 -c 'import json; print(json.load(open("/output/package-policy.json"))["releaseSerial"])')"
version="$(dpkg-parsechangelog -S Version)"
dpkg --compare-versions "$version" eq "$expected"
dpkg --compare-versions "$version" gt "$base"
next_version="$base+getpatched$((serial + 1))"
dpkg --compare-versions "$version" lt "$next_version"
printf '%s\n' "base < configured GetPatched release < next same-base release; ordering against vendor ESM remains unresolved" > /output/version-ordering.txt
cp "$build_root"/*.dsc "$build_root"/*.orig.tar.* "$build_root"/*.debian.tar.* /output/source/
python3 - "$build_root" <<'PY'
from pathlib import Path
import hashlib, json, subprocess, sys
policy=json.loads(Path('/output/package-policy.json').read_text())
files = []
for path in sorted(Path(sys.argv[1]).glob('*.deb')):
    identity = subprocess.check_output(['dpkg-deb','-f',str(path),'Package','Version','Architecture','Depends'],text=True)
    files.append({'name':path.name,'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'bytes':path.stat().st_size,'control':identity})
if not files: raise RuntimeError('No binary outputs')
manifest={
    'schemaVersion': 2,
    'purpose': 'unpublished build verification; binaries not exported',
    'source': policy['source'],
    'targetId': policy['targetId'],
    'sourceVersion': policy['baseVersion'],
    'version': policy['version'],
    'architecture': policy['architecture'],
    'packages': files,
}
Path('/output/binary-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
PY
