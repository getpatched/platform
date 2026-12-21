#!/usr/bin/env python3
"""Build the deterministic OSV-format feed for tested GetPatched target backports."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from platform_policy import package_ecosystem, package_target_policy, target_profile

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ROOT / "packages.json"
OUTPUT = ROOT / "advisories" / "getpatched-osv.json"
SUMMARIES = {
    # https://ubuntu.com/security/CVE-2026-129975
    "CVE-2026-129975": "GPGME may free a buffer twice during error cleanup",
    "CVE-2026-113351": "expat: Preserve allocation accounting across parser resets",
    "CVE-2026-117610": "expat: Handle empty non-final input in external entity subparsers",
    "CVE-2026-16517": "libarchive: Avoid signed overflow in encrypted ZIP size calculations",
    "CVE-2026-41080": "expat: Use a full 128-bit SipHash secret for XML hash-flooding protection",
    "CVE-2026-57585": "python-msgpack: Clear Unpacker state after decode errors",
    "CVE-2026-6653": "libxml2: Preserve parameter entity input ownership at parser EOF",
    "CVE-2026-76781": "libxml2: Ignore XML catalog nextCatalog entries without a catalog attribute",
    "CVE-2026-86141": "libxml2: Check regexp string duplication before using it",
    "CVE-2026-86144": "libxml2: Propagate parser security flags through XInclude APIs",
    "CVE-2026-94266": "curl: Strip credentials from CURLINFO_EFFECTIVE_URL",
    "CVE-2025-49794": "libxml2 XPath Schematron use-after-free in Ubuntu Focal packages",
    "CVE-2025-49796": "libxml2 Schematron name-element memory corruption in Ubuntu Focal packages",
    "CVE-2026-4111": "libarchive RAR5 decompression infinite loop in Ubuntu Focal packages",
    "CVE-2025-65018": "libpng simplified API buffer overflow when converting interlaced 16-bit images to 8-bit output",
    "CVE-2026-22695": "libpng simplified API heap buffer over-read for padded or negative row strides",
    "CVE-2026-22801": "libpng simplified write API row-stride integer truncation",
    "CVE-2026-53584": "libgit2 submodule path traversal can write outside a repository worktree",
    "CVE-2026-53585": "libgit2 delta object size header can trigger excessive memory allocation",
    "CVE-2026-53586": "libgit2 HTTP redirect authentication can disclose credentials to another host",
    "CVE-2025-61144": "tiffcrop out-of-bounds read while producing level-2 debug output",
    "CVE-2025-61143": "tiffcrop null-pointer read when debug logging follows output-open failure",
    "CVE-2026-52490": "tiffcrop subdivision-count overflow bypasses the configured section limit",
    "CVE-2026-12912": "libtiff PixarLog ABGR decoding writes beyond a strip output buffer",
    "CVE-2026-18495": "tiff2pdf truncates a BigTIFF strip length and reads beyond its allocation",
    "CVE-2025-52885": "Poppler structure-tree use-after-free on duplicate parent-tree keys",
    "CVE-2026-107705": "Poppler revision 6 PDF password-length stack buffer overflow",
    "CVE-2026-69184": "c-ares CPU exhaustion from unbounded DNS compression-pointer chains",
    "CVE-2026-111497": "Brotli decoder out-of-bounds write on invalid block switches",
}
SEVERITIES = {
    "CVE-2026-69184": "HIGH",
    "CVE-2026-111497": "CRITICAL",
}
LAST_MODIFIED = {
    "CVE-2026-129975": "2026-12-20T11:02:38Z",
    "default": "2026-10-30T05:38:23Z",
    "CVE-2026-69184": "2026-12-10T15:03:29Z",
    "CVE-2025-61144": "2026-12-14T11:13:48Z",
    "CVE-2026-52490": "2026-12-14T11:13:48Z",
}


def build_feed(config, verified_candidates=frozenset()):
    grouped = {}
    for source, package_record in sorted(config["packages"].items()):
      for target_id in sorted(package_record["targets"]):
        package = package_target_policy(config, source, target_id)
        profile = target_profile(config, target_id)
        baseline = package["baselineVersion"]
        fixed = package["packageVersion"]
        vendor_fixed = package.get("vendorFixedVersions", [])
        candidate_status = package.get("candidateStatus", "unverified")
        candidate_preverified = candidate_status.startswith("development-verified")
        candidate_verified = candidate_preverified or (source, target_id) in verified_candidates
        if not candidate_verified:
            continue
        if (source, target_id) in verified_candidates and not candidate_preverified:
            candidate_status = "development-verified-production-release-pending"
        for cve in sorted(package["targetCves"]):
            if cve not in SUMMARIES:
                raise ValueError(f"no reviewed advisory summary for {cve}")
            advisory = grouped.setdefault(cve, {
                "schema_version": "1.6.0", "id": cve,
                "modified": LAST_MODIFIED.get(cve, LAST_MODIFIED["default"]),
                "summary": SUMMARIES[cve],
                "details": "GetPatched records exact affected package versions and exact reviewed fixes per distribution, release, and architecture. A new target or fixed package version is accepted only after its own build and regression evidence.",
                "affected": [], "references": [],
                "database_specific": {
                    "severity": SEVERITIES.get(cve, "MEDIUM"),
                    "verification_status": "development-verified-production-release-pending",
                },
            })
            advisory["affected"].extend({
                "package": {"ecosystem": package_ecosystem(config, source, target_id), "name": binary},
                "versions": [baseline],
                "ecosystem_specific": {
                    "distribution": profile["distribution"], "release": profile["codename"],
                    "architecture": profile["architecture"], "target_id": target_id, "source_package": source,
                },
                "database_specific": {
                    "target_id": target_id, "source_package": source,
                    "candidate_version": fixed, "candidate_status": candidate_status,
                    "getpatched_fixed_version": fixed if candidate_verified else None,
                    "vendor_fixed_versions": vendor_fixed,
                    "fixed_versions": [fixed, *vendor_fixed] if candidate_verified else vendor_fixed,
                },
            } for binary in sorted(package["advisoryPackagesByCve"][cve]))
            reference = {"type": "ADVISORY", "url": package.get("advisories", {}).get(cve, package["advisory"])}
            if reference not in advisory["references"]:
                advisory["references"].append(reference)
    return {"schema_version": "1.6.0", "vulns": [grouped[key] for key in sorted(grouped)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=PACKAGES)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    feed = build_feed(config)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(feed, indent=2, sort_keys=True) + "\n")
    print(f"wrote {len(feed['vulns'])} GetPatched advisories to {args.output}")


if __name__ == "__main__":
    main()
