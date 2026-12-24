import json
import sys
import unittest
from copy import deepcopy
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
import importlib.util

sys.path.insert(0, str(ROOT / "scripts"))
from platform_policy import apt_inrelease_checksums, apt_source_list, package_archive_profile, package_target_policy, target_profile, target_source_branch
_SCAN_SPEC = importlib.util.spec_from_file_location("getpatched_scan", ROOT / "scripts/getpatched-scan.py")
_SCAN = importlib.util.module_from_spec(_SCAN_SPEC)
_SCAN_SPEC.loader.exec_module(_SCAN)
debian_version_compare = _SCAN.debian_version_compare


class PublicCatalogueContract(unittest.TestCase):
    def test_debian_queue_requires_exact_independent_pass_before_release(self):
        from build_getpatched_advisory_feed import build_feed
        from release_merge import readiness
        policy = json.loads((ROOT / "packages.json").read_text())
        live = build_feed(policy)
        for source, suites in {"curl": ["trixie"], "expat": ["bookworm", "trixie"],
                               "python-msgpack": ["bookworm", "trixie"], "libarchive": ["trixie"],
                               "libxml2": ["bookworm", "trixie"]}.items():
            for suite in suites:
                target = f"debian-{suite}-amd64"
                with self.subTest(source=source, target=target):
                    config = package_target_policy(policy, source, target)
                    self.assertEqual(config["releaseAccess"]["policy"], "public-after-checks")
                    if config["candidateStatus"] != "unverified-development-candidate":
                        self.assertTrue(any(r["source"] == source and r["target"] == target
                                            and r["version"] == config["packageVersion"] and r["level"] == "security-verified"
                                            for r in json.loads((ROOT / "site/verification-status.json").read_text())["targets"]))
                        continue
                    with self.assertRaisesRegex(ValueError, "Publication disabled"):
                        readiness(policy, dict(package=source, target_id=target, source_commit="a" * 40))
                    def scope(feed):
                        return {v["id"] for v in feed["vulns"] for a in v["affected"]
                                if a["ecosystem_specific"]["target_id"] == target
                                and a["database_specific"]["source_package"] == source}
                    self.assertFalse(scope(live))
                    self.assertEqual(scope(build_feed(policy, {(source, target)})), set(config["targetCves"]))

    def test_policy_schema_declares_regression_only_packages(self):
        schema = json.loads((ROOT / "schemas/platform-policy.schema.json").read_text())
        policy = json.loads((ROOT / "packages.json").read_text())
        definition = schema["$defs"]["packageTarget"]["properties"]["regressionPackages"]
        self.assertEqual(definition["type"], "array")
        self.assertTrue(definition["uniqueItems"])
        self.assertEqual(definition["items"]["type"], "string")
        self.assertEqual(definition["items"]["pattern"], "^[a-z0-9][a-z0-9+.-]*$")
        for package in policy["packages"].values():
            for target in package["targets"].values():
                names = target.get("regressionPackages", [])
                self.assertIsInstance(names, list)
                self.assertEqual(len(names), len(set(names)))
                for name in names:
                    self.assertRegex(name, definition["items"]["pattern"])

    def test_tiff_regression_packages_include_development_headers_for_all_configured_targets(self):
        platform = json.loads((ROOT / "packages.json").read_text())
        for target_id, target in platform["packages"]["tiff"]["targets"].items():
            abi_package = "libtiffxx5" if target_id == "ubuntu-focal-amd64" else "libtiffxx6"
            expected = ["libtiff-dev", abi_package]
            self.assertEqual(target["regressionPackages"], expected)
            self.assertNotIn("libtiff-dev", target["binaryPackages"])
            self.assertNotIn(abi_package, target["binaryPackages"])

    def test_tiff_trixie_publishes_runtime_library_required_by_tools_dependency(self):
        platform = json.loads((ROOT / "packages.json").read_text())
        target = platform["packages"]["tiff"]["targets"]["debian-trixie-amd64"]
        self.assertIn("libtiff6", target["binaryPackages"])
        self.assertEqual(target["advisoryPackages"], ["libtiff-tools"])

    def test_ubuntu_snapshot_source_list_emits_one_suite_per_apt_line(self):
        platform = json.loads((ROOT / "packages.json").read_text())
        profile = target_profile(platform, "ubuntu-focal-amd64")
        self.assertEqual(target_source_branch(platform, "ubuntu-focal-amd64"), "getpatched/focal")
        lines = apt_source_list(profile).splitlines()
        self.assertEqual(len(lines), 6)
        for suite in ("focal", "focal-updates", "focal-security"):
            for kind in ("deb", "deb-src"):
                self.assertIn(
                    f"{kind} [arch=amd64] https://snapshot.ubuntu.com/ubuntu/20261025T000000Z/ {suite} main universe restricted multiverse",
                    lines,
                )

    def test_debian_arm64_target_profile_generates_architecture_scoped_sources_without_enabling_publication(self):
        platform = deepcopy(json.loads((ROOT / "packages.json").read_text()))
        target_id = "debian-bookworm-arm64"
        platform["targets"][target_id] = {
            "distribution": "Debian", "releaseVersion": "12", "codename": "bookworm",
            "architecture": "arm64", "sourceBranch": "getpatched/bookworm",
            "advisoryEcosystem": "Debian:12", "packageEcosystem": "Debian",
            "build": {"runner": "ubuntu-24.04-arm", "containerPlatform": "linux/arm64"},
            "repository": {"enabled": False}, "archiveSnapshot": "20261025T000000Z",
            "baseImage": "debian:12@sha256:" + "a" * 64,
            "aptSources": [{"type": "both", "uri": "https://snapshot.debian.org/archive/debian/20261025T000000Z/",
                            "suites": ["bookworm", "bookworm-updates", "bookworm-security"], "components": ["main"]}],
        }
        profile = target_profile(platform, target_id)
        self.assertFalse(profile["repository"]["enabled"])
        self.assertIn("[arch=arm64 check-valid-until=no] https://snapshot.debian.org/archive/debian/20261025T000000Z/", apt_source_list(profile))

    def test_debian_fastly_snapshot_mirror_is_allowed_and_keeps_snapshot_pinned(self):
        platform = deepcopy(json.loads((ROOT / "packages.json").read_text()))
        profile = platform["targets"]["debian-trixie-amd64"]
        profile["aptSources"][0]["uri"] = profile["aptSources"][0]["uri"].replace(
            "snapshot.debian.org", "snapshot-fastly.debian.org"
        )
        resolved = target_profile(platform, "debian-trixie-amd64")
        self.assertTrue(all("20261030T000000Z" in source["uri"] for source in resolved["aptSources"]))
        self.assertIn("snapshot-fastly.debian.org", apt_source_list(resolved))

        profile["aptSources"][0]["uri"] = profile["aptSources"][0]["uri"].replace(
            "20261030T000000Z", "20261031T000000Z"
        )
        with self.assertRaises(ValueError):
            target_profile(platform, "debian-trixie-amd64")

    def test_bookworm_tiff_uses_exact_package_archives_without_changing_poppler(self):
        platform = json.loads((ROOT / "packages.json").read_text())
        target_id = "debian-bookworm-amd64"
        shared = target_profile(platform, target_id)
        tiff_policy = package_target_policy(platform, "tiff", target_id)
        tiff = package_archive_profile(shared, tiff_policy)
        tiff_sources = apt_source_list(tiff)
        self.assertIn("/archive/debian/20261203T204948Z/ bookworm main", tiff_sources)
        self.assertIn("/archive/debian-security/20261203T232339Z/ bookworm-security main", tiff_sources)
        checksums = apt_inrelease_checksums(tiff).splitlines()
        self.assertEqual(len(checksums), 3)
        self.assertIn(
            tiff_policy["archiveInReleaseSha256"]["bookworm-security"]
            + "  /var/lib/apt/lists/snapshot-fastly.debian.org_archive_debian-security_"
              "20261203T232339Z_dists_bookworm-security_InRelease",
            checksums,
        )
        for suite in ("bookworm", "trixie"):
            self.assertTrue(platform["targets"][f"debian-{suite}-amd64"]["repository"]["enabled"])
        self.assertEqual(tiff_policy["candidateStatus"], "development-verified-production-release-pending")
        poppler = package_archive_profile(shared, package_target_policy(platform, "poppler", target_id))
        self.assertIn("/archive/debian/20261030T000000Z/ bookworm main", apt_source_list(poppler))
        self.assertIn("/archive/debian-security/20261030T000000Z/ bookworm-security main", apt_source_list(poppler))
        self.assertEqual(apt_inrelease_checksums(poppler), "")

    def test_package_archive_overrides_require_both_canonical_debian_snapshots(self):
        platform = json.loads((ROOT / "packages.json").read_text())
        target_id = "debian-bookworm-amd64"
        policy = platform["packages"]["tiff"]["targets"][target_id]
        snapshots = policy["archiveSnapshots"]
        for invalid in (None, {"debian": snapshots["debian"]}, dict(snapshots, debian="latest")):
            with self.subTest(invalid=invalid):
                policy["archiveSnapshots"] = invalid
                with self.assertRaisesRegex(ValueError, "must pin both"):
                    package_target_policy(platform, "tiff", target_id)
        policy["archiveSnapshots"] = snapshots
        digests = policy["archiveInReleaseSha256"]
        policy["archiveInReleaseSha256"] = {"bookworm": digests["bookworm"]}
        with self.assertRaisesRegex(ValueError, "must pin each selected APT suite"):
            package_target_policy(platform, "tiff", target_id)
        policy["archiveInReleaseSha256"] = digests
        profile = platform["targets"][target_id]
        profile["aptSources"][1]["uri"] += "?mirror=latest"
        with self.assertRaisesRegex(ValueError, "canonical Debian"):
            package_target_policy(platform, "tiff", target_id)

    def test_all_distribution_snapshot_sources_require_https(self):
        platform = json.loads((ROOT / "packages.json").read_text())
        for target_id in platform["targets"]:
            sources = apt_source_list(target_profile(platform, target_id))
            self.assertNotIn("http://", sources, target_id)
            self.assertIn("https://", sources, target_id)
        for filename in ("packaging.Containerfile", "baseline.Containerfile", "patched-scan.Containerfile"):
            containerfile = (ROOT / "build" / filename).read_text()
            self.assertIn("# syntax=docker/dockerfile:1.7", containerfile)
            self.assertIn("RUN --mount=type=secret,id=runner-ca", containerfile)
            self.assertIn("/etc/ssl/certs/ca-certificates.crt", containerfile)
            self.assertIn("chmod 0644 /etc/ssl/certs/ca-certificates.crt", containerfile)
            self.assertIn('Acquire::https::CAInfo "/etc/ssl/certs/ca-certificates.crt"', containerfile)
        build_script = (ROOT / "scripts/build-package.py").read_text()
        self.assertIn("ca_secret_args, ca_bundle_sha256, ca_bundle_source = runner_ca_bundle()", build_script)
        self.assertIn("*ca_secret_args", build_script)
        self.assertIn('"runnerCaBundleSha256": ca_bundle_sha256', build_script)

        baseline_script = (ROOT / "scripts/run-baseline.py").read_text()
        self.assertIn("*ca_secret_args", baseline_script)
        self.assertIn('"runnerCaBundleSource": ca_bundle_source', baseline_script)
        self.assertIn('"runnerCaBundleSha256": ca_bundle_sha256', baseline_script)

        client_script = (ROOT / "scripts/test-apt-repository.py").read_text()
        self.assertIn("*ca_secret_args", client_script)
        self.assertIn('"runnerCaBundleSource": ca_bundle_source', client_script)
        self.assertIn('"runnerCaBundleSha256": ca_bundle_sha256', client_script)
        self.assertIn('Acquire::https::CAInfo "/etc/ssl/certs/ca-certificates.crt"', client_script)
        self.assertIn("chmod 0644 /etc/ssl/certs/ca-certificates.crt", client_script)

        untrusted_debian = json.loads(json.dumps(platform))
        untrusted_debian["targets"]["debian-trixie-amd64"]["aptSources"][0]["uri"] = (
            "http://mirror.example.invalid/debian/20261030T000000Z/"
        )
        with self.assertRaises(ValueError):
            target_profile(untrusted_debian, "debian-trixie-amd64")

        insecure_ubuntu = json.loads(json.dumps(platform))
        insecure_ubuntu["targets"]["ubuntu-focal-amd64"]["aptSources"][0]["uri"] = (
            "http://snapshot.ubuntu.com/ubuntu/20261025T000000Z/"
        )
        with self.assertRaises(ValueError):
            target_profile(insecure_ubuntu, "ubuntu-focal-amd64")

    def test_build_and_baseline_images_use_target_scoped_binary_package_names(self):
        platform = json.loads((ROOT / "packages.json").read_text())
        jammy = package_target_policy(platform, "libgit2", "ubuntu-jammy-amd64")
        self.assertEqual(jammy["binaryPackages"][0], "libgit2-1.1")
        self.assertEqual(package_target_policy(platform, "libxml2", "ubuntu-focal-amd64")["builderPackages"], ["libxml2-dev"])
        self.assertEqual(package_target_policy(platform, "libarchive", "ubuntu-focal-amd64")["builderPackages"], ["libarchive-dev"])
        self.assertEqual(package_target_policy(platform, "libarchive", "ubuntu-focal-amd64")["regressionPackages"], ["libarchive-dev"])
        for filename in ("packaging.Containerfile", "baseline.Containerfile", "patched-scan.Containerfile"):
            containerfile = (ROOT / "build" / filename).read_text()
            self.assertIn("ARG BINARY_PACKAGES", containerfile)
            self.assertNotIn('case "$SOURCE_PACKAGE" in', containerfile)
            if filename == "packaging.Containerfile":
                self.assertIn("ARG BUILDER_PACKAGES", containerfile)
                self.assertIn('install_packages="$BINARY_PACKAGES $BUILDER_PACKAGES"', containerfile)
                self.assertIn("for binary in $install_packages; do", containerfile)
            else:
                self.assertIn("for binary in $BINARY_PACKAGES; do", containerfile)
                self.assertIn("ARG REGRESSION_PACKAGES", containerfile)
        build_script = (ROOT / "scripts/build-package.py").read_text()
        baseline_script = (ROOT / "scripts/run-baseline.py").read_text()
        self.assertIn('"BINARY_PACKAGES=" + " ".join(policy["binaryPackages"])', build_script)
        self.assertIn('"BUILDER_PACKAGES=" + " ".join(policy["builderPackages"])', build_script)
        self.assertEqual(
            build_script.count('"BINARY_PACKAGES=" + " ".join(expected["binaryPackages"])'),
            2,
        )
        self.assertIn('"BINARY_PACKAGES=" + " ".join(package["binaryPackages"])', baseline_script)
        regression = (ROOT / "verification/regression.py").read_text()
        self.assertIn('installed_name = binary_packages[0]', regression)
        self.assertNotIn('"libgit2": "libgit2-28"', regression)
        invalid = deepcopy(platform)
        invalid["packages"]["libgit2"]["targets"]["ubuntu-jammy-amd64"]["builderPackages"] = ["bad package"]
        with self.assertRaisesRegex(ValueError, "invalid builder package scope"):
            package_target_policy(invalid, "libgit2", "ubuntu-jammy-amd64")
        invalid["packages"]["libgit2"]["targets"]["ubuntu-jammy-amd64"]["builderPackages"] = []
        invalid["packages"]["libgit2"]["targets"]["ubuntu-jammy-amd64"]["regressionPackages"] = ["bad package"]
        with self.assertRaisesRegex(ValueError, "invalid regression package scope"):
            package_target_policy(invalid, "libgit2", "ubuntu-jammy-amd64")

    def test_target_recipe_branch_rejects_untrusted_ref_syntax(self):
        platform = deepcopy(json.loads((ROOT / "packages.json").read_text()))
        platform["targets"]["ubuntu-focal-amd64"]["sourceBranch"] = "getpatched/../main"
        with self.assertRaisesRegex(ValueError, "valid getpatched/\\* source branch"):
            target_profile(platform, "ubuntu-focal-amd64")

    def test_package_ecosystem_override_must_match_target_distribution_and_release(self):
        platform = deepcopy(json.loads((ROOT / "packages.json").read_text()))
        target = "ubuntu-focal-amd64"
        policy = platform["packages"]["libpng1.6"]["targets"][target]
        policy["packageEcosystem"] = "Ubuntu:20.04:LTS"
        self.assertEqual(package_target_policy(platform, "libpng1.6", target)["packageEcosystem"], "Ubuntu:20.04:LTS")

        policy["packageEcosystem"] = "Ubuntu:22.04:LTS"
        with self.assertRaisesRegex(ValueError, "valid package ecosystem"):
            package_target_policy(platform, "libpng1.6", target)

    def test_libpng_followup_assessment_records_nonaffected_baseline_and_scan_policy(self):
        platform = deepcopy(json.loads((ROOT / "packages.json").read_text()))
        target_id = "ubuntu-focal-amd64"
        policy = platform["packages"]["libpng1.6"]["targets"][target_id]
        assessment = policy["followUpAssessments"]["CVE-2026-22695"]
        self.assertEqual(assessment["baselineApplicability"], "not-affected")
        self.assertEqual(assessment["candidateDisposition"], "fixed-in-backport")
        self.assertEqual(assessment["introducedBy"], "218612ddd6b17944e21eda56caf8b4bf7779d1ea")
        self.assertEqual(assessment["fixedBy"], "e4f7ad4ea2a471776c81dda4846b7691925d9786")
        self.assertIn("scanner absence alone is not remediation evidence", assessment["scannerTreatment"])
        self.assertEqual(package_target_policy(platform, "libpng1.6", target_id)["followUpAssessments"],
                         policy["followUpAssessments"])
        policy["followUpAssessments"]["CVE-2026-22695"]["fixedBy"] = "not-a-commit"
        with self.assertRaisesRegex(ValueError, "invalid follow-up CVE assessment"):
            package_target_policy(platform, "libpng1.6", target_id)

        policy["followUpAssessments"] = {}
        policy["packageEcosystem"] = "Untrusted:Canary"
        with self.assertRaisesRegex(ValueError, "valid package ecosystem"):
            package_target_policy(platform, "libpng1.6", target_id)

    def test_catalogue_matches_release_policy_without_claiming_public_downloads(self):
        platform = json.loads((ROOT / "packages.json").read_text())
        catalogue = json.loads((ROOT / "site/catalogue.json").read_text())
        entries = {item["source"]: item for item in catalogue["packages"]}
        self.assertNotIn("debian-trixie-amd64", platform["packages"]["c-ares"]["targets"])
        self.assertNotIn("debian-trixie-amd64", entries["c-ares"]["targets"])
        expected_catalogue = {
            source for source, record in platform["packages"].items()
            if any(target.get("candidateStatus", "").startswith("development-verified")
                   for target in record["targets"].values())
        }
        self.assertEqual(set(entries), expected_catalogue)
        self.assertEqual(expected_catalogue, {"libxml2", "libarchive", "libgit2", "poppler", "c-ares", "brotli", "tiff"})
        feed = json.loads((ROOT / "advisories/getpatched-osv.json").read_text())
        cares_advisory = next(item for item in feed["vulns"] if item["id"] == "CVE-2026-69184")
        cares_targets = {
            item["ecosystem_specific"]["target_id"]
            for item in cares_advisory["affected"]
            if item["database_specific"].get("source_package") == "c-ares"
        }
        self.assertEqual(cares_targets, {"ubuntu-focal-amd64"})
        self.assertIn("libpng1.6", set(platform["packages"]) - set(entries))
        self.assertNotIn("libgit2", set(platform["packages"]) - set(entries))
        self.assertIn("ubuntu-jammy-amd64", entries["libgit2"]["targets"])
        jammy = entries["libgit2"]["targets"]["ubuntu-jammy-amd64"]
        self.assertEqual(jammy["verification"], "https://github.com/getpatched/platform/actions/runs/41167536831")
        self.assertEqual(
            {patch["slug"] for patch in jammy["patches"]},
            {"cve-2026-53584-jammy", "cve-2026-53585-jammy", "cve-2026-53586-jammy"},
        )
        self.assertEqual(
            {vulnerability["slug"] for vulnerability in jammy["vulnerabilities"]},
            {"cve-2026-53584", "cve-2026-53585", "cve-2026-53586"},
        )
        self.assertNotIn("poppler", set(platform["packages"]) - set(entries))
        self.assertEqual(catalogue["schemaVersion"], 3)
        self.assertEqual(set(catalogue["targets"]), set(platform["targets"]))
        for target_id, target in platform["targets"].items():
            profile = target_profile(platform, target_id)
            self.assertEqual(catalogue["targets"][target_id]["codename"], profile["codename"])
            self.assertEqual(catalogue["targets"][target_id]["architecture"], profile["architecture"])
        for source, entry_package in entries.items():
            package = platform["packages"][source]
            expected_targets = {
                target_id for target_id, policy in package["targets"].items()
                if policy.get("candidateStatus", "").startswith("development-verified")
            }
            self.assertEqual(set(entry_package["targets"]), expected_targets)
            for target_id, entry in entry_package["targets"].items():
                policy = package["targets"][target_id]
                access = policy["releaseAccess"]
                self.assertEqual(entry["version"], policy["packageVersion"])
                old_version = policy["baselineVersion"]
                self.assertLess(debian_version_compare(old_version, entry["version"]), 0)
                self.assertEqual(entry["cves"], policy["targetCves"])
                self.assertEqual(entry["delayHours"], access["sponsorDelayHours"])
                self.assertEqual(entry["access"], "sponsor" if access["sponsorDelayHours"] else "public")
                self.assertEqual(entry["sponsorEligibility"], access["sponsorEligibility"])
                if access["sponsorDelayHours"] == 168:
                    self.assertEqual(access["sponsorEligibility"], "any-active-individual-github-sponsorship-tier")
                self.assertEqual(entry["publicContributionSpdx"], "MIT")
                self.assertEqual(access["earlyUse"], ["private", "commercial"])
                self.assertFalse(access["earlyRedistributionAllowed"])
                self.assertEqual(access["publicLicenseScope"], "getpatched-authored-contributions-only")
                self.assertEqual(entry["earlyUse"], access["earlyUse"])
                self.assertEqual(entry["earlyRedistributionAllowed"], access["earlyRedistributionAllowed"])
                self.assertEqual(entry["earlyBinaryLicenseId"], access["earlyBinaryLicenseId"])
                self.assertEqual(entry["publicLicenseScope"], access["publicLicenseScope"])
                self.assertEqual(entry["earlyRedistributionAllowed"], False)
                self.assertEqual(entry["status"], policy["candidateStatus"])
                expected_run = {
                    ("libxml2", "ubuntu-focal-amd64"): "40899705050",
                    ("libarchive", "ubuntu-focal-amd64"): "40899709850",
                    ("libgit2", "ubuntu-focal-amd64"): "41162605227",
                    ("libgit2", "ubuntu-jammy-amd64"): "41167536831",
                    ("poppler", "ubuntu-focal-amd64"): "41149614570",
                    ("poppler", "debian-bookworm-amd64"): "41518910177",
                    ("poppler", "debian-trixie-amd64"): "41531130479",
                    ("c-ares", "ubuntu-focal-amd64"): "41492142682",
                    ("brotli", "ubuntu-focal-amd64"): "41492184315",
                    ("tiff", "ubuntu-focal-amd64"): "49071853680",
                    ("tiff", "debian-bookworm-amd64"): "49081658157",
                    ("tiff", "debian-trixie-amd64"): "49071861821",
                }[(source, target_id)]
                self.assertEqual(entry["verification"], f"https://github.com/getpatched/platform/actions/runs/{expected_run}")
                self.assertEqual(
                    entry.get("ubuntuProEsmCompatibility", "not-applicable" if target_id.startswith("debian-") else "not-tested-out-of-scope"),
                    policy.get("ubuntuProEsmCompatibility", "not-applicable" if target_id.startswith("debian-") else "not-tested-out-of-scope"),
                )
                self.assertNotIn("verificationUrl", entry)
                self.assertTrue(entry["sourceUrl"].startswith(f"https://github.com/getpatched/packaging-{source}/tree/"))
                self.assertTrue(entry["patchUrl"].startswith(f"https://github.com/getpatched/packaging-{source}/blob/"))
                branch = target_profile(platform, target_id)["sourceBranch"]
                self.assertEqual(entry["testsUrl"], f"https://github.com/getpatched/packaging-{source}/tree/{branch}/tests")
                self.assertEqual(entry["releasesUrl"], f"https://github.com/getpatched/packaging-{source}/releases")
                if (source, target_id) in {
                    ("libarchive", "ubuntu-focal-amd64"),
                    ("libgit2", "ubuntu-focal-amd64"),
                    ("libgit2", "ubuntu-jammy-amd64"),
                    ("poppler", "ubuntu-focal-amd64"),
                    ("poppler", "debian-bookworm-amd64"),
                    ("poppler", "debian-trixie-amd64"),
                    ("tiff", "ubuntu-focal-amd64"),
                    ("tiff", "debian-bookworm-amd64"),
                    ("tiff", "debian-trixie-amd64"),
                    ("libxml2", "ubuntu-focal-amd64"),
                }:
                    self.assertEqual(entry["releaseStatus"], "Published in the public signed APT repository")
                elif policy["candidateStatus"] == "development-verified-sponsor-flow-pending":
                    self.assertEqual(entry["releaseStatus"], "No production release; sponsor flow verification pending")
                else:
                    self.assertEqual(entry["releaseStatus"], "No production release")

        home = (ROOT / "site/index.html").read_text()
        self.assertIn('href="/releases"', home)
        self.assertIn('id="recent"', home)
        self.assertIn('aria-label="Pause animation"', home)
        page = (ROOT / "site/releases.html").read_text()
        self.assertIn('id="verification-overview"', page)
        self.assertEqual(page.count("<table "), 1)
        self.assertNotIn("data-release-table", page)
        self.assertNotIn('id="process"', page)
        for link in (home, page):
            self.assertIn('href="/method"', link)
        for group in ("all", "released", "public", "sponsor", "publication", "verification", "blocked", "baseline", "archive"):
            self.assertEqual(page.count(f'data-filter="{group}"'), 1)
        method = (ROOT / "site/method.html").read_text()
        self.assertIn('id="process"', method)
        self.assertIn('id="about"', method)
        self.assertIn("Security verification also requires installed regressions, paired scans and signed APT checks", method)
        self.assertIn("release links for published versions", method)
        self.assertIn("docs/verification-status.md", method)
        self.assertIn("Ubuntu Pro/ESM compatibility is not tested or supported", method)
        self.assertIn("For verified candidates, each row links to its source, patch, regression tests and release history", method)
        self.assertNotIn("Debian Trixie c-ares", page)
        self.assertIn("Any sponsor delay starts only after sponsor publication", method)
        self.assertIn("temporary signed APT client smoke test", method)
        app = (ROOT / "site/catalogue.js").read_text()
        self.assertIn("Hosted build, CVE scans, installed regressions and signed-client checks required", app)
        self.assertIn("Hosted verification passed", app)
        self.assertNotIn("item.verificationUrl", app)
        for label in ("Source", "Patch", "Tests", "Releases"):
            self.assertIn(f">{label} ↗</a>", app)
        for field in ("patchUrl", "testsUrl", "releasesUrl", "releaseStatus"):
            self.assertIn(f"item.{field}", app)
        self.assertIn("Any active individual GitHub Sponsors tier, no minimum · eligible for public release after ${escapeHtml(item.delayHours)} hours", app)
        self.assertNotIn("Public 168 hours after sponsor release", app)
        self.assertIn("open the public package source repositories on GitHub", page)
        self.assertNotIn("browse the public package repositories directly", page)
        self.assertIn('"/api/public-releases"', app)
        self.assertIn('"/api/community-evidence"', app)
        self.assertNotIn('"02"', page)
        self.assertNotIn('"01"', page)


if __name__ == "__main__":
    unittest.main()
