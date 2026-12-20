"""Contract tests for pinned package recipes and their source downloads."""
from io import BytesIO
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location("package_recipe", ROOT / "scripts/package_recipe.py")
RECIPE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RECIPE)
MATERIALIZER_SPEC = importlib.util.spec_from_file_location("materialize_package", ROOT / "verification/materialize-package.py")
MATERIALIZER = importlib.util.module_from_spec(MATERIALIZER_SPEC)
MATERIALIZER_SPEC.loader.exec_module(MATERIALIZER)
PLATFORM_CONFIG = json.loads((ROOT / "packages.json").read_text())


def digest(data):
    return hashlib.sha256(data).hexdigest()


class PackageRecipeContract(unittest.TestCase):
    def test_patch_applicability_supports_target_scoped_exact_and_debian_version_ranges(self):
        exact = {"target": "ubuntu-focal-amd64", "sourceVersion": "1.0-2"}
        self.assertTrue(RECIPE.patch_applies_to_version(exact, "ubuntu-focal-amd64", "1.0-2"))
        self.assertFalse(RECIPE.patch_applies_to_version(exact, "ubuntu-focal-arm64", "1.0-2"))
        self.assertFalse(RECIPE.patch_applies_to_version(exact, "ubuntu-focal-amd64", "1.0-3"))
        ranged = {"target": "debian-bookworm-arm64", "sourceVersionRange": {
            "minimum": "1.0-1", "minimumInclusive": True,
            "maximum": "1.0-3", "maximumInclusive": False,
        }}
        self.assertTrue(RECIPE.patch_applies_to_version(ranged, "debian-bookworm-arm64", "1.0-1"))
        self.assertTrue(RECIPE.patch_applies_to_version(ranged, "debian-bookworm-arm64", "1.0-2"))
        self.assertFalse(RECIPE.patch_applies_to_version(ranged, "debian-bookworm-arm64", "1.0-3"))
        self.assertFalse(RECIPE.patch_applies_to_version(ranged, "ubuntu-focal-amd64", "1.0-2"))

    def test_ubuntu_snapshot_source_host_is_approved_but_suffix_hosts_are_rejected(self):
        version = "1.1.0+dfsg.1-4.1ubuntu0.1"
        asset = {
            "name": f"libgit2_{version}.dsc",
            "url": f"https://snapshot.ubuntu.com/ubuntu/20261030T000000Z/pool/universe/libg/libgit2/libgit2_{version}.dsc",
            "sha256": "a" * 64,
            "bytes": 1,
        }
        self.assertEqual(
            RECIPE.validate_source_asset(asset, "libgit2", version, distribution="Ubuntu", descriptor=True),
            asset,
        )
        asset["url"] = asset["url"].replace("snapshot.ubuntu.com", "snapshot.ubuntu.com.example")
        with self.assertRaisesRegex(RuntimeError, "approved HTTPS Ubuntu source host"):
            RECIPE.validate_source_asset(asset, "libgit2", version, distribution="Ubuntu", descriptor=True)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="getpatched-recipe-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "patches").mkdir()
        (self.root / "tests/fixtures").mkdir(parents=True)
        (self.root / "LICENSES").mkdir()
        self.patch_bytes = b"diff --git a/libarchive/fix.c b/libarchive/fix.c\n"
        self.build_patch_bytes = b"diff --git a/libarchive/test.c b/libarchive/test.c\n"
        self.fixture_bytes = b"bounded\x00regression input\n"
        self.reference_bytes = b"upstream-style regression source\n"
        (self.root / "patches/fix.patch").write_bytes(self.patch_bytes)
        (self.root / "patches/build-test.patch").write_bytes(self.build_patch_bytes)
        (self.root / "tests/fixtures/input.bin").write_bytes(self.fixture_bytes)
        (self.root / "tests/fixtures/reference.c").write_bytes(self.reference_bytes)
        (self.root / "LICENSES/ubuntu-source-copyright").write_text("Copyright notice\n")
        (self.root / "LICENSE").write_text("MIT-authored materials only\n")
        (self.root / "LICENSES/GETPATCHED-EARLY-ACCESS-1.2.md").write_text("Early binary terms\n")
        (self.root / "README.md").write_text("Recipe test\n")

        central = PLATFORM_CONFIG["packages"]["libarchive"]["targets"]["ubuntu-focal-amd64"]
        source_version = central["baselineVersion"]
        descriptor_bytes = b"pinned descriptor fixture\n"
        orig_bytes = b"pinned original source fixture\n"
        debian_bytes = b"pinned Debian source fixture\n"
        self.source_bytes = {
            "https://launchpad.net/source/libarchive.dsc": descriptor_bytes,
            "https://launchpad.net/source/libarchive.orig.tar.gz": orig_bytes,
            "https://launchpad.net/source/libarchive.debian.tar.xz": debian_bytes,
        }
        self.manifest = {
            "schemaVersion": 2,
            "project": {"name": "GetPatched", "repository": "getpatched/packaging-libarchive"},
            "package": {
                "source": "libarchive",
                "copyrightFile": "LICENSES/ubuntu-source-copyright",
            },
            "targets": [{
                "id": "ubuntu-focal-amd64",
                "base": {"distribution": "Ubuntu", "release": "20.04", "codename": "focal", "sourcePocket": "updates", "architecture": "amd64"},
                "source": {
                    "format": "3.0 (quilt)",
                    "version": source_version,
                    "publication": "https://api.launchpad.net/source/libarchive",
                    "publishedAt": "2025-04-23T19:22:36+00:00",
                    "descriptor": {
                        "name": f"libarchive_{source_version}.dsc",
                        "url": "https://launchpad.net/source/libarchive.dsc",
                        "sha256": digest(descriptor_bytes),
                        "bytes": len(descriptor_bytes),
                    },
                    "files": [
                        {"name": "libarchive_3.4.0.orig.tar.gz", "role": "upstream-source", "url": "https://launchpad.net/source/libarchive.orig.tar.gz", "sha256": digest(orig_bytes), "bytes": len(orig_bytes)},
                        {"name": f"libarchive_{source_version}.debian.tar.xz", "role": "ubuntu-packaging", "url": "https://launchpad.net/source/libarchive.debian.tar.xz", "sha256": digest(debian_bytes), "bytes": len(debian_bytes)},
                    ],
                    "signatureVerification": {"verified": False, "note": "fixture"},
                },
                "supportedSourceVersions": [source_version],
                "packageVersion": source_version + "+getpatched1",
                "releaseSerial": 1,
                "changelog": {"distribution": "focal", "urgency": "medium", "maintainer": "GetPatched <packages@getpatched.dev>", "date": "Thu, 29 Oct 2026 00:00:00 +0000"},
                "binaryPackages": central["binaryPackages"],
                "patches": ["cve-2026-4111"],
                "buildPatches": ["test-zstd-size-tolerance"],
                "releaseAccess": {"policy": "public-after-checks", "sponsorDelayHours": 0,
                                  "sponsorEligibility": None, "earlyBinaryLicenseId": None,
                                  "publicContributionSpdx": "MIT", "earlyUse": ["private", "commercial"],
                                  "earlyRedistributionAllowed": False,
                                  "publicLicenseScope": "getpatched-authored-contributions-only"},
            }],
            "patchMetadata": "patches/metadata.json",
            "regressionTests": {"fixturesDirectory": "tests/fixtures", "runner": "getpatched/platform:verification/regression.py"},
            "licensing": {
                "publicContributionsSpdx": "MIT",
                "publicContributionsLicenseFile": "LICENSE",
                "earlyBinaryLicenseId": "LicenseRef-GetPatched-Early-Binary-1.2",
                "earlyBinaryTermsFile": "LICENSES/GETPATCHED-EARLY-ACCESS-1.2.md",
                "upstreamCopyrightFile": "LICENSES/ubuntu-source-copyright",
                "upstreamLicenses": "preserve",
            },
        }
        self.target = self.manifest["targets"][0]
        self.target["schemaVersion"] = 2
        (self.root / "targets/ubuntu").mkdir(parents=True)
        self.manifest["schemaVersion"] = 3
        self.manifest["targets"] = [{"id": self.target["id"], "file": "targets/ubuntu/focal-amd64.json"}]
        self.metadata = {"schemaVersion": 2, "patches": [{
            "id": "cve-2026-4111",
            "kind": "security",
            "file": "fix.patch",
            "sha256": digest(self.patch_bytes),
            "title": "Reject oversized RAR5 filter blocks",
            "cves": central["targetCves"],
            "upstream": {"repository": "https://github.com/libarchive/libarchive", "commit": "a" * 40, "url": "https://github.com/libarchive/libarchive/commit/" + "a" * 40},
            "appliesTo": [{"target": "ubuntu-focal-amd64", "sourceVersion": source_version}],
            "dep3": {"origin": "upstream", "forwarded": "not-needed", "lastUpdate": "2026-10-29"},
            "referenceFiles": [{"path": "tests/fixtures/reference.c", "sha256": digest(self.reference_bytes), "purpose": "review context"}],
            "tests": [{"id": "fixture-regression", "runner": "getpatched/platform:verification/regression.py", "fixtures": [{"path": "tests/fixtures/input.bin", "sha256": digest(self.fixture_bytes)}]}],
        }, {
            "id": "test-zstd-size-tolerance",
            "kind": "build-compatibility",
            "file": "build-test.patch",
            "sha256": digest(self.build_patch_bytes),
            "title": "Allow a two-byte Zstandard output variation in a tiny-input test",
            "cves": [],
            "appliesTo": [{"target": "ubuntu-focal-amd64", "sourceVersion": source_version}],
            "tests": [{"id": "upstream-test-suite", "runner": "debian/rules check", "expectation": "All upstream tests complete with the bounded output-size exception."}],
        }]}
        self._write_json(self.root / "targets/ubuntu/focal-amd64.json", self.target)
        self._write_json(self.root / "package-manifest.json", self.manifest)
        self._write_json(self.root / "patches/metadata.json", self.metadata)

    @staticmethod
    def _write_json(path, data):
        path.write_text(json.dumps(data, indent=2) + "\n")

    def test_exact_focal_target_and_patch_set_validate(self):
        recipe = RECIPE.load_recipe(self.root, PLATFORM_CONFIG)
        self.assertEqual(recipe["policy"]["source"], "libarchive")
        self.assertEqual(recipe["policy"]["version"], "3.4.0-2ubuntu1.5+getpatched1")
        self.assertEqual(recipe["policy"]["builderPackages"], ["libarchive-dev"])
        self.assertEqual(recipe["policy"]["regressionPackages"], ["libarchive-dev"])
        self.assertEqual(recipe["policy"]["candidateStatus"], recipe["central"]["candidateStatus"])
        self.assertEqual(recipe["policy"]["patches"], ["cve-2026-4111"])
        self.assertEqual(recipe["policy"]["buildPatches"], ["test-zstd-size-tolerance"])

    def test_shared_source_provenance_matches_full_recipe(self):
        recipe = RECIPE.load_recipe(self.root, PLATFORM_CONFIG)
        downloaded = [{key: item[key] for key in ("name", "bytes", "sha256")}
                      for item in [recipe["descriptor"], *recipe["sourceFiles"]]]
        args = self.root, recipe, "a" * 40, "b" * 64, downloaded
        source = self.target["source"]
        expected = {
            "schemaVersion": 1, "source": "libarchive", "targetId": "ubuntu-focal-amd64",
            "baseVersion": source["version"], "packageVersion": self.target["packageVersion"],
            "releaseSerial": 1, "recipeCommit": "a" * 40,
            "recipeManifestSha256": digest((self.root / "package-manifest.json").read_bytes()),
            "patchMetadataSha256": digest((self.root / "patches/metadata.json").read_bytes()),
            "platformPolicySha256": "b" * 64,
            "sourcePublication": source["publication"], "sourcePublishedAt": source["publishedAt"],
            "sourceDescriptor": source["descriptor"], "sourceFiles": source["files"],
            "downloadedSources": downloaded, "signatureVerification": source["signatureVerification"],
            "patches": [
                {"id": "cve-2026-4111", "kind": "security", "file": "fix.patch",
                 "sha256": digest(self.patch_bytes), "cves": self.metadata["patches"][0]["cves"],
                 "upstream": self.metadata["patches"][0]["upstream"], "sourceVersion": source["version"]},
                {"id": "test-zstd-size-tolerance", "kind": "build-compatibility", "file": "build-test.patch",
                 "sha256": digest(self.build_patch_bytes), "cves": [], "upstream": None,
                 "sourceVersion": source["version"]},
            ],
        }
        for assets in ([], [{"name": "sample"}]):
            record = RECIPE.build_source_provenance(*args, assets)
            fixture = {**expected, "testAssets": assets} if assets else expected
            self.assertEqual(json.dumps(record, indent=2), json.dumps(fixture, indent=2))

    def test_channel_only_recipe(self):
        from platform_policy import CHANNEL_ACCESS
        config = json.loads(json.dumps(PLATFORM_CONFIG))
        config["licenses"].pop("earlyBinary")
        config["licenses"]["channel"] = CHANNEL_ACCESS
        config["packages"]["libarchive"]["targets"][self.target["id"]]["releaseAccess"] = CHANNEL_ACCESS
        self.target["releaseAccess"] = CHANNEL_ACCESS
        self._write_json(self.root / "targets/ubuntu/focal-amd64.json", self.target)
        licenses = self.manifest["licensing"]
        licenses.pop("earlyBinaryLicenseId")
        legacy = self.root / licenses.pop("earlyBinaryTermsFile")
        licenses["channelTermsFile"] = CHANNEL_ACCESS["termsFile"]
        licenses["fileLicenses"] = [{"path": "patches/fix.patch", "spdx": "LGPL-2.0-or-later"}]
        self._write_json(self.root / "package-manifest.json", self.manifest)
        terms = self.root / CHANNEL_ACCESS["termsFile"]
        terms.write_bytes((ROOT / CHANNEL_ACCESS["termsFile"]).read_bytes())
        with self.assertRaisesRegex(RuntimeError, "channel terms conflict"):
            RECIPE.load_recipe(self.root, config)
        legacy.unlink()
        policy = RECIPE.load_recipe(self.root, config)["policy"]
        self.assertEqual(policy["sponsorDelayHours"], 168)
        self.assertIsNone(policy["earlyBinaryLicenseId"])
        terms.write_text("changed")
        with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
            RECIPE.load_recipe(self.root, config)

    def test_public_recipe_can_omit_sponsor_binary_terms(self):
        self.manifest["licensing"]["earlyBinaryLicenseId"] = None
        self.manifest["licensing"]["earlyBinaryTermsFile"] = None
        (self.root / "LICENSES/GETPATCHED-EARLY-ACCESS-1.2.md").unlink()
        self._write_json(self.root / "package-manifest.json", self.manifest)
        recipe = RECIPE.load_recipe(self.root, PLATFORM_CONFIG)
        self.assertEqual(recipe["policy"]["sponsorDelayHours"], 0)
        self.assertIsNone(recipe["policy"]["earlyBinaryLicenseId"])

    def test_per_file_license_declarations_validate_existing_paths_and_spdx(self):
        self.manifest["licensing"]["fileLicenses"] = [
            {"path": "patches/fix.patch", "spdx": "GPL-2.0-only"}
        ]
        self._write_json(self.root / "package-manifest.json", self.manifest)
        RECIPE.load_recipe(self.root, PLATFORM_CONFIG)
        self.manifest["licensing"]["fileLicenses"][0]["spdx"] = "Artistic-2.0"
        self._write_json(self.root / "package-manifest.json", self.manifest)
        RECIPE.load_recipe(self.root, PLATFORM_CONFIG)
        self.manifest["licensing"]["fileLicenses"][0]["path"] = "patches/missing.patch"
        self._write_json(self.root / "package-manifest.json", self.manifest)
        with self.assertRaisesRegex(RuntimeError, "Recipe file is missing"):
            RECIPE.load_recipe(self.root, PLATFORM_CONFIG)
        self.manifest["licensing"]["fileLicenses"][0] = {
            "path": "patches/fix.patch", "spdx": "NotARealLicense"
        }
        self._write_json(self.root / "package-manifest.json", self.manifest)
        with self.assertRaisesRegex(RuntimeError, "Per-file license declarations"):
            RECIPE.load_recipe(self.root, PLATFORM_CONFIG)

    def _load_with_file_licenses(self, declarations):
        self.manifest["licensing"]["fileLicenses"] = declarations
        self._write_json(self.root / "package-manifest.json", self.manifest)
        return RECIPE.load_recipe(self.root, PLATFORM_CONFIG)

    def test_legacy_license_file_and_null_license_file_remain_accepted(self):
        self._load_with_file_licenses([
            {"path": "patches/fix.patch", "spdx": "MIT", "licenseFile": "LICENSE"},
            {"path": "patches/build-test.patch", "spdx": "GPL-2.0-only", "licenseFile": None},
        ])
        self._load_with_file_licenses([])

    def test_perl_dual_license_identifiers_are_supported(self):
        for spdx in ("Artistic-1.0-Perl", "GPL-1.0-or-later"):
            with self.subTest(spdx=spdx):
                self._load_with_file_licenses([{"path": "patches/fix.patch", "spdx": spdx}])

    def test_mixed_license_expression_with_notices_validates(self):
        (self.root / "LICENSES/third-party-notice.txt").write_text("Embedded notice\n")
        self._load_with_file_licenses([{
            "path": "patches/fix.patch",
            "spdxExpression": "(Artistic-1.0-Perl OR GPL-1.0-or-later) AND Artistic-1.0-Perl",
            "licenseFile": "LICENSE",
            "notices": [{"licenseFile": "LICENSES/third-party-notice.txt", "scope": "embedded helper"}],
        }])
        for expression in (
            "Artistic-1.0-Perl OR GPL-1.0-or-later",
            "MIT AND (Artistic-1.0-Perl OR (GPL-1.0-or-later AND Artistic-2.0))",
        ):
            with self.subTest(expression=expression):
                self.assertTrue(RECIPE.validate_file_license_expression(expression))

    def test_malformed_or_disallowed_license_expressions_fail_closed(self):
        for expression in (
            "", "   ", "Artistic-1.0-Perl", "(Artistic-1.0-Perl)",
            "Artistic-1.0-Perl or GPL-1.0-or-later", "Artistic-1.0-Perl And MIT",
            "GPL-1.0+ OR Artistic-1.0-Perl", "GPL-2.0-only WITH Classpath-exception-2.0",
            "LicenseRef-Custom OR MIT", "NotARealLicense OR MIT", "GPL-1.0-or-later OR",
            "AND MIT", "MIT AND AND ISC", "MIT ISC", "(MIT OR ISC", "MIT OR ISC)",
            ")MIT OR ISC(", "() OR MIT", "MIT\tOR ISC", "MIT OR ISC; rm",
            "(" * 9 + "MIT OR ISC" + ")" * 9, " OR ".join(["MIT"] * 40), "M" * 300,
            None, 7, ["MIT"],
        ):
            with self.subTest(expression=expression):
                with self.assertRaisesRegex(RuntimeError, "Per-file license expression"):
                    RECIPE.validate_file_license_expression(expression)
        for expression in (
            "MIT AND(ISC OR MIT)", "(MIT OR ISC)AND MIT", "MIT  OR ISC", " MIT OR ISC",
            "MIT OR ISC ", "( MIT OR ISC) AND MIT", "(MIT OR ISC ) AND MIT",
        ):
            with self.subTest(expression=expression):
                with self.assertRaisesRegex(RuntimeError, "single spaces around AND/OR"):
                    RECIPE.validate_file_license_expression(expression)
        with self.assertRaisesRegex(RuntimeError, "single spaces around AND/OR"):
            self._load_with_file_licenses([{"path": "patches/fix.patch", "spdxExpression": "MIT AND(ISC OR MIT)"}])
        with self.assertRaisesRegex(RuntimeError, "unsupported operand"):
            self._load_with_file_licenses([{"path": "patches/fix.patch", "spdxExpression": "MIT OR Artistic-1.0"}])

    def test_declaration_needs_exactly_one_license_field_and_known_fields(self):
        for declaration, message in (
            ({"path": "patches/fix.patch"}, "exactly one of spdx or spdxExpression"),
            ({"path": "patches/fix.patch", "spdx": "MIT", "spdxExpression": "MIT OR ISC"},
             "exactly one of spdx or spdxExpression"),
            ({"path": "patches/fix.patch", "spdx": "MIT", "copyright": "x"}, "unknown fields: copyright"),
            ({"path": "", "spdx": "MIT"}, "Per-file license declarations"),
            ({"spdx": "MIT"}, "Per-file license declarations"),
            ("patches/fix.patch", "must be objects"),
        ):
            with self.subTest(declaration=declaration):
                with self.assertRaisesRegex(RuntimeError, message):
                    self._load_with_file_licenses([declaration])

    def test_duplicate_paths_and_missing_files_are_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "unique paths"):
            self._load_with_file_licenses([
                {"path": "patches/fix.patch", "spdx": "MIT"},
                {"path": "patches/fix.patch", "spdxExpression": "Artistic-1.0-Perl OR GPL-1.0-or-later"},
            ])
        for alias in ("./patches/fix.patch", "patches//fix.patch", "patches/./fix.patch"):
            with self.subTest(alias=alias):
                with self.assertRaisesRegex(RuntimeError, "unique paths"):
                    self._load_with_file_licenses([
                        {"path": "patches/fix.patch", "spdx": "MIT"},
                        {"path": alias, "spdx": "GPL-1.0-or-later"},
                    ])
        with self.assertRaisesRegex(RuntimeError, "Recipe file is missing"):
            self._load_with_file_licenses([{"path": "patches/fix.patch", "spdx": "MIT",
                                            "licenseFile": "LICENSES/missing.txt"}])
        with self.assertRaisesRegex(RuntimeError, "Recipe file is missing"):
            self._load_with_file_licenses([{"path": "patches/fix.patch", "spdx": "MIT", "notices": [
                {"licenseFile": "LICENSES/missing-notice.txt", "scope": "embedded helper"}]}])
        with self.assertRaisesRegex(RuntimeError, "Unsafe recipe path"):
            self._load_with_file_licenses([{"path": "patches/fix.patch", "spdx": "MIT", "notices": [
                {"licenseFile": "../LICENSE", "scope": "embedded helper"}]}])

    def test_malformed_notices_are_rejected(self):
        valid = {"licenseFile": "LICENSE", "scope": "embedded helper"}
        for notices, message in (
            ([], "non-empty list"),
            (valid, "non-empty list"),
            (["LICENSE"], "exactly licenseFile and scope"),
            ([{"licenseFile": "LICENSE"}], "exactly licenseFile and scope"),
            ([{**valid, "spdx": "MIT"}], "exactly licenseFile and scope"),
            ([{**valid, "scope": "  "}], "non-blank"),
            ([{**valid, "scope": 3}], "non-blank"),
            ([{**valid, "licenseFile": ""}], "non-empty relative strings"),
            ([{**valid, "licenseFile": None}], "non-empty relative strings"),
            ([valid, dict(valid)], "must not repeat"),
            ([valid, {**valid, "licenseFile": "./LICENSE"}], "must not repeat"),
        ):
            with self.subTest(notices=notices):
                with self.assertRaisesRegex(RuntimeError, message):
                    self._load_with_file_licenses([{"path": "patches/fix.patch", "spdx": "MIT", "notices": notices}])
        # The same notice file may cover different scopes.
        self._load_with_file_licenses([{"path": "patches/fix.patch", "spdx": "MIT", "notices": [
            valid, {"licenseFile": "./LICENSE", "scope": "second embedded helper"}]}])

    def test_schema_file_license_enum_matches_runtime_allowlist(self):
        schema = json.loads((ROOT / "schemas/package-manifest.schema.json").read_text())
        item = schema["properties"]["licensing"]["properties"]["fileLicenses"]["items"]
        enum = item["properties"]["spdx"]["enum"]
        self.assertEqual(len(enum), len(set(enum)))
        self.assertEqual(set(enum), RECIPE.SUPPORTED_FILE_LICENSE_IDS)
        self.assertEqual(set(item["properties"]), RECIPE.FILE_LICENSE_FIELDS)
        self.assertEqual(set(item["properties"]["notices"]["items"]["properties"]), RECIPE.NOTICE_FIELDS)
        self.assertEqual(item["properties"]["spdxExpression"]["maxLength"], RECIPE.MAX_LICENSE_EXPRESSION_CHARS)
        # Legacy null is accepted for the declaration licenseFile, never for notices.
        self.assertEqual(item["properties"]["licenseFile"], {"type": ["string", "null"]})
        self.assertEqual(item["properties"]["notices"]["items"]["properties"]["licenseFile"]["type"], "string")

    def test_build_compatibility_patch_cannot_claim_cves(self):
        self.metadata["patches"][1]["cves"] = ["CVE-2026-4111"]
        self._write_json(self.root / "patches/metadata.json", self.metadata)
        with self.assertRaisesRegex(RuntimeError, "Build patch .* list no CVEs"):
            RECIPE.load_recipe(self.root, PLATFORM_CONFIG)

    def test_build_compatibility_patch_requires_versioned_patch_metadata(self):
        self.metadata["schemaVersion"] = 1
        self._write_json(self.root / "patches/metadata.json", self.metadata)
        with self.assertRaisesRegex(RuntimeError, "Build-compatibility patches require patch metadata schemaVersion 2"):
            RECIPE.load_recipe(self.root, PLATFORM_CONFIG)

    def test_patch_and_fixture_checksums_are_enforced(self):
        (self.root / "patches/fix.patch").write_bytes(self.patch_bytes + b"changed")
        with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
            RECIPE.load_recipe(self.root, PLATFORM_CONFIG)
        (self.root / "patches/fix.patch").write_bytes(self.patch_bytes)
        (self.root / "tests/fixtures/input.bin").write_bytes(self.fixture_bytes + b"changed")
        with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
            RECIPE.load_recipe(self.root, PLATFORM_CONFIG)

    def test_ci_baseline_cannot_enter_release_verification(self):
        self.target["status"] = "ci-baseline"
        self._write_json(self.root / "targets/ubuntu/focal-amd64.json", self.target)
        with self.assertRaisesRegex(RuntimeError, "CI baseline recipes are not eligible for release verification"):
            RECIPE.load_recipe(self.root, PLATFORM_CONFIG)

    def test_source_version_must_match_the_public_candidate_exactly(self):
        self.target["source"]["version"] += "1"
        self._write_json(self.root / "targets/ubuntu/focal-amd64.json", self.target)
        with self.assertRaisesRegex(RuntimeError, "exact source version"):
            RECIPE.load_recipe(self.root, PLATFORM_CONFIG)

    def test_target_cves_must_match_the_reviewed_platform_policy(self):
        self.metadata["patches"][0]["cves"] = ["CVE-OTHER"]
        self._write_json(self.root / "patches/metadata.json", self.metadata)
        with self.assertRaisesRegex(RuntimeError, "target CVE policy"):
            RECIPE.load_recipe(self.root, PLATFORM_CONFIG)

    def test_security_patch_requires_full_upstream_commit_provenance(self):
        self.metadata["patches"][0]["upstream"]["commit"] = "short"
        self._write_json(self.root / "patches/metadata.json", self.metadata)
        with self.assertRaisesRegex(RuntimeError, "full commit"):
            RECIPE.load_recipe(self.root, PLATFORM_CONFIG)

    def test_source_archive_cannot_shadow_the_pinned_descriptor(self):
        source = self.target["source"]
        source["files"].append(dict(source["descriptor"]))
        self._write_json(self.root / "targets/ubuntu/focal-amd64.json", self.target)
        with self.assertRaisesRegex(RuntimeError, r"must not declare another \.dsc"):
            RECIPE.load_recipe(self.root, PLATFORM_CONFIG)

    def test_source_archive_downloads_are_size_and_hash_pinned(self):
        recipe = RECIPE.load_recipe(self.root, PLATFORM_CONFIG)
        with tempfile.TemporaryDirectory(prefix="getpatched-source-download-test-") as directory:
            def open_pinned(request, timeout):
                return BytesIO(self.source_bytes[request.full_url])

            with patch.object(RECIPE.urllib.request, "urlopen", side_effect=open_pinned):
                downloaded = RECIPE.download_source_assets(recipe, directory)
            self.assertEqual(len(downloaded), 3)
            for name, content in ((recipe["descriptor"]["name"], self.source_bytes[recipe["descriptor"]["url"]]),
                                  *((item["name"], self.source_bytes[item["url"]]) for item in recipe["sourceFiles"])):
                self.assertEqual((Path(directory) / name).read_bytes(), content)

    def test_source_archive_download_rejects_changed_bytes(self):
        recipe = RECIPE.load_recipe(self.root, PLATFORM_CONFIG)
        with tempfile.TemporaryDirectory(prefix="getpatched-source-download-test-") as directory:
            with patch.object(RECIPE.urllib.request, "urlopen", return_value=BytesIO(b"wrong")):
                with self.assertRaisesRegex(RuntimeError, "size or SHA-256 mismatch"):
                    RECIPE.download_source_assets(recipe, directory)

    def test_materializer_preserves_vendor_series_and_emits_recipe_metadata(self):
        source = self.root / "extracted-source"
        (source / "debian/source").mkdir(parents=True)
        (source / "debian/patches").mkdir()
        (source / "debian/tests/fixtures").mkdir(parents=True)
        (source / "debian/source/format").write_text("3.0 (quilt)\n")
        (source / "debian/patches/series").write_text("# Ubuntu patches\nvendor.patch -p1\n")
        (source / "debian/changelog").write_text(
            "libarchive (3.4.0-2ubuntu1.5) focal; urgency=medium\n\n"
            "  * Existing Ubuntu changelog entry.\n\n"
            " -- Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>  Wed, 23 Apr 2025 19:22:36 +0000\n"
        )
        recipe = RECIPE.load_recipe(self.root, PLATFORM_CONFIG)
        policy_path = self.root / "policy.json"
        policy_path.write_text(json.dumps(recipe["policy"]))
        provenance_path = self.root / "provenance.json"
        provenance_path.write_text(json.dumps({"source": "libarchive", "recipeCommit": "a" * 40}))
        source_provenance_path = self.root / "output-source-provenance.json"
        arguments = [
            "materialize-package.py", "--recipe", str(self.root), "--source", str(source),
            "--target", "ubuntu-focal-amd64", "--policy", str(policy_path),
            "--provenance", str(provenance_path), "--source-provenance", str(source_provenance_path),
        ]
        with patch("sys.argv", arguments):
            MATERIALIZER.main()

        series = (source / "debian/patches/series").read_text()
        self.assertEqual(series, "# Ubuntu patches\nvendor.patch -p1\nfix.patch\nbuild-test.patch\n")
        self.assertEqual((source / "debian/patches/fix.patch").read_bytes(), self.patch_bytes)
        self.assertEqual((source / "debian/patches/build-test.patch").read_bytes(), self.build_patch_bytes)
        self.assertEqual((source / "debian/tests/fixtures/input.bin").read_bytes(), self.fixture_bytes)
        self.assertEqual((source / "debian/tests/fixtures/reference.c").read_bytes(), self.reference_bytes)
        self.assertEqual((source / "debian/source/include-binaries").read_text(), "debian/tests/fixtures/input.bin\n")
        self.assertTrue((source / "debian/getpatched/package-manifest.json").is_file())
        self.assertTrue((source / "debian/getpatched/patches.json").is_file())
        self.assertTrue((source / "debian/getpatched/release-policy.json").is_file())
        self.assertEqual(json.loads(source_provenance_path.read_text())["recipeCommit"], "a" * 40)
        changelog = (source / "debian/changelog").read_text()
        self.assertTrue(changelog.startswith("libarchive (3.4.0-2ubuntu1.5+getpatched1) focal; urgency=medium\n"))
        self.assertIn("CVE-2026-4111", changelog)
        self.assertIn("test-only build compatibility patch", changelog)
        self.assertIn("Existing Ubuntu changelog entry.", changelog)

    def test_materializer_keeps_mutable_platform_policy_out_of_source_archive(self):
        outputs = []
        provenance = {
            "schemaVersion": 1,
            "source": "libarchive",
            "recipeCommit": "a" * 40,
            "platformPolicySha256": "1" * 64,
            "sourceDescriptor": {"name": "libarchive.dsc", "sha256": "2" * 64},
        }
        recipe = RECIPE.load_recipe(self.root, PLATFORM_CONFIG)
        recipe["policy"]["candidateStatus"] = "first-policy-state"
        recipe["policy"]["advisoryPackagesByCve"] = {"CVE-2026-4111": ["libarchive-dev"]}
        for index, policy_hash in enumerate(("1" * 64, "3" * 64)):
            with tempfile.TemporaryDirectory(prefix="getpatched-policy-stability-") as directory:
                root = Path(directory)
                source = root / "source"
                (source / "debian/source").mkdir(parents=True)
                (source / "debian/patches").mkdir()
                (source / "debian/source/format").write_text("3.0 (quilt)\n")
                (source / "debian/changelog").write_text(
                    "libarchive (3.4.0-2ubuntu1.5) focal; urgency=medium\n\n"
                    "  * Existing entry.\n\n"
                    " -- Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>  Wed, 23 Apr 2025 19:22:36 +0000\n"
                )
                current_policy = {
                    **recipe["policy"],
                    "candidateStatus": f"policy-state-{index}",
                    "advisoryPackagesByCve": {"CVE-2026-4111": [f"binary-{index}"]},
                }
                (root / "policy.json").write_text(json.dumps(current_policy))
                current_provenance = {**provenance, "platformPolicySha256": policy_hash}
                (root / "provenance.json").write_text(json.dumps(current_provenance))
                arguments = [
                    "materialize-package.py", "--recipe", str(self.root), "--source", str(source),
                    "--target", "ubuntu-focal-amd64", "--policy", str(root / "policy.json"),
                    "--provenance", str(root / "provenance.json"),
                    "--source-provenance", str(root / "source-provenance.json"),
                ]
                with patch("sys.argv", arguments):
                    MATERIALIZER.main()
                embedded = source / "debian/getpatched"
                outputs.append(((embedded / "release-policy.json").read_bytes(),
                                (embedded / "source-provenance.json").read_bytes()))
                external = json.loads((root / "source-provenance.json").read_text())
                self.assertEqual(external["platformPolicySha256"], policy_hash)
        self.assertEqual(outputs[0], outputs[1])


class PopplerRecipeContract(unittest.TestCase):
    def test_focal_recipe_pins_source_patch_licensing_and_public_access(self):
        root = ROOT / "packaging-poppler"
        if not root.is_dir():
            root = ROOT.parent / "packaging-poppler"
        recipe = RECIPE.load_recipe(root, PLATFORM_CONFIG, "ubuntu-focal-amd64")
        self.assertEqual(recipe["policy"]["source"], "poppler")
        self.assertEqual(recipe["policy"]["baseVersion"], "0.86.1-0ubuntu1.7")
        self.assertEqual(recipe["policy"]["version"], "0.86.1-0ubuntu1.7+getpatched1")
        self.assertEqual(recipe["policy"]["targetCves"], ["CVE-2025-52885"])
        self.assertEqual(recipe["policy"]["sponsorDelayHours"], 0)
        self.assertEqual(recipe["patchesById"]["cve-2025-52885-focal"]["upstream"]["commit"],
                         "4ce27cc826bf90cc8dbbd8a8c87bd913cccd7ec0")


if __name__ == "__main__":
    unittest.main()
