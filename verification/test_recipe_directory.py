import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


class RecipeDirectory(unittest.TestCase):
    def test_only_the_superseded_imagemagick_revision_is_retired(self):
        import hashlib
        from recipe_directory import collect_target
        key = "debian-trixie-amd64"
        profile = json.loads((ROOT / "packages.json").read_text())["targets"][key]
        base = "8:7.1.1.43+dfsg1-1+deb13u13"
        sample = dict(id="sample", kind="security", file="sample.patch", title="Example",
                      sha256=hashlib.sha256(b"example").hexdigest(), cves=["CVE-2025-10001"],
                      appliesTo=[dict(target=key, sourceVersion=base)])
        for serial, expected in [(2, "retired"), (3, "recipe")]:
            target = dict(id=key, source={"version": base}, releaseSerial=serial,
                          packageVersion=f"{base}+getpatched{serial}", patches=["sample"],
                          base=dict(profile, release=profile["releaseVersion"]), supportedSourceVersions=[base])
            row = collect_target("imagemagick", profile, profile["sourceBranch"], "a" * 40, target,
                                 {"patches": [sample]}, lambda _: b"example")
            self.assertEqual(row["state"], expected)

    def test_template_and_uninitialized_copies_do_not_become_packages(self):
        import subprocess
        import tempfile
        from recipe_directory import generate, git
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "packaging-example"
            repo.mkdir()
            git(repo, "init", "-q", "-b", "main")

            def commit():
                git(repo, "add", ".")
                git(repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "commit", "-q", "--no-gpg-sign", "-m", "fixture")

            marker = repo / ".getpatched-template"
            marker.write_text("getpatched/packaging-template/v1\n")
            commit()
            listing = "packaging-template main\npackaging-example main"
            with self.assertRaisesRegex(ValueError, "Empty public inventory"):
                generate(root, listing, False)
            git(repo, "branch", "getpatched/jammy")
            with self.assertRaises(subprocess.CalledProcessError):
                generate(root, listing, False)
            git(repo, "branch", "-d", "getpatched/jammy")
            marker.write_text("unexpected")
            commit()
            with self.assertRaises(subprocess.CalledProcessError):
                generate(root, listing, False)
            marker.write_text("getpatched/packaging-template/v1\n")
            commit()
            from unittest.mock import patch
            fixtures = root / "policy"
            (fixtures / "site").mkdir(parents=True)
            (fixtures / "site/recipe-removals.json").write_text("[]")
            for packages, rows in [({"example": {}}, []), ({}, [{"source": "example"}])]:
                (fixtures / "packages.json").write_text(json.dumps({"packages": packages, "targets": {}}))
                (fixtures / "site/recipes.json").write_text(json.dumps(rows))
                with patch("recipe_directory.ROOT", fixtures), self.assertRaises(subprocess.CalledProcessError):
                    generate(root, listing, False)
            (repo / "package-manifest.json").write_text("invalid")
            commit()
            with self.assertRaises(json.JSONDecodeError):
                generate(root, listing, False)

    def test_public_snapshot(self):
        rows = json.loads((ROOT / "site/recipes.json").read_text())
        by_key = {(row["source"], row["target"]): row for row in rows}
        self.assertEqual(len(by_key), len(rows))
        self.assertGreaterEqual(len({row["source"] for row in rows}), 17)
        self.assertEqual(by_key["c-ares", "debian-trixie-amd64"]["state"], "retired")
        self.assertEqual(by_key["imagemagick", "debian-trixie-amd64"]["state"], "retired")
        self.assertEqual(by_key["apache2", "debian-trixie-amd64"]["state"], "baseline")
        self.assertEqual(by_key["expat", "debian-bookworm-amd64"]["branch"], "getpatched/debian-bookworm")
        for row in rows:
            if row["state"] == "unselected":
                self.assertIsNone(row["target"])
                for patch in row["patches"]:
                    self.assertRegex(patch["commit"], r"^[0-9a-f]{40}$")
                continue
            self.assertRegex(row["commit"], r"^[0-9a-f]{40}$")
            self.assertIn(row["state"], ("baseline", "recipe", "retired"))
            self.assertEqual(bool(row["patches"]), row["state"] != "baseline")
            self.assertNotIn("verification", row)
            self.assertNotIn("releaseStatus", row)
        for package in json.loads((ROOT / "site/catalogue.json").read_text())["packages"]:
            for target in package["targets"]:
                self.assertEqual(by_key[package["source"], target]["state"], "recipe")

    def test_retired_versions_stay_visible_outside_current_policy(self):
        from recipe_directory import RETIRED_VERSIONS
        policy = json.loads((ROOT / "packages.json").read_text())["packages"]
        rows = json.loads((ROOT / "site/recipes.json").read_text())
        for source, target, version in RETIRED_VERSIONS:
            with self.subTest(source=source, target=target):
                current = policy.get(source, {}).get("targets", {}).get(target, {})
                self.assertNotEqual(current.get("packageVersion"), version)
                for row in rows:
                    if (row["source"], row["target"], row.get("version")) == (source, target, version):
                        self.assertEqual(row["state"], "retired")
                        self.assertTrue(row["patches"])

    def test_patch_file_integrity_and_source_selection(self):
        from recipe_directory import collect_target
        import hashlib
        profile = dict(distribution="Debian", codename="bookworm", architecture="amd64", releaseVersion="12")
        target = dict(id="debian-bookworm-amd64", base=dict(**profile, release="12"), patches=["fix"],
                      source={"version": "1"}, supportedSourceVersions=["1"], packageVersion="1+getpatched1",
                      releaseSerial=1)
        patch = dict(id="fix", kind="security", file="fix.patch", title="Example", cves=["CVE-2026-1234"],
                     sha256=hashlib.sha256(b"content").hexdigest(),
                     appliesTo=[dict(target=target["id"], sourceVersion="1")])
        args = ("example", profile, "main", "a" * 40, target, {"patches": [patch]})
        self.assertEqual(collect_target(*args, lambda path: b"content")["state"], "recipe")
        for bad in ["12", {"1": True}, [], ["1", "1"], [1], ["11"]]:
            with self.assertRaises(ValueError):
                collect_target(source="example", profile=profile, branch="main", commit="a" * 40,
                               target=dict(target, supportedSourceVersions=bad), metadata=args[-1],
                               read=lambda path: b"content")
        with self.assertRaisesRegex(ValueError, "Invalid patch file"):
            collect_target(*args, lambda path: b"modified")
        patch["appliesTo"][0]["sourceVersion"] = "2"
        with self.assertRaisesRegex(ValueError, "invalid patch"):
            collect_target(*args, lambda path: b"content")
        patch["appliesTo"] = [dict(target=target["id"], sourceVersionRange=dict(
            maximum="bad/version", maximumInclusive=True))]
        with self.assertRaisesRegex(ValueError, "Invalid source version"):
            collect_target(*args, lambda path: b"content")
        target["status"] = "ci-baseline"
        with self.assertRaisesRegex(ValueError, "inconsistent patch"):
            collect_target(*args, lambda path: b"content")

    def test_patch_kind_controls_cve_requirements(self):
        import hashlib
        from recipe_directory import patch_summary
        patch = dict(id="fix", kind="security", file="fix.patch", title="Example",
                     sha256=hashlib.sha256(b"content").hexdigest())
        for cves in (None, [], ["not a CVE"], "CVE-2026-1234"):
            with self.assertRaises(ValueError):
                patch_summary(dict(**patch, cves=cves), lambda path: b"content")
        with self.assertRaises(ValueError):
            patch_summary(patch, lambda path: b"content")
        patch["kind"] = "build-compatibility"
        with self.assertRaises(ValueError):
            patch_summary(dict(**patch, cves=["CVE-2026-1234"]), lambda path: b"content")

    def test_preferred_branch_replaces_default_but_keeps_other_patch_bytes(self):
        import hashlib
        import tempfile
        from recipe_directory import git, inventory
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "packaging-example"
            repo.mkdir()
            git(repo, "init", "-q", "-b", "main")
            key = "debian-bookworm-amd64"
            profile = json.loads((ROOT / "packages.json").read_text())["targets"][key]
            path = "targets/debian/bookworm-amd64.json"

            def write(name, data):
                dest = repo / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(json.dumps(data))

            write("package-manifest.json", dict(
                schemaVersion=3, project={"repository": "getpatched/packaging-example"},
                package={"source": "example"}, patchMetadata="patches/metadata.json",
                targets=[dict(id=key, file=path)]))
            write(".github/workflows/package-ci.yml", {})
            write(path, dict(schemaVersion=2, id=key, base=dict(**profile, release="12"), patches=["fix"],
                             source={"version": "1"}, supportedSourceVersions=["1"],
                             packageVersion="1+getpatched1", releaseSerial=1))

            def revision(content):
                digest = hashlib.sha256(content).hexdigest()
                write("patches/metadata.json", {"schemaVersion": 3, "patches": [dict(
                    id="fix", kind="security", file="fix.patch", title="Example",
                    cves=["CVE-2026-1234"], sha256=digest, appliesTo=[dict(target=key, sourceVersion="1")])]})
                (repo / "patches/fix.patch").write_bytes(content)
                git(repo, "add", ".")
                git(repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "commit", "-q", "--no-gpg-sign", "-m", "fixture")
                return digest

            old = revision(b"original")
            from recipe_directory import generate
            snapshot = generate(Path(tmp), "packaging-template main\npackaging-example main", False)
            self.assertEqual([row["source"] for row in json.loads(snapshot)], ["example"])
            fallback, = inventory(repo, "main", {key: profile})
            self.assertEqual(fallback["branch"], "main")
            git(repo, "checkout", "-q", "-b", profile["sourceBranch"])
            new = revision(b"updated")
            current, history = inventory(repo, "main", {key: profile})
            self.assertEqual(current["branch"], profile["sourceBranch"])
            self.assertEqual(current["patches"][0]["sha256"], new)
            self.assertEqual(history["state"], "unselected")
            self.assertEqual(history["patches"][0]["sha256"], old)
            self.assertEqual(history["patches"][0]["commit"], fallback["commit"])
            invalid = json.loads((repo / path).read_text())
            write(path, dict(invalid, schemaVersion=99))
            revision(b"invalid")
            with self.assertRaises(ValueError):
                inventory(repo, "main", {key: profile})
            manifest = json.loads((repo / "package-manifest.json").read_text())
            write("package-manifest.json", dict(manifest, targets=[]))
            revision(b"removed")
            with self.assertRaises(ValueError):
                inventory(repo, "main", {key: profile}, ["other/" + key])
            archived, = inventory(repo, "main", {key: profile}, ["example/" + key])
            self.assertEqual(archived["state"], "unselected")
