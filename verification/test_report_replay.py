"""Nonpublishing replay contract, using inert metadata only."""
import sys
import json
import tempfile
import zipfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from report_replay import identify, changed, compare, replay, previous_pins


class Replay(unittest.TestCase):
    def setUp(self):
        self.recipe = dict(source="sample", target="debian-trixie-amd64", state="recipe",
                           commit="a"*40, version="2", baseVersion="1",
                           patches=[dict(sha256="b"*64, cves=["A","B"]), dict(sha256="c"*64, cves=[])])
        self.run = dict(id=45, run_attempt=2, head_sha="d"*40, head_branch="main",
                        display_title="Verification only sample on debian-trixie-amd64 at "+"a"*40,
                        path=".github/workflows/package-verification.yml", event="workflow_dispatch",
                        status="completed", conclusion="success",
                        repository=dict(full_name="getpatched/platform"),
                        head_repository=dict(full_name="getpatched/platform"))
        self.art = dict(id=67, name="verification-sample-debian-trixie-amd64-45-2",
                        expired=False, digest="sha256:"+"e"*64,
                        workflow_run=dict(id=45, head_sha="d"*40))

    def test_only_exact_completed_attempt_and_recipe(self):
        def check(run=self.run, artifacts=None, recipes=None):
            return identify(45, run, artifacts if artifacts is not None else [self.art],
                            recipes if recipes is not None else [self.recipe])
        pin, recipe = check()
        self.assertEqual((pin["attempt"], pin["artifact"], recipe), (2, 67, self.recipe))
        check(dict(self.run, display_title=self.run["display_title"]+" request 8-2"))
        for key, value in dict(id=4, head_branch="other", event="push", conclusion="failure",
                               head_repository=dict(full_name="other/platform"), run_attempt=1,
                               path="other", display_title=self.run["display_title"].replace("Verification only", "Verify")).items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(dict(self.run, **{key: value}))
        for arts in ([], [self.art]*2, [dict(self.art, expired=True)], [dict(self.art, digest="")],
                     [dict(self.art, workflow_run=dict(id=23, head_sha="d"*40))]):
            with self.assertRaises(ValueError):
                check(artifacts=arts)
        for recipes in ([], [self.recipe]*2, [dict(self.recipe, commit="f"*40)]):
            with self.assertRaises(ValueError):
                check(recipes=recipes)
        with patch("report_replay.require_fresh_attempt", side_effect=ValueError("hold")):
            with self.assertRaisesRegex(ValueError, "hold"):
                check()

    def test_queued_replay_cannot_accept_a_new_attempt(self):
        with patch("report_replay.github", return_value=self.run) as api:
            with self.assertRaisesRegex(ValueError, "attempt changed"):
                replay(45, expected_attempt=1)
            api.assert_called_once_with("repos/getpatched/platform/actions/runs/45")

    def test_changed_successes_only(self):
        pin = dict(run=1, conclusion="success")
        self.assertEqual(changed([pin], [pin, dict(run=2, conclusion="failure")]), [])
        self.assertEqual(changed([pin], [dict(pin, attempt=2)]), [1])
        self.assertEqual(changed([], [pin]), [1])

    def test_every_patch_and_version_is_bound(self):
        row = dict(self.recipe, checkedCves=["A", "B", "C"], patches=["b"*64,"c"*64], level="security-verified")
        compare(row, self.recipe, {"A","B"}, {"C"})
        for change in (dict(version="3"), dict(baseVersion="0"), dict(level="partial"),
                       dict(patches=row["patches"][::-1]), dict(patches=["b"*64])):
            with self.assertRaises(ValueError):
                compare(dict(row, **change), self.recipe, {"A","B"}, {"C"})
        for targets, followups in [({"A"}, {"C"}), ({"A","B"}, set()), ({"A","B"}, {"D"})]:
            with self.assertRaises(ValueError):
                compare(row, self.recipe, targets, followups)

    def test_push_uses_before_revision_even_for_multiple_commits(self):
        with patch("report_replay.subprocess.check_output", return_value=b"[]") as git:
            self.assertEqual(previous_pins("a"*40), [])
            self.assertEqual(git.call_args.args[0], ["git", "show", "a"*40+":verification/reviews.json"])
            with self.assertRaises(ValueError):
                previous_pins("HEAD^")

    def test_reviewed_replay_matches_retained_records(self):
        import report_replay as module
        pin, recipe = identify(45, self.run, [self.art], [self.recipe])
        row = dict(recipe, level="security-verified", patches=["b"*64,"c"*64], checkedCves=["A","B"])
        record = dict(runnerSha256="a"*64, policySha256="b"*64, scopeSha256="c"*64)
        def download(cmd, stdout, check):
            with zipfile.ZipFile(stdout, "w") as archive:
                archive.writestr("fixture.json", "{}")
        def api(path):
            if path.endswith("/45"):
                return self.run
            return dict(total_count=1, artifacts=[self.art])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"site").mkdir()
            (root/"site/recipes.json").write_text(json.dumps([recipe]))
            (root/"pins").write_text(json.dumps([dict(pin, **record)]))
            (root/"output").write_text(json.dumps(dict(targets=[row])))
            (root/"records").write_text(json.dumps(dict(targets=[record])))
            with patch.multiple(module, ROOT=root, PINS=root/"pins", OUTPUT=root/"output", RECORDS=root/"records",
                                github=api, reviewed_target=lambda p: dict(targetCves=["A","B"])), \
                 patch("report_replay.subprocess.run", side_effect=download), \
                 patch("report_replay.extract", return_value=(row,record)) as extract, \
                 patch("report_replay.validate_record") as validate:
                replay(45, reviewed=True)
                extract.assert_called_once()
                validate.assert_called_once()
                (root/"records").write_text(json.dumps(dict(targets=[])))
                with self.assertRaisesRegex(ValueError, "Review differs"):
                    replay(45, reviewed=True)
