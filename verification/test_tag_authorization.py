"""Exercise delegated tag approval without GitHub writes or signing keys."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))


class TagAuthorization(unittest.TestCase):
    def setUp(self):
        self.target = "ubuntu-focal-amd64"
        self.commit = "a"*40
        self.sha = "b"*40
        self.url = "https://github.com/getpatched/packaging-tiff/actions/runs/42/attempts/1"
        self.run = dict(id=45, run_attempt=1, path=".github/workflows/package-tag.yml",
                        event="workflow_dispatch", head_sha=self.sha, head_branch="main",
                        display_title=f"Package signing tag · {self.target} · {self.commit} · {self.url}",
                        actor=dict(login="marktopper"), triggering_actor=dict(login="marktopper"),
                        repository=dict(full_name="getpatched/platform"),
                        head_repository=dict(full_name="getpatched/platform"), status="waiting")

    def test_only_exact_first_attempt_can_use_delegation(self):
        import tag_authorization as auth
        def verify(**change):
            auth.check_run(dict(self.run, **change), 45, self.sha, self.url, self.target, self.commit, "sign")
        verify()
        for change in (dict(head_sha="c"*40), dict(head_branch="other"), dict(event="pull_request"),
                       dict(run_attempt=2), dict(id=46), dict(actor=dict(login="other")),
                       dict(triggering_actor=dict(login="other")), dict(path="other.yml"),
                       dict(display_title=self.run["display_title"].replace("42", "41")),
                       dict(status="completed"), dict(head_repository=dict(full_name="other/repo"))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify(**change)

    def test_waiting_job_must_be_only_the_pinned_reviewer_and_environment(self):
        import tag_authorization as auth
        env = dict(name=auth.ENV, id=321, can_admins_bypass=False,
                   deployment_branch_policy=dict(custom_branch_policies=True, protected_branches=False))
        branches = dict(total_count=1, branch_policies=[dict(name="main", type="branch")])
        p = dict(environment=dict(id=321, name=auth.ENV), current_user_can_approve=True,
                 reviewers=[dict(type="User", reviewer=dict(login="marktopper"))])
        self.assertEqual(auth.deployment(env, branches, [p]), 321)
        for settings, policies, jobs in [
            (dict(env, can_admins_bypass=True), branches, [p]), (env, branches, [p, p]),
            (env, dict(branches, total_count=2), [p]), (env, branches, [dict(p, reviewers=[])]),
            (env, branches, [dict(p, environment=dict(id=42, name=auth.ENV))]),
            (env, branches, [dict(p, current_user_can_approve=False)])]:
            with self.assertRaises(ValueError):
                auth.deployment(settings, policies, jobs)

    def test_create_once_without_replacing_concurrent_approval(self):
        import tag_authorization as auth
        key = "getpatched/packaging-tiff@" + "c"*40
        writes = []
        def create(name, value):
            writes.append((name, value))
        auth.record(key, iter([None, key]).__next__, create)
        auth.record(key, lambda: key, create)
        with self.assertRaises(ValueError):
            auth.record(key, lambda: "another release", create)
        self.assertEqual(writes, [(auth.VARIABLE, key)])
        with self.assertRaises(ValueError):
            auth.record(key, iter([None, "changed"]).__next__, create)

    def test_artifact_must_match_exact_verified_git_object_and_tagger(self):
        import tag_authorization as auth
        from package_tag import tag_payload
        import hashlib
        meta = dict(repository="getpatched/packaging-tiff", tag="getpatched/ubuntu-focal-amd64/1",
                    commit=self.commit)
        raw = tag_payload(meta, 1700000000) + b"-----BEGIN PGP SIGNATURE-----\nfixture"
        oid = hashlib.sha1(f"tag {len(raw)}\0".encode()+raw).hexdigest()
        ref = dict(ref="refs/tags/"+meta["tag"], object=dict(type="tag", sha=oid))
        info = dict(sha=oid, tag=meta["tag"], object=dict(type="commit", sha=self.commit),
                    tagger=dict(email="test@example.com"), verification=dict(verified=True, reason="valid"))
        who = dict(oid=oid, name=meta["tag"], tagger=dict(email="test@example.com", user=dict(login="marktopper")))
        self.assertEqual(auth.match_object(meta, raw, ref, info, who), meta["repository"]+"@"+oid)
        for obj, data, actor in [(raw+b"changed", info, who), (raw, dict(info, verification=dict(verified=False)), who),
                                 (raw, dict(info, object=dict(type="commit", sha="d"*40)), who),
                                 (raw, info, dict(who, tagger=dict(user=dict(login="somebody"),email="test@example.com")))]:
            with self.assertRaises(ValueError):
                auth.match_object(meta, obj, ref, data, actor)
        with self.assertRaises(ValueError):
            auth.match_object(dict(meta, repository="getpatched/packaging-other"), raw, ref, info, who)

    def test_index_environment_must_be_main_branch_only_before_write(self):
        import tag_authorization as auth
        from unittest.mock import patch
        env = dict(name="getpatched-index-build",
                   deployment_branch_policy=dict(custom_branch_policies=True, protected_branches=False))
        policy = dict(total_count=1, branch_policies=[dict(name="main", type="branch")])
        with patch.object(auth, "post") as write, patch.object(auth, "slot", return_value=None):
            for bad in [dict(policy, total_count=2),
                        dict(policy, branch_policies=[dict(name="main", type="tag")]),
                        dict(policy, branch_policies=[dict(name="*", type="branch")])]:
                with patch.object(auth, "github", side_effect=[env, bad]), self.assertRaises(ValueError):
                    auth.record_protected("getpatched/packaging-tiff@"+"c"*40)
            write.assert_not_called()
