"""Exercise tag preparation without GitHub writes or production credentials."""
from pathlib import Path
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


class TagSigning(unittest.TestCase):
    def test_only_exact_ready_targets_and_current_builds(self):
        import package_tag as tag
        import release_merge
        r = dict(target="ubuntu-focal-amd64", commit="c"*40, version="1.0+getpatched1")
        proof = dict(package="tiff", source_commit=r["commit"], target_id=r["target"], attempt=1)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "packages.json").write_text(json.dumps({"targets": {r["target"]: {"sourceBranch": "getpatched/focal"}}}))
        with patch.object(tag, "ROOT", root), patch.object(release_merge, "ROOT", root), \
                patch.object(tag, "readiness", return_value=dict(proof=proof, version=r["version"])), \
                patch.object(tag, "resolve", return_value=proof), patch.object(tag, "verification_run"), \
                patch.object(tag, "branch", return_value=r["commit"]), patch.object(tag, "require_unpublished"):
            tip = r["commit"]
            default = "main"
            changes = False
            def api(path):
                if path == "repos/getpatched/packaging-tiff":
                    return {"default_branch": default}
                if "/branches/" in path:
                    return dict(name="getpatched/focal", protected=True, commit=dict(sha=tip))
                if "/compare/" in path:
                    return dict(status="ahead", merge_base_commit=dict(sha=r["commit"]))
                if "/trees/" in path:
                    return dict(truncated=False, tree=[
                        dict(path="requests", mode="040000", sha=path[-40:]),
                        dict(path="patches", mode="040000", sha=path[-40:] if changes else r["commit"])])
                if "/matching-refs/" in path:
                    return []
                self.assertIn("/actions/runs/", path)
                return dict(created_at=tag.datetime.now(tag.timezone.utc).isoformat(),
                            run_attempt=1, head_sha=r["commit"], status="completed", conclusion="success")
            def prepare(commit, getter=api):
                return tag.prepare("https://github.com/getpatched/packaging-tiff/actions/runs/49069989797/attempts/1",
                                   r["target"], commit, getter)
            deployed = self.enterContext(patch.object(tag, "require_deployed"))
            self.assertEqual(prepare(r["commit"])["tag"], "getpatched/" + r["target"] + "/" + r["version"])
            deployed.assert_called_once()
            with patch.object(tag, "require_deployed", side_effect=ValueError("Invalid attestation")):
                with self.assertRaisesRegex(ValueError, "Invalid attestation"):
                    prepare(r["commit"])
            with self.assertRaises(ValueError):
                prepare("a"*40)
            with self.assertRaises(ValueError):
                prepare(r["commit"], lambda p: dict(api(p), created_at="2020-01-01T00:00:00Z"))
            for change in (dict(run_attempt=2), dict(head_sha="d"*40),
                           dict(status="in_progress"), dict(conclusion="failure")):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    prepare(r["commit"], lambda p: dict(api(p), **change) if "/actions/runs/" in p else api(p))
            with patch.object(tag, "readiness", return_value=dict(proof=proof, version="1~invalid")), \
                    self.assertRaises(ValueError):
                prepare(r["commit"])
            with self.assertRaises(ValueError):
                prepare(r["commit"], lambda p: [{"ref": "refs/tags/getpatched/"+r["target"]+"/"+r["version"]}]
                        if "/matching-refs/" in p else api(p))
            sibling = "refs/tags/getpatched/" + r["target"] + "/" + r["version"] + "0"
            self.assertEqual(prepare(r["commit"], lambda p: [{"ref": sibling}] if "/matching-refs/" in p
                                     else api(p))["commit"], r["commit"])
            tip = "b"*40
            with patch.object(tag, "branch", return_value=tip):
                with self.assertRaises(ValueError):
                    prepare(r["commit"])
                default = "getpatched/focal"
                self.assertEqual(prepare(r["commit"])["commit"], r["commit"])
                changes = True
                with self.assertRaises(ValueError):
                    prepare(r["commit"])
            tip = r["commit"]
            promoted = root / tag.path_for(proof)
            promoted.parent.mkdir(parents=True)
            promoted.write_text(json.dumps({"version": r["version"]}))
            with self.assertRaisesRegex(ValueError, "Already promoted"):
                prepare(r["commit"])

    def test_isolated_sign_and_verify_with_disposable_key(self):
        import package_tag as tag
        import os
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            base = ["gpg", "--homedir", d, "--batch", "--pinentry-mode", "loopback", "--passphrase-fd", "0"]
            def gpg(*args):
                return subprocess.run(base + list(args), input=b"disposable\n", capture_output=True,
                                      check=True).stdout
            try:
                gpg("--quick-generate-key", "Test <test@example.invalid>", "ed25519", "sign", "1d")
                fp = next(l.split(":")[9] for l in gpg("--with-colons", "--list-keys").decode().splitlines()
                          if l.startswith("fpr:"))
                key = gpg("--armor", "--export-secret-keys", fp)
                meta = {"repository": "getpatched/packaging-demo", "commit": "a"*40, "tag": "getpatched/test/1"}
                payload = tag.tag_payload(meta, 1700000000)
                self.assertIn(b"type commit\ntag getpatched/test/1\n", payload)
                with patch.dict(os.environ, GP_TAG_KEY=key.decode(), GP_TAG_PASSPHRASE="disposable"):
                    with self.assertRaises(ValueError):
                        tag.sign(payload)
                with patch.dict(os.environ, GP_TAG_KEY=key.decode(), GP_TAG_PASSPHRASE="disposable"), \
                        patch.object(tag, "FINGERPRINT", fp):
                    signature = tag.sign(payload)
                file = Path(d) / "signature.asc"
                file.write_bytes(signature)
                check = ["gpg", "--homedir", d, "--batch", "--verify", str(file), "-"]
                self.assertEqual(subprocess.run(check, input=payload, capture_output=True).returncode, 0)
                self.assertNotEqual(subprocess.run(check, input=payload+b"x", capture_output=True).returncode, 0)
            finally:
                subprocess.run(["gpgconf", "--homedir", d, "--kill", "gpg-agent"], check=True)

    def test_only_manual_main_workflow_can_request_signing(self):
        workflows = ROOT / ".github/workflows"
        signer = workflows / "package-tag.yml"
        text = signer.read_text()
        self.assertIn("on:\n  workflow_dispatch:", text)
        self.assertIn("github.ref == 'refs/heads/main'", text)
        self.assertIn("github.repository == 'getpatched/platform'", text)
        self.assertIn("github.ref_protected", text)
        self.assertIn("github.actor == 'marktopper'", text)
        self.assertIn("github.triggering_actor == 'marktopper'", text)
        self.assertIn("github.run_attempt == 1", text)
        self.assertIn("environment: getpatched-package-tags", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", text)
        self.assertNotIn(": write", text)
        self.assertNotIn("pull_request", text)
        self.assertIn("default: self-test", text)
        for token in ("secrets.GP_TAG_KEY", "secrets.GP_TAG_PASSPHRASE"):
            self.assertEqual([p for p in workflows.glob("*.y*ml") if token in p.read_text()], [signer])
            self.assertEqual(text.count(token), 1)
        self.assertLess(text.index("package_tag.py prepare"), text.index("secrets.GP_TAG_KEY"))
        self.assertNotIn("GH_TOKEN", text[text.index("secrets.GP_TAG_KEY"):])
        self.assertNotIn("git push", text)
        self.assertIn("path: ${{ runner.temp }}/release.tag", text)
        self.assertNotIn("${{ inputs.", "\n".join(l for l in text.splitlines() if "run:" in l))
