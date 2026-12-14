"""Prepare a single verified annotated tag. Never publish or change approvals."""
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import re
import subprocess
import tempfile
from urllib.parse import quote

from package_requests import MAX_AGE, PLATFORM, branch, current_source
from recipe_handoff import ROOT, RUN_URL, SHA, github, resolve
from release_merge import (path_for, readiness, require, require_unpublished,
                           unique_version, verification_run)

FINGERPRINT = "F40E5C96320634B8FF3706916002CD85CB816FFE"
TAGGER = "GetPatched Package Release <mark@ulties.com>"


def prepare(url, target, commit, api=github, *, existing=False):
    match = RUN_URL.fullmatch(url)
    require(match and match[3] and SHA.fullmatch(commit), "Use exact Package CI attempt and commit")
    source, number, _ = match.groups()
    repo = "repos/getpatched/packaging-" + source
    policy = json.loads((ROOT / "packages.json").read_bytes())
    proof = resolve(policy, url, target, api)
    require(proof["source_commit"] == commit, "Package CI tested a different commit")
    require(source != "tiff" or not target.startswith("debian-"), "Debian TIFF hold in STATUS.md")
    doc = readiness(policy, proof)
    unique_version(doc)
    require(not (ROOT / path_for(proof)).exists(), "Already promoted")
    verification_run(doc, api)
    default = api(repo)["default_branch"]
    tip = branch(repo, default, api)
    current_source(repo, default, policy["targets"][target]["sourceBranch"], tip, commit, api)
    run = api(f"{repo}/actions/runs/{number}")
    require(run["run_attempt"] == proof["attempt"] == int(match[3]) and run["head_sha"] == commit
            and run["status"] == "completed" and run["conclusion"] == "success", "Package CI changed")
    created = datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
    age = datetime.now(timezone.utc) - created
    require(0 <= age.total_seconds() <= MAX_AGE.total_seconds(), "Refresh the protected build")
    require_unpublished(doc, api)
    name = f"getpatched/{target}/{doc['version']}"
    require(re.fullmatch(r"getpatched/[a-z0-9-]+/[A-Za-z0-9.+_-]+", name)
            and subprocess.run(["git", "check-ref-format", "refs/tags/"+name]).returncode == 0,
            "Unsafe tag name")
    if not existing:
        refs = api(f"{repo}/git/matching-refs/tags/{quote(name, safe='/')}")
        require(isinstance(refs, list) and all(ref["ref"] != "refs/tags/" + name for ref in refs),
                "Tag already exists or could not be checked")
    return {"repository": repo[6:], "commit": commit, "tag": name}


def tag_payload(meta, timestamp):
    return (f"object {meta['commit']}\ntype commit\ntag {meta['tag']}\n"
            f"tagger {TAGGER} {timestamp} +0000\n\n"
            f"Release {meta['repository']} {meta['tag']}\n").encode()


def sign(payload):
    key = os.environ.pop("GP_TAG_KEY").encode()
    phrase = os.environ.pop("GP_TAG_PASSPHRASE").rstrip("\r\n").encode()
    require(key.startswith(b"-----BEGIN PGP PRIVATE KEY BLOCK-----") and phrase, "Missing signing material")
    with tempfile.TemporaryDirectory(prefix="tag-") as home:
        env = {"PATH": os.environ["PATH"], "GNUPGHOME": home, "HOME": home, "LC_ALL": "C"}

        def gpg(*args, data=b""):
            result = subprocess.run(["gpg", "--no-options", "--batch", "--no-tty", *args],
                                    input=data, capture_output=True, env=env)
            require(result.returncode == 0, "GPG operation failed")
            return result.stdout
        try:
            gpg("--import", data=key)
            listing = gpg("--with-colons", "--list-secret-keys")
            fingerprints = [l.split(b":")[9] for l in listing.splitlines() if l.startswith(b"fpr:")]
            require(fingerprints and fingerprints[0] == FINGERPRINT.encode(), "Unexpected tag key")
            message = Path(home) / "message"
            message.write_bytes(payload)
            sig = gpg("--pinentry-mode", "loopback", "--passphrase-fd", "0", "--local-user", FINGERPRINT+"!",
                      "--armor", "--detach-sign", "--output", "-", str(message), data=phrase+b"\n")
            status = gpg("--status-fd", "1", "--verify", "-", str(message), data=sig)
            require(b"[GNUPG:] VALIDSIG "+FINGERPRINT.encode()+b" " in status, "Signature mismatch")
            return sig
        finally:
            subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=env, capture_output=True, check=True)


def main(command):
    mode = os.environ["MODE"]
    require(mode in ("self-test", "tag"), "Unknown signing mode")
    work = Path(os.environ["RUNNER_TEMP"])
    plan = work / "package-tag.json"
    if command == "prepare":
        require(branch(PLATFORM, "main", github) == os.environ["GITHUB_SHA"], "Stale Platform workflow")
        if mode == "tag":
            meta = prepare(os.environ["PACKAGE_RUN"], os.environ["TARGET"], os.environ["COMMIT"])
            with plan.open("x") as f:
                json.dump(meta, f)
            print("Checked", meta)
        return
    require(command == "sign", "Unknown operation")
    if mode == "self-test":
        sign(b"GetPatched package signing self-test\n" + os.urandom(32))
        print("Verified disposable signature. No tag produced.")
        return
    meta = json.loads(plan.read_bytes())
    payload = tag_payload(meta, int(datetime.now(timezone.utc).timestamp()))
    raw = payload + sign(payload)
    with (work / "release.tag").open("xb") as f:
        f.write(raw)
    oid = subprocess.check_output(["git", "hash-object", "-t", "tag", "--stdin"], input=raw).decode().strip()
    print("Signed tag object", oid, "for", meta)


if __name__ == "__main__":
    import sys
    main(sys.argv[1])
