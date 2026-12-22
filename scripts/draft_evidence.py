"""Verify an independent producer's detached receipt, then run read-only premerge."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import premerge as p


def authenticate(statement, signature, key, key_pin):
    """The trusted operator supplies a single reviewed public key, never the producer bundle."""
    p.require(p.digest(key) == key_pin and re.fullmatch(
        rb"ssh-ed25519 [A-Za-z0-9+/]+={0,2}(?: [ -~]+)?\n?", key), "Unexpected producer key")
    with tempfile.TemporaryDirectory() as tmp:
        allowed = Path(tmp) / "allowed"
        sig = Path(tmp) / "statement.sig"
        allowed.write_bytes(b"platform-verifier " + b" ".join(key.split()[:2]) + b"\n")
        sig.write_bytes(signature)
        result = subprocess.run(
            ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "platform-verifier",
             "-n", "getpatched-draft-reports-v1", "-s", str(sig)],
            input=statement, capture_output=True, timeout=15)
        p.require(result.returncode == 0, "Unverified producer statement")


def inputs(args):
    raw = p.read(args.request, 4*p.MB)
    p.require(p.digest(raw) == args.sha256, "Request drift")
    request = p.parse(raw)
    p.require(set(request) == {"receipt", "binding", "policySha256"}, "Expected original Factory request")
    receipt = request["receipt"]
    p.require(p.row_hash(request["binding"]) == receipt["trial"]
              and receipt["originalSourceCompared"] is True, "Unbound trial")
    policy = p.read(args.policy, 4*p.MB)
    p.require(p.digest(policy) == request["policySha256"] == args.policy_sha256, "Policy drift")
    cases = p.read(args.cases, p.MB)
    p.require(p.digest(cases) == args.cases_sha256, "Approved case inventory changed")
    tests = p.parse(cases)
    p.require(isinstance(tests, dict) and tests and all(isinstance(v, str) and v.strip()
              for v in tests.values()), "Missing approved case IDs")
    return request, policy, tests


def expected(args, request, digest):
    return dict(mode="draft-verification-only", requestSha256=args.sha256,
                trial=request["receipt"]["trial"], policySha256=args.policy_sha256,
                casesSha256=args.cases_sha256, evidenceSha256=digest)


def replay(request, policy, tests, reports):
    digest = p.digest(reports)
    combined = json.dumps(dict(request, tests=tests, evidenceSha256=digest), sort_keys=True).encode()
    with tempfile.TemporaryDirectory() as tmp:
        catalogue, archive = Path(tmp)/"policy.json", Path(tmp)/"reports.zip"
        catalogue.write_bytes(policy)
        archive.write_bytes(reports)
        result = p.review(combined, p.digest(combined), catalogue, archive)
    return result


def collect(args):
    request, policy, tests = inputs(args)
    statement = p.read(args.statement, p.MB)
    authenticate(statement, p.read(args.signature, 16384), p.read(args.key, 4096), args.key_sha256)
    signed = p.parse(statement)
    reports = p.read(args.archive, 64*p.MB)
    p.require(signed == expected(args, request, p.digest(reports)),
              "Independent receipt differs from request or archive")
    result = replay(request, policy, tests, reports)
    return dict(result, requestSha256=args.sha256, producerKeySha256=args.key_sha256,
                statementSha256=p.digest(statement), mergeAuthorized=False, releaseAuthorized=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("request", "policy", "cases", "statement", "signature", "key", "archive"):
        parser.add_argument("--"+name, type=Path, required=True)
    for name in ("sha256", "policy-sha256", "cases-sha256", "key-sha256"):
        parser.add_argument("--"+name, required=True)
    args = parser.parse_args(argv)
    try:
        result = collect(args)
    except (*p.INPUT_ERRORS, subprocess.SubprocessError, RecursionError) as error:
        result = dict(status="hold", mergeAuthorized=False, releaseAuthorized=False,
                      gaps=[p.diagnostic(error, "Check independent producer, pins and report archive")])
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "evidence-consistent" else 1


if __name__ == "__main__":
    sys.exit(main())
