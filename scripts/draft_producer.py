"""Prepare an unsigned receipt from the independent runner's pinned report ZIP."""
import argparse
import json
import os
from pathlib import Path
import tempfile

import draft_evidence as evidence
from draft_evidence import p


def prepare(args):
    request, policy, tests = evidence.inputs(args)
    reports = p.read(args.archive, 64*p.MB)
    digest = p.digest(reports)
    p.require(digest == args.archive_sha256, "Independent report archive drift")
    result = evidence.replay(request, policy, tests, reports)
    result.update(mergeAuthorized=False, releaseAuthorized=False)
    if result["status"] != "evidence-consistent" or result["gaps"]:
        return dict(result, status="hold")
    statement = json.dumps(evidence.expected(args, request, digest), sort_keys=True).encode()
    with tempfile.NamedTemporaryFile(dir=args.output.parent) as tmp:
        tmp.write(statement)
        tmp.flush()
        os.link(tmp.name, args.output)
    return dict(result, status="prepared-unsigned", statementSha256=p.digest(statement))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("request", "policy", "cases", "archive", "output"):
        parser.add_argument("--"+name, type=Path, required=True)
    for name in ("sha256", "policy-sha256", "cases-sha256", "archive-sha256"):
        parser.add_argument("--"+name, required=True)
    args = parser.parse_args(argv)
    try:
        result = prepare(args)
    except (*p.INPUT_ERRORS, RecursionError) as error:
        result = dict(status="hold", mergeAuthorized=False, releaseAuthorized=False,
                      gaps=[p.diagnostic(error, "Check independent inputs and unused output path")])
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "prepared-unsigned" else 1


if __name__ == "__main__":
    raise SystemExit(main())
