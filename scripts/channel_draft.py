"""Generate review inputs in a new directory. No live policy writes or approval carry-over."""
import hashlib
import json
from pathlib import Path
import sys

from platform_policy import CHANNEL_ACCESS, package_target_policy

ROOT = Path(__file__).resolve().parents[1]


def draft():
    policy = json.loads((ROOT / "packages.json").read_text())
    catalogue = json.loads((ROOT / "site/catalogue.json").read_text())
    terms = (ROOT / CHANNEL_ACCESS["termsFile"]).read_bytes()
    if hashlib.sha256(terms).hexdigest() != CHANNEL_ACCESS["termsSha256"]:
        raise ValueError("Channel terms digest mismatch")
    policy["licenses"].pop("earlyBinary")
    policy["licenses"]["channel"] = CHANNEL_ACCESS
    # Catalogue rows identify already reviewed versions. Never change their
    # access data or associate new terms with existing publication records.
    for name, package in policy["packages"].items():
        for key, target in package["targets"].items():
            target["releaseAccess"] = CHANNEL_ACCESS
            target["candidateStatus"] = "unverified-development-candidate"
            package_target_policy(policy, name, key)
    return policy, catalogue


if __name__ == "__main__":
    destination = Path(sys.argv[1])
    policy, catalogue = draft()
    destination.mkdir(mode=0o700)
    for name, value in (("packages.json", policy), ("catalogue.json", catalogue)):
        with (destination / name).open("x") as stream:
            json.dump(value, stream, indent=2)
            stream.write("\n")
