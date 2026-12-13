"""Check a release request without credentials capable of dispatching a workflow."""
import json
import os

from package_requests import ROOT, release_proof

if __name__ == "__main__":
    proof = release_proof(json.loads((ROOT / "packages.json").read_text()), os.environ["SOURCE"],
                          os.environ["TARGET"], os.environ["COMMIT"])
    print(json.dumps(proof, sort_keys=True))
