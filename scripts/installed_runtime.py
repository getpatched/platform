"""Run extra installed consumer checks using the pinned shared package tooling."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from package_recipe import load_recipe


ROOT = Path(__file__).resolve().parents[1]
TOOLS = {
    ("libpng1.6", "ubuntu-focal-amd64"): "8458e1db7a900abb18b6cbece68ac14574705aa1",
}


def tooling_ref(source, target):
    key = source, target
    if key not in TOOLS:
        return ""
    if not re.fullmatch("[0-9a-f]{40}", TOOLS[key]):
        raise ValueError("Expected an immutable tooling revision")
    return TOOLS[key]


def check_policy(recipe, shared):
    for key in ("source", "targetId", "binaryPackages", "baseVersion", "version",
                "releaseSerial", "patches", "buildPatches"):
        if shared[key] != recipe["policy"][key]:
            raise ValueError(f"Package CI and Platform disagree about {key}")
    for key in ("descriptor", "sourceFiles"):
        if shared[key] != recipe[key]:
            raise ValueError(f"Package CI and Platform disagree about {key}")


def check_checkout(path, expected):
    def git(*args):
        return subprocess.check_output(["git", "-C", path, *args], text=True).strip()
    if (not re.fullmatch("[0-9a-f]{40}", expected)
            or git("rev-parse", "HEAD") != expected or git("status", "--porcelain")):
        raise ValueError(f"Expected clean checkout of {expected} at {path}")


def run_checks(source, target, commit, recipe, tooling, output):
    check_checkout(tooling, tooling_ref(source, target))
    check_checkout(recipe, commit.lower())
    if output.exists():
        raise ValueError("Use a fresh evidence directory")
    reviewed = load_recipe(recipe, json.loads((ROOT / "packages.json").read_text()), target)
    scripts = tooling / "scripts"
    common = ["--platform", ROOT, "--recipe", recipe]
    with tempfile.TemporaryDirectory() as work:
        policy = Path(work) / "policy.json"
        data = subprocess.check_output([sys.executable, "-B", scripts / "recipe_ci.py", *common,
                                        "--target", target, "--repository", "getpatched/packaging-" + source])
        check_policy(reviewed, json.loads(data))
        policy.write_bytes(data)
        args = [*common, "--policy", policy, "--reports", output]
        subprocess.run([sys.executable, "-B", scripts / "build_ci.py", *args, "--paired-scan"], check=True)
        subprocess.run([sys.executable, "-B", scripts / "runtime_proof.py", *args], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--resolve", action="store_true")
    parser.add_argument("--commit")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.resolve:
        print(tooling_ref(args.source, args.target))
    elif not args.commit or not args.output:
        parser.error("--commit and --output are required for verification")
    else:
        run_checks(args.source, args.target, args.commit, ROOT / "packaging",
                   ROOT / "runtime-tooling", args.output)
