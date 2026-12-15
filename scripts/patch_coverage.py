"""Reconcile the checked-in recipe inventory with independently reviewed evidence."""
from collections import Counter
import json
import os
from pathlib import Path
import re

from independent_evidence import require
from verification_hold import ROOT, holds
from verification_status import OUTPUT, validate


def coverage(recipes, packages, reviews, locked):
    remaining = {(s, t) for s, p in packages.items() for t in p["targets"]}
    checked = {(r["source"], r["target"]): r for r in reviews}
    require(len(checked) == len(reviews), "Duplicate review")
    results = []
    for row in recipes:
        if row["state"] != "recipe":
            continue
        key = source, target = row["source"], row["target"]
        label = f"{source}/{target}"
        require(re.fullmatch("[a-f0-9]{40}", row["commit"]), f"{label}: invalid revision")
        require(key in remaining, f"{label}: duplicate or unenrolled recipe")
        remaining.remove(key)
        config = packages[source]["targets"][target]
        patches = row["patches"]
        hashes = [p["sha256"] for p in patches]
        require(hashes and len(set(hashes)) == len(hashes)
                and all(re.fullmatch("[a-f0-9]{64}", h) for h in hashes),
                f"{label}: invalid patch set")
        for patch in patches:
            require(patch["kind"] in ("security", "build-compatibility")
                    and isinstance(patch["cves"], list)
                    and bool(patch["cves"]) == (patch["kind"] == "security"),
                    f"{label}: invalid advisory declaration")
        scope = {c for p in patches for c in p["cves"]}
        require(scope and scope == set(config["targetCves"])
                and row["baseVersion"] == config["baselineVersion"]
                and row["version"] == config["packageVersion"], f"{label}: policy drift")
        scope.update(config.get("followUpAssessments", {}))
        review = checked.get(key)
        if review and review["commit"] == row["commit"]:
            require(review["patches"] == hashes, f"{label}: stale reviewed patch list")
        held = (*key, row["commit"]) in locked
        status = "held" if held else "pending"
        if review and review["level"] == "security-verified":
            require(not held and review["conclusion"] == "success" and "pending" not in review
                    and all(review[k] == row[k] for k in ("commit", "baseVersion", "version"))
                    and review["patches"] == hashes and set(review["checkedCves"]) == scope,
                    f"{label}: stale or incomplete review")
            status = "verified"
        if config["candidateStatus"].startswith("development-verified"):
            require(status == "verified", f"{label}: unsupported verification claim")
        results.append((label, len(hashes), len(scope), status))
    require(not remaining, f"Missing active recipes: {sorted(remaining)}")
    return results


def reconcile(recipes, pending):
    rows = inventory(recipes, pending)
    require(all(row[-1] != "drift" for row in rows), "Recipe verification drift")
    return rows


def inventory(recipes, pending):
    policy = json.loads((ROOT / "packages.json").read_bytes())
    snapshot = json.loads(OUTPUT.read_bytes())
    validate(snapshot, policy=policy)
    locked = holds()
    keys = {(s, t) for s, p in policy["packages"].items() for t in p["targets"]}
    keys.update((r["source"], r["target"]) for r in recipes if r["state"] == "recipe")
    keys.update((r["source"], r["target"]) for r in pending)
    def select(items):
        return [r for r in items if (r["source"], r["target"]) == (source, target)]
    report = []
    for source, target in sorted(keys):
        try:
            config = policy["packages"][source]["targets"][target]
            subset = {"packages": {source: {"targets": {target: config}}}}
            report.extend(check_target(select(recipes), select(pending), subset,
                                       select(snapshot["targets"]), locked))
        except (ValueError, KeyError, TypeError) as error:
            report.append((f"{source}/{target}", "-", "-", str(error), "drift"))
    return report


def check_target(recipes, pending, policy, reviews, locked):
    rows = coverage(recipes, policy["packages"], reviews, locked)
    active = {r["source"] + "/" + r["target"]: r for r in recipes if r["state"] == "recipe"}
    gaps = {r["source"] + "/" + r["target"]: r for r in pending}
    require(len(gaps) == len(pending), "Duplicate pending entry")
    report = []
    for label, count, scope, status in rows:
        recipe = active[label]
        source, target = recipe["source"], recipe["target"]
        reason = "Reviewed evidence"
        if status == "pending":
            gap = gaps.pop(label, None)
            config = policy["packages"][source]["targets"][target]
            expected = sorted(set(config["targetCves"]) | set(config.get("followUpAssessments", {})))
            require(gap and gap["commit"] == recipe["commit"] and gap["version"] == recipe["version"]
                    and gap["patches"] == [p["sha256"] for p in recipe["patches"]]
                    and gap["advisories"] == expected
                    and isinstance(gap["reason"], str) and gap["reason"].strip(),
                    f"{label}: missing exact evidence or reviewed pending reason")
            reason = gap["reason"]
        elif status == "held":
            reason = locked[source, target, recipe["commit"]]["reason"]
        report.append((label, count, scope, reason, status))
    require(not gaps, f"Remove obsolete pending entries: {sorted(gaps)}")
    return report


if __name__ == "__main__":
    rows = inventory(json.loads((ROOT / "site/recipes.json").read_bytes()),
                     json.loads((ROOT / "verification/pending.json").read_bytes()))
    lines = ["## Installed verification coverage", "",
             "Pending and held builds do not qualify for publication.", "",
             "Target | Patches | Advisories | Reason | Evidence", "--- | ---: | ---: | --- | ---"]
    lines.extend(" | ".join(map(str, row)) for row in rows)
    print("\n".join(lines))
    print(dict(Counter(row[-1] for row in rows)))
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as out:
            print("\n".join(lines), file=out)
    if any(row[-1] == "drift" for row in rows):
        raise SystemExit(1)
