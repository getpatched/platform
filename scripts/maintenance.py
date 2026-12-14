"""Collect an evidence-only maintenance report for every public packaging repository."""
from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from debian_versions import debian_version_compare as compare
import maintenance_feeds as feeds
from recipe_directory import ROOT, generate
from verification_hold import holds


def advisory_status(row, profile, records, current):
    """Public vendor leads. Never infer an installed result from a version string."""
    selected = {c for patch in row["patches"] for c in patch["cves"]}
    source, base = row["source"], row["baseVersion"]
    leads, covered, uncertain = set(), set(), set()
    public_missing = False
    if profile["distribution"] == "Debian":
        matched = False
        for cve, data in records[source].items():
            if not feeds.CVE.fullmatch(cve):
                continue
            release = data.get("releases", {}).get(profile["codename"])
            if not release:
                continue
            matched = True
            fixed = release.get("fixed_version")
            if release["status"] == "resolved" and fixed:
                if current and (fixed == "0" or compare(current, fixed) >= 0):
                    covered.add(cve)
                if fixed != "0" and compare(base, fixed) < 0:
                    leads.add(cve)
            elif release["status"] == "open":
                leads.add(cve)
            else:
                uncertain.add(cve)
        if not matched:
            raise ValueError("No matching Debian data")
    else:
        public = records.get((source, profile["advisoryEcosystem"]), [])
        extra = records.get((source, profile["packageEcosystem"]), []) if (
            profile["packageEcosystem"] != profile["advisoryEcosystem"]) else []
        if not public and not extra:
            raise ValueError("No matching Ubuntu data")
        public_missing = not public
        affected_now, claimed_fixed = set(), set()
        for group, is_public in ((public, True), (extra, False)):
            for cve, versions, fixes in group:
                if base in versions or current in versions:
                    leads.add(cve)
                if current in versions:
                    affected_now.add(cve)
                if not versions:
                    uncertain.add(cve)
                if current and any(compare(current, fixed) >= 0 for fixed in fixes):
                    claimed_fixed.add(cve)
                    if is_public:
                        covered.add(cve)
        uncertain.update(affected_now & claimed_fixed)
        uncertain.update(selected & (claimed_fixed - covered))
        covered.difference_update(affected_now)
    return dict(selected=sorted(selected), publicMissing=public_missing,
                vendorReview=sorted(selected & (covered - uncertain)),
                vendorChanges=sorted((leads & covered) - selected - uncertain, reverse=True),
                advisories=sorted(leads - selected - covered - uncertain, reverse=True),
                unclear=sorted(uncertain, reverse=True))


def read(label, action):
    try:
        return action()
    except (OSError, KeyError, ValueError, TypeError, IndexError, AttributeError, subprocess.SubprocessError,
            EOFError, feeds.tarfile.TarError) as error:
        print(f"Unavailable {label} ({type(error).__name__})", flush=True)
        return None


def repositories():
    lines = subprocess.check_output([
        "gh", "api", "--hostname", "github.com", "--paginate", "orgs/getpatched/repos?type=public&per_page=100",
        "--jq", '.[] | select(.name | startswith("packaging-")) | [.name,.default_branch] | @tsv',
    ], text=True, timeout=90)
    repos = {}
    for line in lines.splitlines():
        name, branch = line.split()
        source = name.removeprefix("packaging-")
        if not feeds.SOURCE.fullmatch(source) or source in repos:
            raise ValueError("Invalid public package inventory")
        if source != "template":
            repos[source] = line
    if not repos:
        raise ValueError("No public package repositories")
    return repos


def inventory(public, expected):
    rows, skipped, missing = [], [], []
    with tempfile.TemporaryDirectory() as root:
        for name in sorted(set(public) | expected):
            if name not in public:
                missing.append(name)
                continue
            try:
                raw = generate(Path(root), public[name], True)
            except ValueError as exc:
                if str(exc) == "Empty public inventory" and name not in expected:
                    skipped.append(name)
                    continue
                print(f"Invalid inventory for {name}", flush=True)
                missing.append(name)
                continue
            except (KeyError, OSError, TypeError, IndexError, AttributeError, subprocess.SubprocessError):
                missing.append(name)
                continue
            rows.extend(r for r in json.loads(raw) if r["target"] is not None)
    if not rows:
        raise ValueError("No readable recipes. Check inventory access.")
    return rows, skipped, missing


def watch(source, refs):
    config = refs.get(source)
    if not config:
        return {"error": "mapping"}
    observed = read(source, lambda: feeds.upstream(config))
    if not observed:
        return {"error": "upstream"}
    changes = []
    for line, old in {"latest": config["latest"], **config["series"]}.items():
        new = observed["latest"] if line == "latest" else observed["series"][line]
        if new != old:
            changes.append([line, old, new])
    return {"changes": changes, **observed}


def verification_gap(row, packages, reviews):
    if row["state"] != "recipe":
        return None
    target = packages.get(row["source"], {}).get("targets", {}).get(row["target"])
    if not target:
        return "missing"
    if target["packageVersion"] != row["version"]:
        return "version"
    matches = [r for r in reviews if r["source"] == row["source"] and r["target"] == row["target"]]
    if len(matches) == 1:
        review = matches[0]
        if (review["level"] == "security-verified" and review["conclusion"] == "success"
                and "pending" not in review and isinstance(review.get("checkedCves"), list)
                and all(cve in review["checkedCves"] for p in row["patches"] for cve in p["cves"])
                and all(review[k] == row[k] for k in ("commit", "baseVersion", "version"))
                and review["patches"] == [p["sha256"] for p in row["patches"]]):
            return None
    return "unverified"


def assess(row, profile, archive, records, held, packages, reviews):
    source, base = row["source"], row["baseVersion"]
    current = archive["versions"][source] if archive else None
    if current == "missing":
        current = None
    result = {k: row[k] for k in ("target", "state", "baseVersion", "version", "commit")}
    result.update(current=current, patches=[p["sha256"] for p in row["patches"]],
                  selected=sorted({c for p in row["patches"] for c in p["cves"]}),
                  held=any(key[:2] == (source, row["target"]) for key in held))
    ci = read("Package CI " + source, lambda: feeds.checks(row))
    result["ci"] = ci or {"outcome": "unknown", "run": None}
    result["gaps"] = []
    result["verificationGap"] = verification_gap(row, packages, reviews)
    if not ci or ci["outcome"] == "unknown":
        result["gaps"].append("ci")
    if not current:
        result["gaps"].append("source" if archive else "archive")
    status = read("advisories " + source, lambda: advisory_status(row, profile, records, current)) if records else None
    if status is None:
        result["gaps"].append("advisories")
    else:
        result.update(status)
    if current and compare(current, base) != 0:
        result["ordering"] = ("older" if compare(current, base) < 0 else
                              "overtakes" if compare(current, row["version"]) >= 0 else "changed")
    if result["gaps"] or result.get("unclear") or result.get("publicMissing"):
        result["status"] = "investigate"
    elif result.get("ordering") == "overtakes":
        result["status"] = "check vendor replacement"
    elif result.get("ordering") or result["ci"]["outcome"] != "success":
        result["status"] = "update review"
    elif result["verificationGap"]:
        result["status"] = "verification blocked" if result["held"] else "verification review"
    elif any(result.get(key) for key in ("advisories", "vendorReview", "vendorChanges")):
        result["status"] = "advisory review"
    else:
        result["status"] = "no target signal"
    return result


def default_checks(source, branch, active):
    """Drift matrices run on the default branch, even for recipes on other branches."""
    commit = next((r["commit"] for r in active if r["source"] == source and r["branch"] == branch), None)
    events = ["schedule"]
    if not commit:
        commit = read("default branch " + source, lambda: feeds.default_head(source, branch))
        events.append("push")
    row = dict(source=source, branch=branch, commit=commit)
    result = dict(branch=branch, commit=commit)
    for event in events:
        run = read(event + " " + source, lambda: feeds.checks(row, event)) if commit else None
        result[event] = run or {"outcome": "unknown", "run": None}
    return result


def assessment_gap(row, result, items, today):
    if result["state"] != "recipe" or result["verificationGap"]:
        return None  # The existing verification issue owns missing enrollment and holds.
    if items is None:
        return "signature"
    matches = [item for item in items if all(item[k] == row[k] for k in ("source", "target", "version", "commit"))]
    if len(matches) != 1:
        return "review"
    item = matches[0]
    if item.get("problem"):
        return item["problem"]
    if date.fromisoformat(item["reviewBy"]) <= today + timedelta(days=14):
        return "expiry"
    if any(result.get(key) for key in ("vendorReview", "ordering", "vendorChanges")):
        return "vendor"
    return None


def other_assessments(packages, reviews, items, today):
    """Keep earlier reviewed builds visible when a branch changes or retires."""
    for item in items or []:
        if item.get("problem") == "coverage":
            package = packages.setdefault(item["source"], {"targets": [], "upstream": {}})
            package.setdefault("uncovered", []).append((item["target"], item["version"]))
    for row in reviews:
        if row["level"] != "security-verified":
            continue
        package = packages.setdefault(row["source"], {"targets": [], "upstream": {}})
        if any(t["state"] == "recipe" and not t["verificationGap"]
               and all(t[k] == row[k] for k in ("target", "version", "commit"))
               for t in package["targets"]):
            continue  # Already covered by the exact recipe check.
        gap = assessment_gap(row, {"state": "recipe", "verificationGap": None}, items, today)
        if gap:
            record = {k: row[k] for k in ("target", "baseVersion", "version", "commit")}
            package.setdefault("otherAssessments", []).append(dict(record, assessmentGap=gap))


def assessment_mode():
    return "unsigned PR preview" if os.environ.get("GITHUB_EVENT_NAME") == "pull_request" else "live signatures"


def archive_gap(item, today, github):
    if item["public"]:
        return None
    artifact = read("verification archive", lambda: github(
        f"repos/getpatched/platform/actions/artifacts/{item['artifact']}"))
    try:
        if (not artifact or artifact["expired"] is not False or artifact["id"] != item["artifact"]
                or artifact["workflow_run"]["id"] != item["run"]
                or artifact["digest"] != "sha256:" + item["sha256"]):
            return "archive-missing"
        expiry = datetime.fromisoformat(artifact["expires_at"].replace("Z", "+00:00")).date()
        if expiry <= today:
            return "archive-missing"
        if expiry <= today + timedelta(days=7):
            return "archive-due"
    except (KeyError, AttributeError, TypeError, ValueError):
        return "archive-missing"
    return None


def public_assessments():
    from vex import SITE, check_files, public_index
    if assessment_mode() == "unsigned PR preview":
        check_files(SITE)
        return json.loads((SITE / "index.json").read_bytes())["targets"]
    with tempfile.TemporaryDirectory() as work:
        items = public_index(Path(work), feeds.curl, feeds.github)
        for item in items:
            if not item.get("problem"):
                item["problem"] = archive_gap(item, datetime.now(timezone.utc).date(), feeds.github)
        return items


def collect():
    policy = json.loads((ROOT / "packages.json").read_bytes())
    reviews = json.loads((ROOT / "site/verification-status.json").read_bytes())["targets"]
    refs = json.loads((ROOT / "maintenance-upstreams.json").read_bytes())
    previous = json.loads((ROOT / "site/recipes.json").read_bytes())
    expected = set(policy["packages"]) | set(refs) | {r["source"] for r in previous}
    public = repositories()
    rows, starters, missing = inventory(public, expected)
    active = [r for r in rows if r["state"] in ("recipe", "baseline")]
    profiles = policy["targets"]
    held = holds()
    assessments = read("signed OpenVEX inventory", public_assessments)
    packages = {s: {"targets": [], "upstream": watch(s, refs)} for s in sorted({r["source"] for r in active})}
    for source, package in packages.items():
        package["defaultCI"] = default_checks(source, public[source].split()[1], active)
    for row in rows:
        if row["state"] == "retired":
            # Keep a neutral report so existing issues lose obsolete release instructions.
            packages.setdefault(row["source"], {"targets": [], "upstream": {}, "retiredOnly": True})
    for source in missing:
        packages[source] = {"targets": [], "upstream": {"error": "inventory"}}
    present = {(r["source"], r["target"]) for r in rows}
    removed = json.loads((ROOT / "site/recipe-removals.json").read_bytes())
    expected_targets = {(r["source"], r["target"]) for r in previous if r["state"] in ("recipe", "baseline")}
    expected_targets |= {(s, t) for s, p in policy["packages"].items() for t in p["targets"]}
    for source, target in sorted(expected_targets - present):
        if source not in missing and f"{source}/{target}" not in removed:
            packages.setdefault(source, {"targets": [], "upstream": {}}).setdefault("missing", []).append(target)
    indexes, archives, digests = {}, {}, {}
    for target in sorted({r["target"] for r in active}):
        names = {r["source"] for r in active if r["target"] == target}
        archives[target] = read(target, lambda: feeds.archive(profiles[target], names))
        if archives[target]:
            indexes[target] = archives[target]["indexes"]
    for distro in sorted({profiles[r["target"]]["distribution"] for r in active}):
        selected = [r for r in active if profiles[r["target"]]["distribution"] == distro]
        names = {r["source"] for r in selected}
        data = read(distro, lambda: feeds.advisories(distro, names))
        if data:
            digests[distro] = data[0]
        for row in selected:
            target = row["target"]
            result = assess(row, profiles[target], archives[target], data[1] if data else None, held,
                            policy["packages"], reviews)
            result["assessmentGap"] = assessment_gap(row, result, assessments, datetime.now(timezone.utc).date())
            if result["assessmentGap"]:
                result["status"] = "investigate"
            watch_result = packages[row["source"]]["upstream"]
            # Debian's +really suffix identifies the upstream version after a rollback.
            version = row["baseVersion"].split(":")[-1].split("+really")[-1]
            line = re.match(r"[0-9]+\.[0-9]+", version)
            if not watch_result.get("error") and (not line or line[0] not in watch_result["series"]):
                result["gaps"].append("series")
                result["status"] = "investigate"
            if result["status"] == "no target signal":
                if watch_result.get("error"):
                    result["status"] = "investigate"
                elif watch_result.get("changes"):
                    result["status"] = "upstream review"
            packages[row["source"]]["targets"].append(result)
    other_assessments(packages, reviews, assessments, datetime.now(timezone.utc).date())
    return dict(schema=1, assessmentMode=assessment_mode(),
                observed=datetime.now(timezone.utc).isoformat(), repositories=len(public),
                active=len(active), starters=starters, retired=[r for r in rows if r["state"] == "retired"],
                indexes=indexes, feeds=digests, packages=packages)


if __name__ == "__main__":
    report = collect()
    Path("maintenance.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(f"Checked {report['repositories']} repositories and {report['active']} active targets")
