"""Preview or reconcile daily Platform maintenance issues. Never dispatch package workflows."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

from maintenance_feeds import SOURCE, CVE, SHA
from recipe_directory import ROOT, check_version, check_source_version
from recipe_handoff import github

REPO = "getpatched/platform"
API = f"repos/{REPO}"
HOME = "https://github.com/" + REPO
BOT = "github-actions[bot]"
START = "<!-- getpatched-maintenance:v1 "
END = "<!-- /getpatched-maintenance -->"
GAPS = {
    "upstream": "The release feed could not be verified. Check the upstream project and tag format.",
    "mapping": "No enrolled upstream feed. Confirm the official source and propose a reviewed watch entry.",
    "inventory": "Recipe inventory unavailable. Check the public repository, branch and manifest before deciding scope.",
    "ci": "No conclusive current Package CI result. Check branch coverage and Actions availability.",
    "archive": "Signed source indexes unavailable. Check archive health and signatures before comparing versions.",
    "source": "Source absent in the signed indexes. Check source naming, pockets and retirement.",
    "advisories": "No usable advisory feed for this source and suite. Check the vendor tracker manually.",
}


def require(condition):
    if not condition:
        raise ValueError("Invalid daily maintenance report or issue identity")


def versions(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,4}", value))
    return value


def ids(items):
    require(all(CVE.fullmatch(c) for c in items))
    ordered = sorted(set(items), key=lambda c: tuple(map(int, c.split("-")[1:])), reverse=True)
    suffix = f" and {len(ordered) - 16} more in the report" if len(ordered) > 16 else ""
    return ", ".join(ordered[:16]) + suffix


def target_notes(source, row, profiles, include):
    key = row["target"]
    require(key in profiles and SHA.fullmatch(row["commit"]))
    check_version(row["baseVersion"], row["version"])
    current = row["current"]
    if current:
        check_source_version(current)
    repo = "https://github.com/getpatched/packaging-" + source
    link = f"[recipe {row['commit'][:10]}]({repo}/tree/{row['commit']})"
    ci = row["ci"]
    require(ci["outcome"] in ("success", "failure", "timed_out", "cancelled", "unknown", "skipped",
                              "action_required", "neutral", "stale", "startup_failure"))
    notes = []
    for gap in row["gaps"]:
        notes.append(GAPS[gap])
    if ci["outcome"] not in ("unknown", "success"):
        require(type(ci["run"]) is int and ci["run"] > 0)
        notes.append(f"Package CI ended with {ci['outcome']}. Diagnose the current run before changing source.")
    if row.get("ordering"):
        notes.append({
            "overtakes": "Vendor source meets or exceeds the recipe version. Check binary ordering and upgrade safety.",
            "older": "Vendor source sorts below the pinned baseline. Check archive availability and pin provenance.",
            "changed": "Vendor source changed. Check whether the recipe must be rebased.",
        }[row["ordering"]])
    if row.get("vendorReview"):
        notes.append("Vendor coverage to verify against the exact public package — " + ids(row["vendorReview"]))
    if row.get("advisories"):
        notes.append("Public vendor records outside the selected patch IDs — " + ids(row["advisories"]))
    if row.get("unclear"):
        notes.append("Vendor applicability unclear — " + ids(row["unclear"]))
    if not notes and not include:
        return [], False
    baseline = "CI baseline" if row["state"] == "baseline" else "recipe"
    lines = [f"### {key}", f"{link} · {baseline} · pinned `{row['baseVersion']}` · "
             f"candidate `{row['version']}` · current public source `{current or 'unknown'}`",
             "Selected patch advisories — " + (ids(row["selected"]) or "none"), ""]
    lines.extend("- " + n for n in notes)
    if row["held"]:
        lines.append("- **Verification hold.** Keep it in place. Check the reviewed hold before any retry.")
    if row.get("ordering") or row.get("vendorReview"):
        lines.append("- Compare every patch and follow-up with the signed vendor source. "
                     "If fully covered, propose retirement. Otherwise retain needed fixes and assess a rebase.")
    if row.get("advisories") or row.get("unclear"):
        lines.append("- Confirm affected versions, prior backports and public fixes before proposing a package change.")
    if profiles[key]["distribution"] == "Debian":
        tracker = "https://security-tracker.debian.org/tracker/source-package/" + source
    else:
        tracker = "https://ubuntu.com/security/cves?package=" + source
    lines.append(f"\n[Vendor tracker]({tracker}) · [Package CI]({repo}/actions/workflows/package-ci.yml)")
    return lines, bool(row["gaps"])


def render(source, package, profiles, refs):
    require(SOURCE.fullmatch(source))
    upstream = package["upstream"]
    lines = []
    incomplete = False
    if "error" in upstream:
        lines.append(GAPS[upstream["error"]])
        incomplete = True
    for target in package.get("missing", []):
        require(target in profiles)
        lines.append(f"Missing target {target}. Verify maintained branch selection and any reviewed retirement.")
        incomplete = True
    for line, old, new in upstream.get("changes", []):
        label = "latest" if line == "latest" else versions(line)
        lines.append(f"Upstream {label} moved from {versions(old)} to {versions(new) if new else 'unknown'}.")
        if not new:
            incomplete = True
    if upstream.get("changes"):
        origin = refs[source]["origin"]
        link = origin if origin.startswith("https://") else "https://github.com/" + origin + "/tags"
        lines.append(f"Review [upstream releases]({link}) and maintenance branches. "
                     "Check for relevant fixes before updating watch references. A feature release alone needs no rebase.")
    include = bool(lines)
    for row in sorted(package["targets"], key=lambda r: r["target"]):
        notes, gaps = target_notes(source, row, profiles, include)
        if notes:
            lines.extend(["", *notes])
        incomplete |= gaps
    if lines:
        summary = ["**Investigation needed. The required change is not yet established.**",
                   "Validate each signal before editing. Record a no-change decision if appropriate. "
                   "If inconclusive, state the missing fact and the exact next check."]
    else:
        summary = ["**No current signal.** Check the latest report before closing. "
                   "This does not prove a fix or public availability."]
    text = "\n".join(summary + lines + ["", f"[Maintenance runbook]({HOME}/blob/main/docs/maintenance.md)"])
    require(len(text) < 55000)
    # Include the complete advisory set even when the visible list is shortened.
    extra = sorted((r["target"], sorted(r.get("advisories", [])), sorted(r.get("unclear", [])))
                   for r in package["targets"] if r.get("advisories") or r.get("unclear"))
    digest = hashlib.sha256((text + json.dumps(extra)).encode()).hexdigest()
    return dict(text=text, digest=digest, active=bool(lines), incomplete=incomplete)


def marker(source):
    return START + source + " "


def parse(issue, source):
    body = issue["body"] or ""
    prefix, start, rest = body.partition(marker(source))
    header, sep, after = rest.partition(" -->\n")
    managed, end, suffix = after.partition(END)
    require(start and sep and end and body.count(START) == body.count(END) == 1
            and re.fullmatch("[a-f0-9]{64} [a-f0-9]{64}", header))
    digest, checksum = header.split()
    require(hashlib.sha256(managed.encode()).hexdigest() == checksum)
    return prefix, digest, suffix


def plan(source, result, issues, run):
    owned = [i for i in issues if "pull_request" not in i and i["user"]["login"] == BOT
             and i["user"]["type"] == "Bot" and (marker(source) in (i["body"] or "")
             or i["title"] == "Maintenance · " + source)]
    require(len(owned) <= 1)
    prefix = suffix = ""
    if owned:
        issue, = owned
        prefix, previous, suffix = parse(issue, source)
        if previous == result["digest"] or issue["locked"] or (issue["state"] == "closed" and not result["active"]):
            return "skip", issue, {}
    elif not result["active"]:
        return "skip", None, {}
    managed = (result["text"] + f"\n\n[Evidence and full report]({HOME}/actions/runs/{run}) "
               f"· [Latest runs]({HOME}/actions/workflows/package-maintenance.yml)\n")
    checksum = hashlib.sha256(managed.encode()).hexdigest()
    body = f"{prefix}{marker(source)}{result['digest']} {checksum} -->\n{managed}{END}{suffix}"
    require(len(body) < 65536)
    if not owned:
        return "create", None, dict(title="Maintenance · " + source, body=body)
    if issue["state"] == "closed":
        return "reopen", issue, dict(body=body, state="open")
    return "update", issue, dict(body=body)


def all_issues():
    issues = []
    for page in range(1, 101):
        batch = github(f"{API}/issues?state=all&sort=created&direction=asc&per_page=100&page={page}")
        require(isinstance(batch, list))
        issues.extend(batch)
        if len(batch) < 100:
            return issues
    raise ValueError("Incomplete issue history")


def publish(action, issue, payload):
    if issue:
        endpoint = f"{API}/issues/{int(issue['number'])}"
        current = github(endpoint)
        require(all(current[k] == issue[k] for k in ("body", "title", "state", "locked", "updated_at", "user")))
    else:
        endpoint = API + "/issues"
    raw = subprocess.check_output(["gh", "api", "--hostname", "github.com", "--method",
                                   "PATCH" if issue else "POST", endpoint, "--input", "-"],
                                  input=json.dumps(payload).encode())
    saved = json.loads(raw)
    require(saved["body"] == payload["body"] and saved["user"]["login"] == BOT and "pull_request" not in saved)
    print(action, saved["html_url"], flush=True)
    time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    require(os.environ["GITHUB_REPOSITORY"] == REPO)
    run = int(os.environ["GITHUB_RUN_ID"])
    if args.apply:
        require(os.environ["GITHUB_REF"] == "refs/heads/main"
                and os.environ["GITHUB_WORKFLOW_REF"] == REPO + "/.github/workflows/package-maintenance.yml@refs/heads/main"
                and os.environ["GITHUB_EVENT_NAME"] in ("schedule", "workflow_dispatch")
                and github(API + "/commits/main")["sha"] == os.environ["GITHUB_SHA"])
    report = json.loads(Path("maintenance.json").read_bytes())
    summary = Path(os.environ["GITHUB_STEP_SUMMARY"])
    profiles = json.loads((ROOT / "packages.json").read_bytes())["targets"]
    refs = json.loads((ROOT / "maintenance-upstreams.json").read_bytes())
    require(report["schema"] == 1 and report["packages"])
    issues = all_issues()
    results = {s: render(s, p, profiles, refs) for s, p in report["packages"].items()}
    changes = {s: plan(s, r, issues, run) for s, r in results.items()}
    with summary.open("a") as out:
        print(f"## {report['repositories']} repositories · {report['active']} active targets\n", file=out)
        print("Source | Signals | Issue action\n--- | --- | ---", file=out)
        for source, (action, issue, payload) in changes.items():
            status = "incomplete" if results[source]["incomplete"] else "investigate" if results[source]["active"] else "no change"
            print(f"{source} | {status} | {action if args.apply else 'preview ' + action}", file=out)
            if args.apply and action != "skip":
                publish(action, issue, payload)
    if any(r["incomplete"] for r in results.values()):
        raise SystemExit("Incomplete evidence. See the run summary and maintenance issues.")


if __name__ == "__main__":
    main()
