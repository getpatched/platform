const rows = document.querySelector("#package-rows");
const search = document.querySelector("#package-search");
const empty = document.querySelector("#empty-state");
const error = document.querySelector("#error-state");
const count = document.querySelector("#result-count");
let packages = [];
let publicBuilds;
let sponsorBuilds;
let activeFilter = "all";
let ready = false;
let recipesLoaded = false;
let reviewsLoaded = false;
let assessments = [];

const escapeHtml = (value) => String(value).replace(/[&<>"']/g, (character) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[character]));

const levels = { "build-validated": "Build validated", "vendor-corroborated": "Vendor corroborated",
  "security-verified": "Security verified" };

function validReview(r) {
  if (!r?.source || !r.target || !r.baseVersion || !r.version || !/^[a-f0-9]{40}$/.test(r.commit) ||
      !Array.isArray(r.patches) || !r.patches.length || !r.patches.every(p => /^[a-f0-9]{64}$/.test(p)) ||
      !Array.isArray(r.checkedCves) || !r.checkedCves.length ||
      !r.checkedCves.every(id => typeof id === "string" && /^CVE-\d{4}-\d{4,}$/.test(id)) ||
      !Number.isSafeInteger(r.run) || r.run <= 0 || !Number.isSafeInteger(r.artifact) || r.artifact <= 0 ||
      !/^[a-f0-9]{64}$/.test(r.sha256)) return false;
  if (r.level === "security-verified") return r.conclusion === "success" && !("pending" in r);
  return ["build-validated", "vendor-corroborated"].includes(r.level) && r.conclusion === "failure" &&
      Array.isArray(r.pending) && r.pending.length && r.pending.every(id => r.checkedCves.includes(id)) &&
      (r.vendorReferences === undefined || (Array.isArray(r.vendorReferences) &&
        r.vendorReferences.every(name => typeof name === "string")));
}

function reviewFor(recipe, snapshot) {
  if (recipe.state !== "recipe" || !reviewsLoaded) return;
  const r = snapshot.targets.find(r => r.source === recipe.source && r.target === recipe.target);
  if (r && r.commit === recipe.commit && r.baseVersion === recipe.baseVersion && r.version === recipe.version &&
      r.patches.length === recipe.patches.length &&
      recipe.patches.every((patch, i) => patch.sha256 === r.patches[i] &&
        patch.cves.every(id => r.checkedCves.includes(id)))) return r;
}

function reviewLabel(item) {
  const index = item.publicIndex;
  if (!item.state && item.review?.level === "security-verified" && item.verification &&
      index?.listed === true && Number.isSafeInteger(index.run) && index.run > 0 &&
      Number.isSafeInteger(index.attempt) && index.attempt > 0 && /^[a-f0-9]{64}$/.test(index.sha256) &&
      typeof index.checked === "string" && Number.isFinite(Date.parse(index.checked))) return "Released";
  return levels[item.review?.level] || (item.state === "recipe" ? "Candidate" : "");
}

function reviewLink(item) {
  const r = item.review;
  const link = "https://github.com/getpatched/platform/actions/runs/" + r.run;
  const label = reviewLabel(item);
  if (r.level === "security-verified") {
    return `<a class="verification-link review" href="${link}"><span class="verified-check" aria-hidden="true">✓</span>${label}<small>${label === "Released" ? "Security verified · " : ""}Platform checks passed ↗</small></a>`;
  }
  const refs = r.vendorReferences?.length ? `<small>Matching upstream source · ${escapeHtml(r.vendorReferences.join(" and "))}</small>` : "";
  return `<a class="verification-link review pending" href="${link}">${label}<small>Baseline inconclusive · ${escapeHtml(r.pending.join(", "))} ↗</small><small>Candidate security checks did not run.</small>${refs}</a>`;
}

function publishedReview(item, snapshot) {
  // A new recipe can advance independently of the signed release.
  return snapshot.targets.find(r => r.level === "security-verified" &&
    r.source === item.source && r.target === item.targetId && r.version === item.version &&
    r.baseVersion === item.baseVersion && Array.isArray(item.patches) &&
    item.patches.length === r.patches.length &&
    item.patches.every((p, i) => p?.sha256 === r.patches[i]) &&
    Array.isArray(item.cves) && item.cves.length === r.checkedCves.length &&
    r.checkedCves.every(id => item.cves.includes(id)));
}

function scannerReview(item) {
  const review = ["public", "sponsor"].includes(item.group) ? item.publishedReview : item.review;
  const missing = '<div class="scanner-review">Scanner review unavailable for this build.</div>';
  if (review?.level !== "security-verified")
    return ["public", "sponsor"].includes(item.group) ? missing : "";
  const matches = assessments.filter(a => a?.run === review.run);
  const a = matches[0];
  if (matches.length !== 1 || !validReview(a) || a.level !== review.level ||
      !["source", "target", "commit", "baseVersion", "version", "artifact", "sha256", "patches", "checkedCves"]
        .every(k => JSON.stringify(a[k]) === JSON.stringify(review[k])) ||
      !Array.isArray(a.rawAfter) || !Array.isArray(a.rawBefore) ||
      a.decision !== (a.rawAfter.length ? "reconciled" : "clear") ||
      typeof a.basis !== "string" || !a.basis.trim() || !/^[a-f0-9]{64}$/.test(a.vexSha256) ||
      !/^\d{4}-\d{2}-\d{2}$/.test(a.reviewBy) || !Number.isFinite(Date.parse(a.reviewBy))) return missing;
  const n = a.rawAfter.length;
  const due = Date.now() >= Date.parse(a.reviewBy);
  const title = due ? "Review due" : n ? "Discrepancy reviewed" : "No targeted raw matches";
  return `<div class="scanner-review">
    <div><strong>Scanner review</strong><b>${title}</b>
      <small>Trivy · ${a.rawBefore.length} before · ${n} raw ${n === 1 ? "match" : "matches"} after</small></div>
    <div><strong>What the evidence covers</strong>${escapeHtml(a.basis)}
      <small>Selected CVEs only · Review by ${escapeHtml(a.reviewBy)}</small></div>
    <div><strong>Signed assessment</strong>
      <div class="links"><a download href="/vex/${review.run}.json">OpenVEX ↓</a>
        <a download href="/vex/bundle.json">Signature ↓</a></div>
      <a href="https://github.com/getpatched/platform/blob/main/docs/scanner-assessments.md">Verify downloads ↗</a></div>
  </div>`;
}

function packageEvidence(item) {
  const cves = item.cves.map((cve) => `<a href="/vulnerabilities/${encodeURIComponent(cve.toLowerCase())}">${escapeHtml(cve)}</a>`).join("<span class=\"cve-separator\"> / </span>");
  const patchLinks = (item.patches || []).map((patch) => `<a href="/patches/${encodeURIComponent(patch.slug)}">${patch.kind === "security" ? "Patch details" : "Build patch"} ↗</a>`).join("");
  const terms = item.earlyBinaryLicenseId === "LicenseRef-GetPatched-Early-Binary-1.2"
    ? 'License · <a href="/early-binary-license">version 1.2 terms</a>'
    : item.restrictionScope === "official-binary-channel-only"
      ? 'Keep credentials private. Component licenses govern redistribution. <a href="/channel-terms">Channel terms</a>'
      : "Check the terms for this build before downloading.";
  const policy = item.access === "sponsor"
    ? `<span class="policy-main">Sponsor first</span><span class="policy-detail">Any active individual GitHub Sponsors tier, no minimum · eligible for public release after ${escapeHtml(item.delayHours)} hours</span><small>${terms}</small>`
    : `<span class="policy-main">Public release policy</span><span class="policy-detail">After release checks pass</span>`;
  const checks = item.review ? reviewLink(item) : item.verification
    ? `<a class="verification-link review" href="${escapeHtml(item.verification)}">Earlier policy review<small>Hosted verification passed ↗</small></a>`
    : `<span class="verification-pending">Verification pending<small>Hosted build, CVE scans, installed regressions and signed-client checks required</small></span>`;
  return `<div><strong>Patch and regression details</strong>${cves}
      <div class="links">
        <a href="${escapeHtml(item.sourceUrl)}">Source ↗</a>
        ${patchLinks || `<a href="${escapeHtml(item.patchUrl)}">Patch ↗</a>`}
        <a href="${escapeHtml(item.testsUrl)}">Tests ↗</a>
        <a href="${escapeHtml(item.releasesUrl)}">Releases ↗</a>
      </div>
      ${item.snapshot ? `<strong>Current recipe</strong><div class="links">${recipeLinks(item.snapshot)}</div>` : ""}
    </div>
    <div><strong>Verification</strong>${checks}
      ${Number.isSafeInteger(item.publicIndex?.run) && Number.isSafeInteger(item.publicIndex.attempt) ? `<a href="https://github.com/getpatched/platform/actions/runs/${item.publicIndex.run}/attempts/${item.publicIndex.attempt}">${item.publicIndex.listed ? "Listed in" : "Absent from"} signed public APT indexes · Refreshed ${escapeHtml(item.publicIndex.checked.slice(0, 16).replace("T", " ") + " UTC")} ↗</a>` : ""}
    </div>
    <div><strong>Release policy</strong>${policy}<small>At last release review · ${escapeHtml(item.releaseStatus)}</small></div>`;
}

function recipeLinks(item) {
  const ref = "https://github.com/getpatched/packaging-" + encodeURIComponent(item.source) + "/blob/" + item.commit;
  return `<a href="${ref}/package-manifest.json">Recipe ↗</a>
    <a href="${ref}/${item.targetPath}">Target ↗</a>
    <a href="${ref}/.github/workflows/package-ci.yml">Workflow ↗</a>
    <a href="${ref}/patches/metadata.json">Metadata ↗</a>`;
}

function patchScope(patch) {
  const scope = patch.appliesTo?.length ? patch.appliesTo : patch.investigated;
  if (!scope?.length) return "No declared scope";
  return (patch.appliesTo.length ? "Declared" : "Investigated only") + " · " +
    scope.map(entry => entry.target + " · " + (entry.sourceVersion || JSON.stringify(entry.sourceVersionRange))).join(" / ");
}

function recipeEvidence(item) {
  const repo = "https://github.com/getpatched/packaging-" + encodeURIComponent(item.source);
  const links = item.patches.map((patch) => {
    const url = repo + "/blob/" + encodeURIComponent(patch.commit || item.commit) + "/patches/" + encodeURIComponent(patch.file);
    const scope = item.state === "unselected" ?
      `<small>${escapeHtml(patchScope(patch))} · <a href="${repo}/blob/${patch.commit}/patches/metadata.json">Metadata ↗</a></small>` : "";
    return `<a href="${url}">${escapeHtml(patch.title)} ↗</a><small>${escapeHtml(patch.cves.join(" / ") || "Build compatibility")} · ${escapeHtml(patch.sha256.slice(0, 10))}</small>${scope}`;
  }).join("");
  const evidence = item.state === "unselected" ? "" : recipeLinks(item);
  return `<div><strong>Patch scope</strong>${links || "Unmodified source"}</div>
    <div><strong>Development checks</strong>${item.review ? reviewLink(item) : `<a class="verification-link" href="${repo}/actions">${item.state === "recipe" ? "Candidate" : "Package CI"} ↗<small>Browse runs</small></a>`}</div>
    <div><strong>Build inputs</strong>${item.baseVersion ? `<small>Source ${escapeHtml(item.baseVersion)}</small>` : ""}
      <div class="links">${evidence}<a href="${repo}">Repository ↗</a></div></div>`;
}

function addRecipes(recipes, catalogue, snapshot) {
  const verified = packages.map(item => ({ ...item }));
  const candidates = new Map(verified.map((item) => [item.source + "/" + item.targetId, item]));
  const extra = [];
  if (!Array.isArray(recipes) || !recipes.length) throw new Error("Missing recipes");
  for (const recipe of recipes) {
    const target = catalogue.targets[recipe.target];
    const historical = recipe.state === "unselected";
    if (!["recipe", "baseline", "retired", "unselected"].includes(recipe.state) ||
        !/^[a-z0-9][a-z0-9.+-]+$/.test(recipe.source) ||
        (!historical && (!target || !/^[a-f0-9]{40}$/.test(recipe.commit))) ||
        !Array.isArray(recipe.patches) || (recipe.state === "baseline") !== !recipe.patches.length) {
      throw new Error("Invalid recipe");
    }
    for (const patch of recipe.patches) {
      if (!["security", "build-compatibility"].includes(patch.kind) ||
          !Array.isArray(patch.cves) || (patch.kind === "security") !== !!patch.cves.length ||
          !patch.cves.every(cve => typeof cve === "string" && /^CVE-[0-9]{4}-[0-9]{4,}$/.test(cve)) ||
          !/^[a-f0-9]{64}$/.test(patch.sha256) ||
          (historical && !/^[a-f0-9]{40}$/.test(patch.commit))) throw new Error("Invalid patch");
    }
    const candidate = candidates.get(recipe.source + "/" + recipe.target);
    const review = reviewFor(recipe, snapshot);
    const targetPath = target && ["targets", target.distribution.toLowerCase(), target.codename + "-" + target.architecture + ".json"].map(encodeURIComponent).join("/");
    if (candidate && review?.level === "security-verified" && candidate.baseVersion === recipe.baseVersion &&
        candidate.version === recipe.version &&
        Array.isArray(candidate.patches) && candidate.patches.length === recipe.patches.length &&
        candidate.patches.every((patch, i) => patch.sha256 === recipe.patches[i].sha256)) {
      candidate.snapshot = { source: recipe.source, commit: recipe.commit, targetPath };
      candidate.review = review;
      continue;
    }
    const row = {
      ...recipe, review, targetPath, targetName: target?.displayName || "Patch archive",
      profile: target,
      cves: recipe.patches.flatMap((patch) => patch.cves),
    };
    recipeEvidence(row); // Check the whole snapshot before replacing the verified-only view.
    extra.push(row);
  }
  packages = verified.concat(extra);
  const overview = document.querySelector("#verification-overview");
  const reviews = new Set(packages.map(item => item.review).filter(Boolean));
  if (!reviews.size) {
    overview.textContent = "Current verification summary unavailable.";
    return;
  }
  const total = snapshot.targets.length;
  const number = level => [...reviews].filter(r => r.level === level).length;
  const parts = [`${number("security-verified")} of ${total} reviewed targets passed security checks`];
  for (const level of ["build-validated", "vendor-corroborated"]) {
    if (number(level)) parts.push(number(level) + " " + levels[level].toLowerCase());
  }
  if (reviews.size !== total) parts.push(`${total - reviews.size} awaiting a current match`);
  overview.textContent = parts.join(" · ") + ".";
}

const identity = (source, target, version) => JSON.stringify([source, target, version]);
const dateFormat = new Intl.DateTimeFormat("en-GB", {
  day: "numeric", month: "short", year: "numeric", timeZone: "UTC",
});
function timestamp(utc) {
  const date = new Date(utc);
  return dateFormat.format(date) + " " + date.toISOString().slice(11, 16) + " UTC";
}

// Public desk reviews only. Never feed these into verification or release decisions.
let bestEffortReports = [];

function bestEffortReport(item) {
  const matches = bestEffortReports.filter(report => report &&
    ["source", "target", "commit", "baseVersion", "version"].every(k => report[k] === item[k]));
  if (matches.length !== 1) return;
  const report = matches[0];
  const file = item.source + "-" + item.target.split("-")[1] + "-" + item.commit.slice(0, 8) + ".md";
  if (report.file !== file || !/^[a-z0-9.+-]+\.md$/.test(file) ||
      JSON.stringify(report.patches) !== JSON.stringify(item.patches.map(p => [p.sha256, p.kind, p.cves]))) return;
  return "https://github.com/getpatched/platform/blob/main/docs/reports/" + file;
}

// Join publications only to policy records. A recipe with the same version
// can have different patches and must retain its own evidence.
function inventory() {
  const policies = new Map(packages.filter(item => !item.state)
    .map(item => [identity(item.source, item.targetId, item.version), item]));
  const result = [];
  for (const build of publicBuilds || []) {
    const key = identity(build.source, build.target, build.version);
    const policy = policies.get(key);
    const row = policy && build.cves !== null ? policy : {
      source: build.source, version: build.version, targetId: build.target,
      profile: build, targetName: build.distribution + " " + build.releaseVersion,
      cves: build.cves || [], releaseOnly: true,
    };
    result.push({ ...row, build, group: "public", label: "Publicly available" });
    policies.delete(key);
  }
  for (const record of sponsorBuilds || []) {
    const key = identity(record.source, record.target, record.version);
    const policy = policies.get(key);
    if (policy?.access !== "sponsor" || record.channel !== "early") continue;
    // The public feed may predate this deadline. Only a fresh inventory can
    // establish what happened after early access ended.
    result.push(Date.parse(record.until) > Date.now()
      ? { ...policy, group: "sponsor", label: "Sponsor early access", until: record.until }
      : { ...policy, group: "unknown", label: "Availability unconfirmed" });
    policies.delete(key);
  }
  for (const item of policies.values()) {
    const unknown = !publicBuilds || (item.access === "sponsor" && !sponsorBuilds) || item.publicIndex?.listed;
    if (unknown) result.push({ ...item, group: "unknown", label: "Availability unconfirmed" });
    else if (!item.review) result.push({ ...item, group: "unknown", label: "Earlier policy review" });
    else result.push({ ...item, group: "publication", label: "Awaiting publication" });
  }
  const labels = { baseline: "Baseline only", retired: "Retired", unselected: "Other revisions" };
  for (const item of packages.filter(item => item.state)) {
    if (item.state !== "recipe") {
      result.push({ ...item, group: item.state === "baseline" ? "baseline" : "archive", label: labels[item.state] });
    } else if (!reviewsLoaded) {
      result.push({ ...item, group: "unknown", label: "Verification unavailable" });
    } else if (item.review?.pending?.length) {
      result.push({ ...item, group: "blocked", label: "Verification blocked" });
    } else if (item.review?.level === "security-verified") {
      result.push({ ...item, group: "unknown", label: "Availability unconfirmed" });
    } else {
      const reportLink = bestEffortReport(item);
      const queued = !!(reportLink && publicBuilds && sponsorBuilds);
      result.push({ ...item, reportLink, group: queued ? "publication" : "verification",
        label: queued ? "Awaiting publication" : "Awaiting verification" });
    }
  }
  return result;
}

let installPackages = [];
function installPanel(build) {
  if (!build || build.architecture !== "amd64") return "";
  const options = installPackages.filter(([suite, name, version, path, sha]) =>
    build.target === "ubuntu-" + suite + "-amd64" && version === build.version &&
    /^[a-z0-9][a-z0-9.+-]+$/.test(name) && /^[a-z0-9][a-z0-9.+-]+$/.test(build.source) &&
    /^[0-9][a-zA-Z0-9.+~-]*$/.test(version) && /^[a-f0-9]{64}$/.test(sha) &&
    path === `pool/main/${build.source[0]}/${build.source}/${name}_${version}_amd64.deb`);
  if (!options.length) return "";
  options.sort((a,b) => Number(b[1] === "libarchive13") - Number(a[1] === "libarchive13"));
  return `<details class="installer"><summary>Install</summary>
    <label>Binary <select data-binary>${options.map(p => `<option value="${installPackages.indexOf(p)}">${p[1]}</option>`).join("")}</select></label>
    <label>Method <select data-method><option>Docker</option><option>Shell</option><option>APT</option></select></label>
    <pre tabindex="0"></pre><button type="button" data-copy>Copy</button>
    <p></p><small>Check version-locked dependencies. For example, libarchive-tools requires matching libarchive13. Use signed APT for coupled packages. Restore the original image to roll back.</small>
    <a href="https://github.com/getpatched/examples/pull/1">Two-line example ↗</a>
    <a href="https://github.com/getpatched/platform/blob/main/docs/public-apt.md">APT setup ↗</a></details>`;
}

function instructions([, name, version, path, sha], method) {
  const url = "https://repo.getpatched.dev/" + path;
  const file = "/tmp/" + path.split("/").pop();
  if (method === "APT") return [`apt-get update && apt-get install --only-upgrade ${name}:amd64=${version}`,
    "Run as root after configuring signed GetPatched APT. Only upgrades an installed package."];
  if (method === "Shell") return [`(set -eu; d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT; cd "$d"
curl -fsSL --proto '=https' '${url}' -o package.deb && echo '${sha}  package.deb' | sha256sum -c - &&
apt-get update && apt-get install ./package.deb)`, "Run together as root with curl and sha256sum."];
  return [`ADD --checksum=sha256:${sha} ${url} ${file}
RUN apt-get update && apt-get install -y ${file}`, "Requires BuildKit. In an existing install list, replace the package name with the local path instead of adding another RUN."];
}

function updateInstall(panel) {
  const entry = installPackages[panel.querySelector("[data-binary]").value];
  const [code, hint] = instructions(entry, panel.querySelector("[data-method]").value);
  panel.querySelector("pre").textContent = code;
  panel.querySelector("p").textContent = hint;
  panel.querySelector("[data-copy]").textContent = "Copy";
}
rows.addEventListener("toggle", e => {
  if (e.target.matches(".installer") && e.target.open) updateInstall(e.target);
}, true);
rows.addEventListener("change", e => {
  const panel = e.target.closest(".installer");
  if (panel) updateInstall(panel);
});
rows.addEventListener("click", async e => {
  if (!e.target.matches("[data-copy]")) return;
  const code = e.target.closest(".installer").querySelector("pre");
  try {
    await navigator.clipboard.writeText(code.textContent);
    e.target.textContent = "Copied";
  } catch {
    e.target.textContent = "Select text to copy";
  }
});

function renderRow(item) {
  const { source, version, profile, label, build, group, state } = item;
  const key = encodeURIComponent(JSON.stringify([source, item.targetId ?? item.target, version, state]));
  const distro = profile ? profile.distribution + " " + profile.releaseVersion : "Patch archive";
  const displayedVersion = state === "baseline" ? item.baseVersion : version;
  const cves = [...new Set(item.cves)].map(id => `<span>${escapeHtml(id)}</span>`).join(" ") || (build ? "See release" : "—");
  const release = build ? "https://github.com/getpatched/packaging-" + encodeURIComponent(source) +
    "/releases/tag/getpatched/" + encodeURIComponent(build.target) + "/" + encodeURIComponent(version) : "";
  const caption = build ? timestamp(build.publishedAt) : item.until ? "Eligible " + timestamp(item.until)
    : reviewLabel(item) || (group === "archive" ? "For reference only" : "");
  const report = state === "recipe" && ["verification", "publication"].includes(group) && item.reportLink;
  const evidence = installPanel(build) + (item.releaseOnly ? "" : state ? recipeEvidence(item) : packageEvidence(item))
    + scannerReview(item)
    + (group === "verification" || report ? `<div class="scanner-review">
        <div><strong>Independent installed checks pending</strong>
          <small>Package CI alone cannot confirm the fix for this build.</small></div>
        <div>${report ? '<a href="' + report + '">Read the best effort security report ↗</a><small>The installed fix remains unconfirmed.</small>' :
          "Each selected advisory needs reviewed results for both the original and patched packages."}</div>
        <div><a href="https://github.com/getpatched/platform/blob/main/docs/independent-verification.md">Verification requirements ↗</a></div>
      </div>` : "");
  const title = [source, displayedVersion, distro, profile?.architecture, label].filter(Boolean).join(" ");
  return `<tr id="record-${key}" data-source="${escapeHtml(source)}"${state ? ` data-state="${escapeHtml(state)}"` : ""}>
    <th scope="row">${escapeHtml(source)}<code>${escapeHtml(displayedVersion || "No selected target")}</code></th>
    <td class="distro">${escapeHtml(distro)}<small>${escapeHtml(profile?.codename || "")}</small></td>
    <td class="arch">${escapeHtml(profile?.architecture || "—")}</td>
    <td class="cves">${cves}</td>
    <td class="availability ${group}">${escapeHtml(label)}${report ?
      '<small>Release on hold · Unverified</small><small><a class="best-effort" href="' + report + '">Best effort review ↗</a></small>' :
      '<small>' + escapeHtml(caption) + '</small>'}</td>
    <td class="actions">
      ${release ? `<a href="${release}" aria-label="Release for ${escapeHtml(title)}">Release ↗</a>` : ""}
      ${item.until ? '<a href="/account">Access →</a>' : ""}
      ${evidence ? `<button type="button" aria-expanded="false" aria-controls="details-${key}" aria-label="Details for ${escapeHtml(title)}">Details</button>` : ""}
    </td>
  </tr>${evidence ? `<tr id="details-${key}" class="details" hidden><td colspan="6"><div class="evidence-grid">${evidence}</div></td></tr>` : ""}`;
}

rows.addEventListener("click", event => {
  const button = event.target.closest("button[aria-controls]");
  if (!button) return;
  const panel = document.getElementById(button.getAttribute("aria-controls"));
  panel.hidden = !panel.hidden;
  button.setAttribute("aria-expanded", String(!panel.hidden));
});

function render() {
  if (!ready) return;
  const query = search.value.trim().toLowerCase();
  const records = inventory();
  const matches = records.filter(item => {
    const searchable = [item.source, item.targetName, item.targetId, item.target, item.profile?.architecture, item.baseVersion, item.version, item.label,
      item.state === "recipe" && item.reportLink ? "best effort review release on hold unverified" : "", reviewLabel(item), levels[item.review?.level], ...(item.review?.pending || []), ...item.cves,
      ...(item.patches || []).flatMap(patch => [patch.title, patch.id, item.state === "unselected" ? patchScope(patch) : ""])].join(" ").toLowerCase();
    return searchable.includes(query);
  });
  const selected = filter => matches.filter(item => filter === "all" || item.group === filter ||
    (filter === "released" && ["public", "sponsor"].includes(item.group)));
  const queued = selected("publication");
  const held = queued.filter(item => item.state === "recipe").length;
  const summary = document.querySelector("#publication-summary");
  summary.hidden = !held || !reviewsLoaded || !publicBuilds || !sponsorBuilds;
  summary.textContent = summary.hidden ? "" :
    `Awaiting publication · ${queued.length - held} security verified · ${held} best effort on hold. Best effort builds still need independent security verification.`;
  const filtered = selected(activeFilter);
  rows.innerHTML = filtered.map(renderRow).join("");
  document.querySelectorAll(".filter-button").forEach(button => {
    const filter = button.dataset.filter;
    button.disabled = (filter === "public" && !publicBuilds) || (filter === "sponsor" && !sponsorBuilds) ||
      (filter === "released" && (!publicBuilds || !sponsorBuilds)) ||
      (["archive", "baseline"].includes(filter) && !recipesLoaded) ||
      (["verification", "blocked", "publication"].includes(filter) && !reviewsLoaded) ||
      (filter === "publication" && (!publicBuilds || !sponsorBuilds));
    button.querySelector("span").textContent = button.disabled ? "—" : String(selected(filter).length);
  });
  rows.closest("table").hidden = filtered.length === 0;
  empty.hidden = filtered.length !== 0;
  count.textContent = `${String(filtered.length).padStart(2, "0")} ${filtered.length === 1 ? "record" : "records"}`;
}

document.querySelectorAll(".filter-button").forEach((button) => {
  button.addEventListener("click", () => {
    if (!ready || button.disabled) return;
    activeFilter = button.dataset.filter;
    document.querySelectorAll(".filter-button").forEach((item) => {
      const selected = item === button;
      item.classList.toggle("is-selected", selected);
      item.setAttribute("aria-pressed", String(selected));
    });
    render();
  });
});

search.addEventListener("input", render);
document.querySelector("#clear-search").addEventListener("click", () => {
  search.value = "";
  document.querySelector('[data-filter="all"]').click();
  search.focus();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "/" && !["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) {
    event.preventDefault();
    search.focus();
  }
  if (event.key === "Escape" && document.activeElement === search) {
    search.value = "";
    render();
    search.blur();
  }
});

// An expiring sponsor window must not interrupt someone reading another
// record. The filter can remove rows, so retain identity independently of order.
function refreshAvailability() {
  const open = Array.from(rows.querySelectorAll('button[aria-expanded="true"]'), b => b.getAttribute("aria-controls"));
  const active = document.activeElement;
  const row = rows.contains(active) && active.closest("tr");
  render();
  for (const id of open) {
    const panel = document.getElementById(id);
    if (!panel) continue;
    panel.hidden = false;
    panel.previousElementSibling.querySelector("button").setAttribute("aria-expanded", "true");
  }
  if (row) {
    const current = document.getElementById(row.id);
    const target = active.tagName === "A"
      ? Array.from(current?.querySelectorAll("a") || []).find(link => link.href === active.href)
      : current?.querySelector("button");
    (target || current?.querySelector("button") || search).focus({ preventScroll: true });
  }
}

async function loadCatalogue() {
  const { optional, publicRecords, sponsorRecords, onExpiry } = releaseInventory;
  const [catalogue, recipes, snapshot, published, evidence, pins, vex, reports] = await Promise.all([
    optional("/catalogue.json"), optional("/recipes.json"), optional("/verification-status.json"),
    optional("/api/public-releases"), optional("/api/community-evidence"), optional("/install-packages.json"),
    optional("/vex/index.json"), optional("/best-effort.json"),
  ]);
  bestEffortReports = Array.isArray(reports) ? reports : [];
  assessments = vex?.schemaVersion === 1 && Array.isArray(vex.targets) ? vex.targets : [];
  installPackages = Array.isArray(pins) ? pins.filter(p => Array.isArray(p) && p.length === 5 && p.every(v => typeof v === "string")) : [];
  publicBuilds = publicRecords(published);
  sponsorBuilds = sponsorRecords(evidence, catalogue, publicBuilds);
  document.querySelector("#public-error").hidden = !!publicBuilds;
  document.querySelector("#sponsor-error").hidden = !!sponsorBuilds;
  document.querySelector("#verification-overview").textContent = "Current verification summary unavailable.";
  try {
    if (catalogue?.schemaVersion !== 3 || !catalogue.targets || !Array.isArray(catalogue.packages)) throw Error("Unsupported catalogue");
    packages = catalogue.packages.flatMap(item => Object.entries(item.targets || {}).map(([targetId, targetPolicy]) => {
      const target = catalogue.targets[targetId];
      if (!target) throw Error("Unknown target");
      return { ...item, ...targetPolicy, review: undefined, publishedReview: undefined,
        targetId, targetName: target.displayName, profile: target };
    }));
    reviewsLoaded = snapshot?.schemaVersion === 1 && Array.isArray(snapshot.targets) && snapshot.targets.length > 0 &&
      snapshot.targets.every(validReview) &&
      new Set(snapshot.targets.map(r => r.source + "/" + r.target)).size === snapshot.targets.length;
    if (reviewsLoaded) {
      for (const item of packages) item.publishedReview = publishedReview(item, snapshot);
    }
    addRecipes(recipes, catalogue, snapshot);
    recipesLoaded = true;
  } catch {
    reviewsLoaded = false;
    document.querySelector("#recipe-error").hidden = false;
    if (!packages.length) sponsorBuilds = undefined;
  }
  if (!packages.length && !publicBuilds?.length) throw Error("No records available");
  ready = true;
  render();
  // Expire sponsor labels even if the visitor leaves this page open.
  onExpiry(sponsorBuilds, refreshAvailability);
}

loadCatalogue().catch(() => {
  rows.closest("table").hidden = true;
  count.textContent = "Unavailable";
  error.hidden = false;
});
