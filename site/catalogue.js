const rows = document.querySelector("#package-rows");
const search = document.querySelector("#package-search");
const empty = document.querySelector("#empty-state");
const error = document.querySelector("#error-state");
const count = document.querySelector("#result-count");
let packages = [];
let activeFilter = "all";

const escapeHtml = (value) => String(value).replace(/[&<>"']/g, (character) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[character]));

const levels = { "build-validated": "Build validated", "vendor-corroborated": "Vendor corroborated",
  "security-verified": "Security verified" };

function reviewFor(recipe, snapshot) {
  if (recipe.state !== "recipe" || snapshot?.schemaVersion !== 1 || !Array.isArray(snapshot.targets)) return;
  const matches = snapshot.targets.filter(r => r?.source === recipe.source && r.target === recipe.target);
  const r = matches[0];
  if (matches.length !== 1 || r.commit !== recipe.commit || r.baseVersion !== recipe.baseVersion ||
      r.version !== recipe.version || !Array.isArray(r.patches) || r.patches.length !== recipe.patches.length ||
      !recipe.patches.every((patch, i) => patch.sha256 === r.patches[i]) ||
      !Array.isArray(r.checkedCves) || !r.checkedCves.length ||
      !r.checkedCves.every(id => typeof id === "string" && /^CVE-\d{4}-\d{4,}$/.test(id)) ||
      !recipe.patches.every(patch => patch.cves.every(id => r.checkedCves.includes(id))) ||
      !Number.isSafeInteger(r.run) || r.run <= 0 || !Number.isSafeInteger(r.artifact) || r.artifact <= 0 ||
      !/^[a-f0-9]{64}$/.test(r.sha256)) return;
  if (r.level === "security-verified") return r.conclusion === "success" && !("pending" in r) ? r : undefined;
  if (["build-validated", "vendor-corroborated"].includes(r.level) && r.conclusion === "failure" &&
      Array.isArray(r.pending) && r.pending.length && r.pending.every(id => r.checkedCves.includes(id)) &&
      (r.vendorReferences === undefined || (Array.isArray(r.vendorReferences) &&
        r.vendorReferences.every(name => typeof name === "string")))) return r;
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

function packageRow(item) {
  const cves = item.cves.map((cve) => `<a href="/vulnerabilities/${encodeURIComponent(cve.toLowerCase())}">${escapeHtml(cve)}</a>`).join("<span class=\"cve-separator\"> / </span>");
  const patchLinks = (item.patches || []).map((patch) => `<a href="/patches/${encodeURIComponent(patch.slug)}">${patch.kind === "security" ? "Patch details" : "Build patch"} ↗</a>`).join("");
  const policy = item.access === "sponsor"
    ? `<span class="policy-dot policy-sponsor"></span><span class="policy-main">Sponsor first</span><span class="policy-detail">Any active individual GitHub Sponsors tier, no minimum · public ${escapeHtml(item.delayHours)} hours later</span><small>Private and commercial use; no redistribution of official early binaries</small>`
    : `<span class="policy-dot policy-public"></span><span class="policy-main">Public immediately</span><span class="policy-detail">After release checks pass</span>`;
  const checks = item.review ? reviewLink(item) : item.verification
    ? `<a class="verification-link review" href="${escapeHtml(item.verification)}">Earlier policy review<small>Hosted verification passed ↗</small></a>`
    : `<span class="verification-pending">Verification pending<small>Hosted build, CVE scans, installed regressions and signed-client checks required</small></span>`;
  return `<tr data-source="${escapeHtml(item.source)}">
    <th scope="row" class="package-name"><span>${escapeHtml(item.source)}</span><small>${escapeHtml(item.targetName)} source package</small></th>
    <td class="version-cell" data-label="PACKAGE VERSION"><code>${escapeHtml(item.version)}</code></td>
    <td class="cve-cell" data-label="PATCH FOCUS">${cves}<small>Patch and regression details</small></td>
    <td class="policy-cell" data-label="BINARY ACCESS">${policy}</td>
    <td data-label="DEVELOPMENT CHECKS">${checks}</td>
    <td class="row-action" data-label="PACKAGE EVIDENCE"><nav class="evidence-links" aria-label="${escapeHtml(item.source)} package evidence">
      <a href="${escapeHtml(item.sourceUrl)}">Source ↗</a>
      ${patchLinks || `<a href="${escapeHtml(item.patchUrl)}">Patch ↗</a>`}
      <a href="${escapeHtml(item.testsUrl)}">Tests ↗</a>
      <a href="${escapeHtml(item.releasesUrl)}">Releases ↗</a>
      <span class="release-status">At last release review · ${escapeHtml(item.releaseStatus)}</span>
      ${Number.isSafeInteger(item.publicIndex?.run) && Number.isSafeInteger(item.publicIndex.attempt) ? `<a href="https://github.com/getpatched/platform/actions/runs/${item.publicIndex.run}/attempts/${item.publicIndex.attempt}">${item.publicIndex.listed ? "Listed in" : "Absent from"} signed public APT indexes · Refreshed ${escapeHtml(item.publicIndex.checked.slice(0, 16).replace("T", " ") + " UTC")} ↗</a>` : ""}
      ${item.snapshot ? `<span class="recipe-caption">Current recipe</span>${recipeLinks(item.snapshot)}` : ""}
    </nav></td>
  </tr>`;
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

function recipeRow(item) {
  const repo = "https://github.com/getpatched/packaging-" + encodeURIComponent(item.source);
  const links = item.patches.map((patch) => {
    const url = repo + "/blob/" + encodeURIComponent(patch.commit || item.commit) + "/patches/" + encodeURIComponent(patch.file);
    const scope = item.state === "unselected" ?
      `<small>${escapeHtml(patchScope(patch))} · <a href="${repo}/blob/${patch.commit}/patches/metadata.json">Metadata ↗</a></small>` : "";
    return `<a href="${url}">${escapeHtml(patch.title)} ↗</a><small>${escapeHtml(patch.cves.join(" / ") || "Build compatibility")} · ${escapeHtml(patch.sha256.slice(0, 10))}</small>${scope}`;
  }).join("");
  const archived = item.state === "retired" || item.state === "unselected";
  const label = { baseline: "Baseline only", recipe: "Development", retired: "Retired", unselected: "Other revisions" }[item.state];
  const version = item.state === "unselected" ? "No selected target" :
    `<small>Source</small><code>${escapeHtml(item.baseVersion)}</code>` +
    (item.state === "recipe" ? `<small>Build</small><code>${escapeHtml(item.version)}</code>` : "");
  const evidence = item.state === "unselected" ? "" : recipeLinks(item);
  return `<tr data-source="${escapeHtml(item.source)}" data-state="${escapeHtml(item.state)}">
    <th scope="row" class="package-name"><span>${escapeHtml(item.source)}</span><small>${escapeHtml(item.targetName)}</small></th>
    <td class="version-cell" data-label="PACKAGE VERSION">${version}</td>
    <td class="cve-cell" data-label="PATCH FOCUS">${links || "Unmodified source"}</td>
    <td class="policy-cell" data-label="BINARY ACCESS"><span class="policy-main">${label}</span><small class="policy-detail">${archived ? "For reference only" : "No release listed"}</small></td>
    <td data-label="DEVELOPMENT CHECKS">${item.review ? reviewLink(item) : `<a class="verification-link" href="${repo}/actions">${item.state === "recipe" ? "Candidate" : "Package CI"} ↗<small>Browse runs</small></a>`}</td>
    <td class="row-action" data-label="PACKAGE EVIDENCE"><nav class="evidence-links">${evidence}<a href="${repo}">Repository ↗</a></nav></td>
  </tr>`;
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
      access: ["retired", "unselected"].includes(recipe.state) ? "archive" : recipe.state,
      cves: recipe.patches.flatMap((patch) => patch.cves),
    };
    recipeRow(row); // Check the whole snapshot before replacing the verified-only view.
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

function render() {
  const query = search.value.trim().toLowerCase();
  const filtered = packages.filter((item) => {
    const matchesPolicy = activeFilter === "all" || item.access === activeFilter;
    const searchable = [item.source, item.targetName, item.baseVersion, item.version, reviewLabel(item),
      levels[item.review?.level], ...(item.review?.pending || []), ...item.cves,
      ...(item.patches || []).flatMap((patch) => [patch.title, patch.id, item.state === "unselected" ? patchScope(patch) : ""])].join(" ").toLowerCase();
    return matchesPolicy && searchable.includes(query);
  });
  rows.innerHTML = filtered.map((item) => item.state ? recipeRow(item) : packageRow(item)).join("");
  const filterCounts = {
    all: packages.length,
    recipe: packages.filter((item) => item.access === "recipe").length,
    baseline: packages.filter((item) => item.access === "baseline").length,
    archive: packages.filter((item) => item.access === "archive").length,
    sponsor: packages.filter((item) => item.access === "sponsor").length,
    public: packages.filter((item) => item.access === "public").length,
  };
  document.querySelectorAll(".filter-button").forEach((button) => {
    const value = filterCounts[button.dataset.filter];
    if (value !== undefined) button.querySelector("span").textContent = String(value).padStart(2, "0");
  });
  rows.closest("table").hidden = filtered.length === 0;
  empty.hidden = filtered.length !== 0;
  count.textContent = `${String(filtered.length).padStart(2, "0")} ${filtered.length === 1 ? "record" : "records"}`;
}

document.querySelectorAll(".filter-button").forEach((button) => {
  button.addEventListener("click", () => {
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
  search.focus();
  render();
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

fetch("/catalogue.json", { headers: { Accept: "application/json" } })
  .then((response) => {
    if (!response.ok) throw new Error("Catalogue request failed");
    return response.json();
  })
  .then(async (catalogue) => {
    if (catalogue.schemaVersion !== 3 || !catalogue.targets || !Array.isArray(catalogue.packages)) throw new Error("Unsupported catalogue schema");
    packages = catalogue.packages.flatMap((item) => Object.entries(item.targets || {}).map(([targetId, targetPolicy]) => {
      const target = catalogue.targets[targetId];
      if (!target) throw new Error("Package target is missing from catalogue target matrix");
      return { ...item, ...targetPolicy, review: undefined, targetId, targetName: target.displayName };
    }));
    render();
    try {
      const response = await fetch("/recipes.json");
      if (!response.ok) throw new Error("Recipe directory unavailable");
      const recipes = await response.json();
      const snapshot = await fetch("/verification-status.json")
        .then(result => result.ok ? result.json() : null).catch(() => null);
      addRecipes(recipes, catalogue, snapshot);
      render();
    } catch {
      document.querySelector("#recipe-error").hidden = false;
    }
  })
  .catch(() => {
    rows.closest("table").hidden = true;
    count.textContent = "Unavailable";
    error.hidden = false;
  });
