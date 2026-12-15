import { readFile, mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { createHash } from "node:crypto";
import inventory from "../site/release-inventory.js";
import { collectRecords, handleSecurityPage, recordShell } from "../worker/src/security-pages.js";

const origin = "https://getpatched.dev";
const esc = value => String(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;")
  .replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
const link = (path, text) => `<a href="${esc(path)}">${esc(text)}</a>`;
const date = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const pkg = name => "/package/" + name;
const cve = id => "/vulnerabilities/" + id.toLowerCase();
const tag = r => "https://github.com/getpatched/packaging-" + encodeURIComponent(r.source) +
  "/releases/tag/getpatched/" + encodeURIComponent(r.target) + "/" + encodeURIComponent(r.version);

function homepage(html, builds, sponsors) {
  const deadlines = sponsors.map(r => r.until).filter(t => Date.parse(t) > Date.now()).sort();
  const recent = builds.slice(0, 3);
  const same = recent.length && recent.every(r => r.publishedAt.slice(0, 10) === recent[0].publishedAt.slice(0, 10));
  const headings = [same ? "Time" : "Published", "Package", "Distribution", "Arch", "Fixes", "Release"];
  const rows = recent.map(r => {
    const clock = r.publishedAt.slice(11, 16);
    const stamp = same ? clock : date.format(new Date(r.publishedAt)) + " " + clock + " UTC";
    const fixes = r.cves === null ? "See release" : r.cves.length + (r.cves.length === 1 ? " CVE" : " CVEs");
    return `<tr><td><time datetime="${esc(r.publishedAt)}">${esc(stamp)}</time></td>
      <th scope="row">${link(pkg(r.source), r.source)}${r.cves === null ? "<code>" + esc(r.version) + "</code>" : ""}</th>
      <td>${esc(r.distribution)} ${esc(r.releaseVersion)}</td><td>${esc(r.architecture)}</td><td>${fixes}</td>
      <td><a href="${esc(tag(r))}" aria-label="Details for ${esc(r.source)} ${esc(r.version)} on ${esc(r.target)}">Details ↗</a></td></tr>`;
  });
  const table = `<table aria-label="Public builds by publication time"><thead><tr>${headings.map(h => "<th>" + h + "</th>").join("")}</tr></thead><tbody>${rows.join("")}</tbody></table>`;
  const distros = new Set(builds.map(r => r.distribution));
  const counts = {
    builds: builds.length, "sponsor-builds": deadlines.length, "release-total": builds.length + deadlines.length,
    cves: new Set(builds.flatMap(r => r.cves ?? [])).size,
    distros: new Set(builds.map(r => r.distribution + "/" + r.releaseVersion)).size,
    scope: distros.size === 1 ? builds[0].distribution + " releases" : "distribution releases",
    "cve-label": builds.some(r => r.cves === null) ? "CVEs in current builds" : "unique CVEs fixed",
    "release-date": same ? date.format(new Date(recent[0].publishedAt)) + " · UTC" : "",
  };
  for (const [id, value] of Object.entries(counts)) {
    html = html.replace(new RegExp(`id="${id}">[^<]*`), () => `id="${id}">${esc(value)}`);
  }
  return html.replace('id="recent"', () => `id="recent" data-snapshot="${esc(JSON.stringify(deadlines))}"`)
    .replace('class="stats frame" hidden', 'class="stats frame"')
    .replace('id="coverage" hidden', builds.length ? 'id="coverage"' : 'id="coverage" hidden')
    .replace(/<p data-feed-status.*?<\/p>/, builds.length ? "" : "<p>No public builds are listed yet.</p>")
    .replace('<div data-release-table></div>', () => `<div data-release-table>${builds.length ? table : ""}</div>`);
}

export async function generate(template, catalogue, recipes, feed, evidence, media = { candidates: [] }) {
  const builds = inventory.publicRecords(feed);
  const sponsors = inventory.sponsorRecords(evidence, catalogue, builds);
  if (!builds || !sponsors || !recipes?.length || !Array.isArray(recipes)) throw Error("Incomplete website feeds");
  const pages = new Map();
  const records = collectRecords(catalogue);
  function preview(path) {
    const matches = media.candidates.filter(item => item.path === path ||
      (path.startsWith("/patches/") && item.scope === "patch" && item.path.endsWith(path)));
    if (matches.length !== 1) return null;
    const [item] = matches;
    if (!/^[a-f0-9]{64}$/.test(item.key) || !item.builds.every(b => builds.some(r =>
      r.source === b.source && r.target === b.target && r.version === b.version))) throw Error("Inconsistent media evidence");
    return { item: { ...item, link: origin + item.path, alt: item.record.title || path },
      theme: "light", ready: item.themes.includes("light"), verified: item.themes.length > 0 };
  }
  const assets = { ASSETS: { fetch: () => Response.json(catalogue) } };
  for (const [kind, items] of [["vulnerabilities", records.vulnerabilities], ["patches", records.patches]]) {
    for (const [slug, entry] of items) {
      if (!entry) continue;
      const path = "/" + kind + "/" + slug;
      const response = await handleSecurityPage(new Request(origin + path), assets, preview);
      if (!response.ok) throw Error(path);
      pages.set(path, await response.text());
    }
  }
  const sources = [...new Set([...recipes, ...builds, ...catalogue.packages].map(r => r.source))].sort();
  const related = new Map();
  const directory = [];
  function record(path, title, description, body) {
    pages.set(path, recordShell({ title, description, canonical: origin + path,
      body: `<p class="record-eyebrow">${link("/directory", "Package directory")}</p><h1>${esc(title)}</h1><p class="record-summary">${esc(description)}</p>${body}` }));
  }
  for (const source of sources) {
    if (!/^[a-z0-9][a-z0-9.+-]+$/.test(source)) throw Error("Invalid source");
    const rows = recipes.filter(r => r.source === source);
    const releases = builds.filter(r => r.source === source);
    const links = new Map();
    function reference(path, label, detail) {
      links.set(path, link(path, label));
      if (!related.has(path)) related.set(path, { label, items: new Set() });
      related.get(path).items.add(`<li>${link(pkg(source), source)} · ${esc(detail)}</li>`);
    }
    for (const release of releases) {
      for (const id of release.cves ?? []) {
        if (!/^CVE-\d{4}-\d+$/.test(id)) throw Error("Invalid release CVE");
        reference(cve(id), id, release.target + " · " + release.version);
        related.get(cve(id)).items.add("<li>" + link(tag(release), source + " release " + release.version) + "</li>");
      }
    }
    function digestPath(patch) {
      if (!/^[a-f0-9]{64}$/.test(patch.sha256)) throw Error("Invalid patch digest");
      return "/patches/" + Buffer.from(source).toString("hex") + "-" + patch.sha256;
    }
    const policy = catalogue.packages.find(r => r.source === source);
    for (const entry of Object.values(policy?.targets || {})) {
      for (const v of entry.vulnerabilities || []) reference(cve(v.id), v.id, entry.version);
      for (const p of entry.patches || []) {
        const path = records.patches.get(p.slug) ? "/patches/" + p.slug : digestPath(p);
        reference(path, p.title, entry.version + " · " + p.sha256);
      }
    }
    const targets = rows.map(r => {
      const target = catalogue.targets[r.target]?.displayName || r.target || "Other revisions";
      const description = [target, r.state, r.state === "baseline" ? r.baseVersion : r.version].filter(Boolean).join(" · ");
      for (const patch of r.patches) {
        const known = Object.values(policy?.targets || {}).flatMap(t => t.patches || [])
          .find(p => p.sha256 === patch.sha256 && records.patches.get(p.slug));
        const patchPath = known ? "/patches/" + known.slug : digestPath(patch);
        reference(patchPath, patch.title, description + " · " + patch.sha256);
        for (const id of patch.cves) {
          if (!/^CVE-\d{4}-\d+$/.test(id)) throw Error("Invalid CVE");
          reference(cve(id), id, description + " · " + patch.title);
          related.get(cve(id)).items.add("<li>" + link(patchPath, patch.title) + "</li>");
          related.get(patchPath).items.add("<li>" + link(cve(id), id) + "</li>");
        }
      }
      return "<li>" + esc(description) + "</li>";
    });
    const binaries = releases.map(r => "<li>" + link(tag(r), r.target + " · " + r.version) + " · " + esc(r.publishedAt.slice(0, 10)) + "</li>");
    const section = (name, entries) => entries.length ? `<h2>${name}</h2><ul>${entries.join("")}</ul>` : "";
    record(pkg(source), source + " packages and patches", "GetPatched release history and build recipes for " + source + ". Recipe listings alone do not indicate availability.",
      section("Public releases", binaries) + section("Build recipes", targets) +
      section("CVEs and patches", [...links.values()].map(l => "<li>" + l + "</li>")) +
      link("https://github.com/getpatched/packaging-" + source, "Source repository ↗"));
    directory.push("<li>" + link(pkg(source), source) + "</li>");
  }
  for (const [path, { label, items }] of related) {
    if (pages.has(path)) {
      const references = "<h2>Package and recipe references</h2><ul>" + [...items].join("") + "</ul>";
      pages.set(path, pages.get(path).replace("</main>", () => references + "</main>"));
    } else record(path, label, "GetPatched recipe references for " + label + ". Inclusion does not establish a verified fix or public release.",
      "<ul>" + [...items].join("") + "</ul>");
  }
  record("/directory", "Package directory", "Browse GetPatched source packages, releases, patches and CVEs.", "<ul>" + directory.join("") + "</ul>");
  pages.set("/", homepage(template, builds, sponsors));
  return pages;
}

export async function snapshot(template, catalogue, recipes, get, repair) {
  try {
    const [feed, evidence, media] = await Promise.all([
      get("/api/public-releases"), get("/api/community-evidence"),
      get("/api/media?render=1").catch(() => undefined),
    ]);
    if (!media && !repair && process.argv.includes("--check-live")) throw Error("Media unavailable");
    return await generate(template, catalogue, recipes, feed, evidence, media);
  } catch (error) {
    if (!repair) throw error;
    // The deployed policy may be between revisions. Keep repairs deployable
    // without presenting empty inventories as observed zero counts.
    console.warn("::warning::Using bundled recipes and live homepage fallback", error.message);
    const pages = await generate(template, catalogue, recipes, { releases: [] }, { releases: [], sponsorComplete: true });
    pages.set("/", template);
    return pages;
  }
}

export function requireDirectory(response) {
  if (!/^[1-9]\d*$/.test(response.headers.get("x-getpatched-directory-run"))) {
    throw Error("Live recipe directory unavailable");
  }
  return response.json();
}

export async function candidateRecipes(get, policy, bundled) {
  try {
    const current = await get("/packages.json");
    if (JSON.stringify(current) === JSON.stringify(policy)) {
      const live = await get("/recipes.json");
      if (Array.isArray(live) && live.length) return live;
    }
  } catch {
    // Bootstrap or repair when the prior deployment cannot provide a directory.
  }
  return bundled;
}

async function build() {
  const read = path => readFile("site/" + path, "utf8");
  const get = async path => {
    const response = await fetch(origin + path, { signal: AbortSignal.timeout(30000) });
    if (!response.ok) throw Error(path + " unavailable");
    return path === "/recipes.json" ? requireDirectory(response) : response.json();
  };
  const repair = process.argv.includes("--repair");
  const candidate = repair || process.argv.includes("--candidate");
  const template = await read("index.html");
  const catalogue = JSON.parse(await read("catalogue.json"));
  const recipes = candidate
    ? await candidateRecipes(get, JSON.parse(await readFile("packages.json", "utf8")), JSON.parse(await read("recipes.json")))
    : await get("/recipes.json");
  const pages = await snapshot(template, catalogue, recipes, get, repair);
  const hash = createHash("sha256").update(JSON.stringify([...pages])).digest("hex");
  if (process.argv.includes("--check-live")) {
    const response = await fetch(origin + "/site-digest.txt");
    console.log("changed=" + (response.status !== 200 || await response.text() !== hash));
    return;
  }
  const urls = [...pages.keys(), "/method", "/releases", "/requests", "/roadmap", "/media"];
  for (const [path, body] of pages) {
    const file = "site" + (path === "/" ? "/index" : path) + ".html";
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, body);
  }
  await writeFile("site/sitemap.xml", '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' +
    urls.map(path => "<url><loc>" + esc(origin + path) + "</loc></url>").join("") + "</urlset>");
  await writeFile("site/robots.txt", "User-agent: *\nAllow: /\nSitemap: " + origin + "/sitemap.xml\n");
  await writeFile("site/site-digest.txt", hash);
  console.log("Static pages", pages.size);
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) await build();
