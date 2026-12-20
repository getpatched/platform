import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const asset = name => readFileSync(new URL("../site/" + name, import.meta.url), "utf8");

async function boot(recipes = JSON.parse(asset("recipes.json")), catalogue = JSON.parse(asset("catalogue.json")),
                    status = JSON.parse(asset("verification-status.json")), releases = [], evidence = [], whileLoading, clock = { Date, setTimeout() {} },
                    vex = JSON.parse(asset("vex/index.json")), reports = JSON.parse(asset("best-effort.json"))) {
  const elements = new Map();
  function element(selector) {
    if (!elements.has(selector)) elements.set(selector, {
      value: "", hidden: true, closest: element, querySelectorAll: () => [], contains: () => false,
      addEventListener(event, callback) { this[event] = callback; },
    });
    return elements.get(selector);
  }
  const filters = ["all", "released", "public", "sponsor", "verification", "publication", "blocked", "baseline", "archive"].map(filter => ({
    ...element(filter), dataset: { filter }, classList: { toggle() {} },
    querySelector: () => element(filter + "-count"), setAttribute() {},
  }));
  const document = { querySelector: element, querySelectorAll: () => filters, addEventListener() {} };
  const files = {
    "/best-effort.json": reports, "/vex/index.json": vex,
    "/recipes.json": recipes, "/verification-status.json": status, "/catalogue.json": catalogue,
    "/api/public-releases": releases && { releases }, "/api/community-evidence": Array.isArray(evidence) ? { releases: evidence, sponsorComplete: true } : evidence,
  };
  const fetch = async path => ({ ok: !!files[path], json: async () => files[path] });
  const loaded = vm.runInNewContext(asset("release-inventory.js") + asset("catalogue.js"), { document, fetch, AbortSignal, ...clock });
  whileLoading?.(filters);
  await loaded;
  return {
    document,
    select: name => filters.find(button => button.dataset.filter === name).click(),
    search(value) {
      const field = element("#package-search");
      field.value = value;
      field.input();
    },
    html: () => element("#package-rows").innerHTML,
    summary: () => element("#publication-summary").textContent,
    overview: () => element("#verification-overview").textContent,
    count: name => element(name + "-count").textContent,
    disabled: name => filters.find(button => button.dataset.filter === name).disabled,
    unavailable: name => !element("#" + name + "-error").hidden,
    partial: () => !element("#recipe-error").hidden,
  };
}

test("exact scanner review and downloads are independent of publication and fail closed on drift", async () => {
  const ui = await boot();
  ui.search("tiff");
  assert.match(ui.html(), /Scanner review/);
  assert.match(ui.html(), /href="\/vex\/49081658157.json"/);
  assert.match(ui.html(), /href="\/vex\/bundle.json"/);
  assert.match(ui.html(), /2 raw matches/);
  ui.search("libpng");
  assert.doesNotMatch(ui.html(), /OpenVEX/);
  const index = JSON.parse(asset("vex/index.json"));
  for (const r of index.targets) r.commit = "0".repeat(40);
  const stale = await boot(undefined, undefined, undefined, [], [], undefined, undefined, index);
  assert.doesNotMatch(stale.html(), /OpenVEX/);
  assert.match(stale.html(), /Scanner review unavailable/);
});

test("package search keeps verification, development, baseline and history separate", async () => {
  const ui = await boot();
  assert.equal(ui.partial(), false);
  assert.equal(ui.html().match(/data-source="libgit2"/g).length, 3); // two verified and an archive
  ui.search("CVE-2026-41080");
  assert.match(ui.html(), /expat.*?Bookworm/is);
  assert.doesNotMatch(ui.html(), /Hosted verification passed|Public immediately|\/releases/);
  ui.search("CVE-2026-69186");
  assert.match(ui.html(), /Retired/);
  ui.select("public");
  assert.equal(ui.html(), "");
  ui.search("");
  ui.select("baseline");
  ui.search("apache2");
  assert.match(ui.html(), /apache2/);
  assert.doesNotMatch(ui.html(), /Published|\.patch|\+getpatched/);
  ui.search("");
  ui.select("archive");
  assert.match(ui.html(), /CVE-2026-12912/);
  assert.doesNotMatch(ui.html(), /Hosted verification passed/);
});

test("a same-version patch change cannot inherit release evidence", async () => {
  const recipes = JSON.parse(asset("recipes.json"));
  const row = recipes.find(r => r.source === "libarchive" && r.target === "ubuntu-focal-amd64");
  row.patches[0].sha256 = "0".repeat(64);
  row.patches[0].title = "<img onerror=alert(1)>";
  const ui = await boot(recipes);
  ui.search("onerror");
  ui.select("verification");
  assert.match(ui.html(), /&lt;img/);
  assert.doesNotMatch(ui.html(), /<img|Published|Hosted verification passed/);
});

test("a directory outage keeps verified downloads visible and warns about missing data", async () => {
  const ui = await boot(null);
  assert.equal(ui.partial(), true);
  assert.ok(ui.disabled("archive"));
  assert.equal(ui.count("archive"), "—");
  ui.select("archive");
  assert.match(ui.html(), /Published in the public signed APT repository/);
});

test("verified rows retain the exact recipe and unselected files link their declared scope", async () => {
  const ui = await boot();
  ui.search("libarchive");
  const recipes = JSON.parse(asset("recipes.json"));
  const focal = recipes.find(r => r.source === "libarchive" && r.target === "ubuntu-focal-amd64");
  assert.equal(ui.html().match(/data-source="libarchive"/g).length, 2);
  for (const file of ["package-manifest.json", "targets/ubuntu/focal-amd64.json", "patches/metadata.json", ".github/workflows/package-ci.yml"]) {
    assert.ok(ui.html().includes("/blob/" + focal.commit + "/" + file));
  }
  ui.search("CVE-2026-12912");
  assert.match(ui.html(), /debian-bookworm-amd64 · 4.5.0-6\+deb12u4/);
  assert.match(ui.html(), /\/blob\/[0-9a-f]{40}\/patches\/metadata.json/);
  assert.doesNotMatch(ui.html(), /Hosted verification passed/);
});

test("broken CVE data cannot corrupt verified search", async () => {
  for (const cves of [null, [], ["invalid"]]) {
    const recipes = JSON.parse(asset("recipes.json"));
    recipes.at(-1).patches[0].cves = cves;
    const ui = await boot(recipes);
    assert.ok(ui.partial());
    ui.search("libarchive");
    assert.match(ui.html(), /Published in the public signed APT repository/);
    assert.doesNotMatch(ui.html(), /data-state/);
  }
});

test("legacy patchUrl rows remain available alongside separate recipes", async () => {
  const catalogue = JSON.parse(asset("catalogue.json"));
  const focal = catalogue.packages.find(p => p.source === "libarchive").targets["ubuntu-focal-amd64"];
  delete focal.patches;
  const ui = await boot(undefined, catalogue);
  assert.equal(ui.partial(), false);
  ui.search("libarchive");
  assert.ok(ui.html().includes(focal.patchUrl));
  assert.match(ui.html(), /Published in the public signed APT repository/);
  assert.match(ui.html(), /data-state="recipe"/);
  assert.equal(ui.html().match(/data-source="libarchive"/g).length, 3);
  for (const releases of [[build("libarchive")], null]) {
    const observed = await boot(undefined, catalogue, undefined, releases);
    observed.search("libarchive");
    assert.equal((observed.html().match(/Awaiting publication<small>/g) || []).length, releases ? 1 : 0);
    if (releases) assert.match(observed.html(), /Debian 13.*Awaiting publication.*Release on hold/s);
    assert.doesNotMatch(observed.html(), /Awaiting publication<small>Security verified/);
    assert.match(observed.html(), /Availability unconfirmed/);
  }
});

test("dated signed index observations are distinct from earlier release reviews", async () => {
  const catalogue = JSON.parse(asset("catalogue.json"));
  const focal = catalogue.packages.find(p => p.source === "libarchive").targets["ubuntu-focal-amd64"];
  focal.publicIndex = { listed: false, checked: "2026-12-13T04:15:00Z", run: 42, attempt: 2 };
  const ui = await boot(undefined, catalogue);
  ui.search("libarchive");
  assert.match(ui.html(), /At last release review · Published/);
  assert.match(ui.html(), /Absent from signed public APT indexes · Refreshed 2026-12-13 04:15 UTC/);
  assert.match(ui.html(), /platform\/actions\/runs\/42\/attempts\/2/);
});

test("reviewed builds, security outcomes and release evidence stay distinct", async () => {
  const ui = await boot();
  assert.match(ui.overview(), /12 of 13 reviewed targets passed security checks.*1 build validated/);
  ui.search("build validated");
  assert.match(ui.html(), /libpng1.6.*Build validated.*CVE-2025-65018.*Debian Bullseye.*Ubuntu Jammy/s);
  assert.match(ui.html(), /Baseline inconclusive · CVE-2025-65018.*Candidate security checks did not run/s);
  assert.doesNotMatch(ui.html(), /Security verified|Released|Published|\/releases/);
  ui.search("tiff");
  assert.equal(ui.html().match(/Awaiting publication<small>Security verified/g)?.length, 3);
  assert.match(ui.html(), /Public release policy.*No production release/s);
  assert.doesNotMatch(ui.html(), /Released|\/releases\/tag\/|\/releases\/download\//);
  const catalogue = JSON.parse(asset("catalogue.json"));
  const focal = catalogue.packages.find(p => p.source === "brotli").targets["ubuntu-focal-amd64"];
  focal.publicIndex = { listed: true, checked: "2026-12-13T14:00:00Z", run: 500, attempt: 1, sha256: "f".repeat(64) };
  const signed = await boot(undefined, catalogue);
  signed.search("brotli");
  assert.match(signed.html(), /Released/);
  focal.publicIndex.listed = false;
  const absent = await boot(undefined, catalogue);
  absent.search("brotli");
  assert.doesNotMatch(absent.html(), /Released/);
});

test("stale, invalid or missing snapshots cannot promote candidates", async () => {
  for (const change of [r => r.commit = "f".repeat(40), r => r.patches.reverse(),
                        r => r.patches[0].cves.push("CVE-2025-12345"),
                        r => r.baseVersion += "1", r => r.version += "1"]) {
    const recipes = JSON.parse(asset("recipes.json"));
    const row = recipes.find(r => r.source === "libpng1.6" && r.state === "recipe");
    change(row);
    row.review = { level: "security-verified" };
    const ui = await boot(recipes);
    ui.search("libpng1.6");
    assert.match(ui.html(), /Candidate/);
    assert.doesNotMatch(ui.html(), /Build validated|Security verified/);
    assert.doesNotMatch(ui.overview(), /12 of 12/);
  }
  const bad = JSON.parse(asset("verification-status.json"));
  bad.targets.find(r => r.source === "libpng1.6").level = "security-verified";
  const missingScope = JSON.parse(asset("verification-status.json"));
  delete missingScope.targets.find(r => r.source === "libpng1.6").checkedCves;
  const duplicate = JSON.parse(asset("verification-status.json"));
  duplicate.targets.push(duplicate.targets.find(r => r.source === "libpng1.6"));
  for (const status of [null, bad, missingScope, duplicate, { schemaVersion: 1, targets: [null] }]) {
    const ui = await boot(undefined, undefined, status);
    assert.equal(ui.partial(), false);
    assert.match(ui.html(), /Published in the public signed APT repository/);
    ui.search("libpng1.6");
    assert.match(ui.html(), /Candidate/);
    assert.doesNotMatch(ui.html(), /Build validated|Security verified/);
    assert.equal(ui.count("blocked"), "—");
    assert.equal(ui.count("verification"), "—");
    assert.doesNotMatch(ui.html(), /Awaiting verification/);
  }
});

test("a new policy-backed commit cannot inherit earlier verification", async () => {
  const recipes = JSON.parse(asset("recipes.json"));
  const recipe = recipes.find(r => r.source === "brotli" && r.state === "recipe");
  recipe.commit = "d".repeat(40);
  const ui = await boot(recipes);
  ui.search("brotli");
  assert.match(ui.overview(), /11 of 13.*1 awaiting a current match/);
  assert.match(ui.html(), /Earlier policy review/);
  ui.select("verification");
  ui.search("Candidate");
  assert.match(ui.html(), /Candidate/);
  assert.ok(ui.html().includes("/blob/" + recipe.commit + "/"));
  assert.doesNotMatch(ui.html(), /Hosted verification passed|Security verified|Released|Published/);
});

async function releaseList(releases, evidence = [], clock = { Date, setTimeout() {} }) {
  function element() {
    return {
      children: [], hidden: true,
      append(node) { this.children.push(node); },
      replaceChildren(node) { this.children = [node]; },
      setAttribute(key, value) { this[key] = value; },
      createTHead: element,
      createTBody() { return this.body = element(); },
      insertRow() { const row = element(); this.append(row); return row; },
      insertCell() { const cell = element(); this.append(cell); return cell; },
    };
  }
  const nodes = { "[data-feed-status]": { hidden: false } };
  const querySelector = key => nodes[key] ??= element();
  nodes[".release-list"] = { id: "recent", querySelector };
  const document = { querySelector, createElement: element };
  const files = {
    "/api/public-releases": releases && { releases },
    "/api/community-evidence": evidence && { releases: evidence, sponsorComplete: true },
    "/catalogue.json": JSON.parse(asset("catalogue.json")),
  };
  const fetch = async path => ({ ok: !!files[path], json: async () => files[path] });
  await vm.runInNewContext(asset("release-inventory.js") + asset("releases.js"), { document, fetch, AbortSignal, ...clock });
  return { nodes, rows: nodes["[data-release-table]"]?.children[0]?.body.children };
}

test("recent builds are capped, totals cover all builds, CVEs and releases are distinct", async () => {
  const builds = ["22.04", "20.04", "20.04", "20.04"].map((releaseVersion, i) => ({
    source: "pkg-" + i, target: "ubuntu-focal-amd64", distribution: "Ubuntu", releaseVersion,
    architecture: "amd64", version: "1.2+getpatched1", publishedAt: "2026-12-07T04:05:00.000Z",
    cves: [i === 3 ? "CVE-2026-1234" : "CVE-2026-1235"],
  }));
  const { nodes, rows } = await releaseList(builds);
  assert.equal(rows.length, 3);
  assert.equal(nodes["#builds"].textContent, 4);
  assert.equal(nodes["#cves"].textContent, 2);
  assert.equal(nodes["#distros"].textContent, 2);
  assert.equal(nodes["#scope"].textContent, "Ubuntu releases");
  assert.match(nodes["#release-date"].textContent, /7 Dec 2026 · UTC/);
  assert.equal(rows[1].children[0].children[0].textContent, "04:05");
  assert.equal(rows[1].children[5].children[0].href,
    "https://github.com/getpatched/packaging-pkg-1/releases/tag/getpatched/ubuntu-focal-amd64/1.2%2Bgetpatched1");
  builds[2].publishedAt = "2026-12-06T22:34:00.000Z";
  builds[2].distribution = "Debian";
  const mixed = await releaseList(builds);
  assert.match(mixed.rows[2].children[0].children[0].textContent, /6 Dec 2026 22:34 UTC/);
  assert.equal(mixed.nodes["#distros"].textContent, 3);
  builds[2] = { ...builds[1], version: "1.1+getpatched1", cves: null };
  const history = await releaseList(builds);
  assert.match(history.rows[1].children[5].children[0]["aria-label"], /pkg-1 1\.2\+getpatched1/);
  assert.match(history.rows[2].children[5].children[0]["aria-label"], /pkg-1 1\.1\+getpatched1/);
  assert.equal(history.nodes["#cves"].textContent, 2);
  assert.equal(history.nodes["#cve-label"].textContent, "CVEs in current builds");
  assert.equal(history.rows[2].children[4].textContent, "See release");
  assert.equal(history.rows[2].children[1].children[0].textContent, builds[2].version);
});

test("an unavailable inventory never displays zero public builds", async () => {
  const failed = await releaseList(null);
  assert.match(failed.nodes["[data-feed-status]"].textContent, /unavailable/);
  assert.equal(failed.nodes["#builds"], undefined);
  const empty = await releaseList([]);
  assert.equal(empty.nodes["#builds"].textContent, 0);
  assert.match(empty.nodes["[data-feed-status]"].textContent, /No public builds/);
});

function build(source) {
  const target = "ubuntu-focal-amd64";
  const { version, cves } = JSON.parse(asset("catalogue.json")).packages.find(p => p.source === source).targets[target];
  return { source, target, version, cves, publishedAt: "2026-12-07T04:05:00.000Z",
    distribution: "Ubuntu", releaseVersion: "20.04", architecture: "amd64" };
}

test("a successor recipe retains the published build's assessment only on the exact public row", async () => {
  const recipes = JSON.parse(asset("recipes.json"));
  const live = build("libarchive");
  const next = recipes.find(r => r.source === live.source && r.target === live.target);
  next.version = live.version.replace(/getpatched1$/, "getpatched2");
  next.commit = "d".repeat(40);
  const ui = await boot(recipes, undefined, undefined, [live]);
  ui.search(live.source);
  ui.select("public");
  assert.match(ui.html(), /href="\/vex\/49071376760.json"/);
  assert.match(ui.html(), /href="\/vex\/bundle.json"/);
  ui.select("verification");
  assert.ok(ui.html().includes(next.version));
  assert.doesNotMatch(ui.html(), /49071376760/);
  const changed = JSON.parse(asset("catalogue.json"));
  changed.packages.find(p => p.source === live.source).targets[live.target].patches[0].sha256 = "0".repeat(64);
  const stale = await boot(recipes, changed, undefined, [live]);
  stale.select("public");
  assert.doesNotMatch(stale.html(), /49071376760/);
});

test("the homepage counts a sponsor build once and moves it to public on promotion", async () => {
  const early = { ...build("libxml2"), channel: "early", until: new Date(Date.now()+60000).toISOString() };
  const published = build("libarchive");
  const { nodes } = await releaseList([published], [early, early, { ...early, version: "wrong" }]);
  assert.equal(nodes["#release-total"].textContent, 2);
  assert.equal(nodes["#sponsor-builds"].textContent, 1);
  assert.equal(nodes["#builds"].textContent, 1);
  const after = await releaseList([published, build("libxml2")], [early]);
  assert.equal(after.nodes["#release-total"].textContent, 2);
  assert.equal(after.nodes["#sponsor-builds"].textContent, 0);
  assert.equal(after.nodes["#builds"].textContent, 2);
});

test("one catalogue joins public releases by source, target and version without copying CVEs to old builds", async () => {
  const current = build("libgit2");
  const old = { ...current, version: "0.0.9+getpatched1", cves: null, publishedAt: "2026-12-01T04:05:00.000Z" };
  const ui = await boot(undefined, undefined, undefined, [current, old]);
  assert.equal(ui.count("public"), "2");
  assert.equal(ui.html().match(/data-source="libgit2"/g).length, 4);
  ui.select("public");
  assert.match(ui.html(), /7 Dec 2026.*1 Dec 2026/s);
  assert.doesNotMatch(ui.html(), /Jammy|22\.04|poppler/);
  ui.search("focal");
  assert.equal(ui.html().match(/data-source=/g).length, 2);
  ui.search("0.0.9+getpatched1");
  assert.match(ui.html(), /releases\/tag\/getpatched\/ubuntu-focal-amd64\/0\.0\.9%2Bgetpatched1/);
  assert.doesNotMatch(ui.html(), /CVE-\d|Security verified/);
  assert.match(ui.html(), /Scanner review unavailable for this build/);
  assert.doesNotMatch(ui.html(), /OpenVEX/);
  ui.search(current.cves[0]);
  assert.equal(ui.html().match(/data-source=/g).length, 1);
  assert.match(ui.html(), /04:05 UTC/);
  ui.select("publication");
  ui.search("poppler");
  assert.match(ui.html(), /Debian/);
});

test("the release queue distinguishes current verification, publication, holds, baselines and retirement", async () => {
  const live = ["libarchive", "libxml2", "libgit2", "poppler"].map(source => build(source));
  const ui = await boot(undefined, undefined, undefined, live);
  assert.equal(ui.count("publication"), "16"); // Includes Jammy in this four-release fixture.
  assert.equal(ui.count("verification"), "0");
  assert.equal(ui.count("blocked"), "1");
  assert.equal(ui.count("baseline"), "5");
  assert.equal(ui.count("archive"), "5");
  ui.select("blocked");
  assert.match(ui.html(), /libpng1.6.*Verification blocked/s);
  ui.select("publication");
  assert.match(ui.html(), /tiff.*Awaiting publication/s);
  assert.doesNotMatch(ui.html(), /libpng1.6|apache2/);
  assert.match(ui.html(), /curl.*Awaiting publication.*Release on hold/s);
  assert.match(ui.summary(), /8 security verified.*8 best effort/i);
  assert.equal(ui.html().split("Independent installed checks pending").length - 1, 8);
  ui.select("verification");
  assert.doesNotMatch(ui.html(), /Independent installed checks pending/);
  assert.doesNotMatch(ui.html(), /imagemagick|libpng1.6|apache2|tiff/);
  const outage = await boot(undefined, undefined, null);
  for (const group of ["publication", "verification", "blocked"]) assert.equal(outage.count(group), "—");
  assert.equal(outage.count("baseline"), "5");
});

test("incomplete sponsor snapshots leave channel totals and sponsor availability unknown", async () => {
  for (const sponsorComplete of [undefined, null, "false"]) {
    const partial = await boot(undefined, undefined, undefined, [], { releases: [], sponsorComplete });
    assert.equal(partial.count("sponsor"), "—");
  }
  const ui = await boot(undefined, undefined, undefined, [build("poppler")], { releases: [], sponsorComplete: false });
  assert.equal(ui.count("publication"), "—");
  assert.equal(ui.count("sponsor"), "—");
  assert.equal(ui.count("released"), "—");
  assert.equal(ui.count("public"), "1");
  ui.search("brotli");
  assert.match(ui.html(), /Availability unconfirmed/);
  assert.doesNotMatch(ui.html(), /Awaiting publication/);
});

test("the Releases filter combines both channels without counting development or history", async () => {
  const early = { ...build("libxml2"), channel: "early", until: new Date(Date.now()+60000).toISOString() };
  const ui = await boot(undefined, undefined, undefined, [build("poppler")], [early]);
  assert.equal(ui.count("released"), "2");
  ui.select("released");
  assert.equal(ui.html().match(/data-source=/g).length, 2);
  assert.match(ui.html(), /libxml2/);
  assert.match(ui.html(), /poppler/);
  ui.search("libxml2");
  assert.equal(ui.count("released"), "1");
  assert.equal(ui.count("verification"), "0");
  const partial = await boot(undefined, undefined, undefined, [build("poppler")], null);
  assert.equal(partial.count("released"), "—");
  assert.equal(partial.count("public"), "1");
  const home = await releaseList([build("poppler")], null);
  assert.equal(home.nodes["#release-total"].textContent, "—");
  assert.equal(home.nodes["#sponsor-builds"].textContent, "—");
  assert.equal(home.nodes["#builds"].textContent, 1);
});

test("only active, exact sponsor evidence qualifies and public releases take priority", async () => {
  const early = { ...build("libxml2"), channel: "early", until: new Date(Date.now() + 60000).toISOString() };
  const load = (releases, evidence) => boot(undefined, undefined, undefined, releases, evidence);
  const ui = await load([], [early]);
  ui.select("sponsor");
  assert.match(ui.html(), /libxml2.*\/account/s);
  assert.doesNotMatch(ui.html(), /brotli|c-ares/);
  for (const invalid of [{ until: "2020-01-01" }, { channel: "public" }, { version: "other" }, { target: "other" }]) {
    assert.equal((await load([], [{ ...early, ...invalid }])).count("sponsor"), "0");
  }
  assert.equal((await load([build("libxml2")], [early])).count("sponsor"), "0");
});

test("unavailable feeds do not fabricate availability or hide known evidence", async () => {
  const missing = await boot(undefined, undefined, undefined, null, null);
  assert.ok(missing.unavailable("public") && missing.unavailable("sponsor"));
  assert.equal(missing.count("public"), "—");
  assert.match(missing.html(), /libpng1\.6/);
  const invalid = await boot(undefined, undefined, undefined, [null], [null]);
  assert.ok(invalid.unavailable("public") && invalid.unavailable("sponsor"));
  const partial = await boot(null, null, null, [build("libarchive")]);
  assert.match(partial.html(), /libarchive.*releases\/tag/s);
});

test("legacy method, about and catalogue fragments resolve on both entry points", () => {
  for (const [pathname, hash, expected] of [["/", "#process", "/method"], ["/releases", "#about", "/method"],
    ["/", "#catalogue", "/releases"], ["/releases", "#evidence", null]]) {
    let destination;
    const location = { pathname, hash, search: "?q=1", replace(url) { destination = url; } };
    vm.runInNewContext(asset("legacy-links.js"), { location, window: { addEventListener() {} } });
    assert.equal(destination, expected ? expected + "?q=1" + hash : undefined);
  }
});

test("an early filter click cannot strand the catalogue on a failed feed", async () => {
  for (const group of ["public", "sponsor"]) {
    const ui = await boot(undefined, undefined, undefined, null, null, filters => {
      filters.find(button => button.dataset.filter === group).click();
    });
    assert.equal(ui.count(group), "—");
    assert.match(ui.html(), /data-source="libarchive"/);
    assert.ok(asset("releases.html").includes('disabled data-filter="' + group + '"'));
  }
});

test("an expired early window cannot infer the next state from the previous public snapshot", async () => {
  let now = Date.parse("2026-12-10T00:00:00Z");
  let tick;
  const clock = {
    Date: class extends Date { static now() { return now; } },
    setTimeout(callback, ms) { tick = () => { now += ms; callback(); }; },
  };
  const early = { ...build("libxml2"), channel: "early", until: new Date(now + 60000).toISOString() };
  const ui = await boot(undefined, undefined, undefined, [], [early], undefined, clock);
  assert.equal(ui.count("released"), "1");
  assert.match(ui.html(), /Sponsor early access/);
  const rows = ui.document.querySelector("#package-rows");
  const button = { getAttribute: () => "details-other", setAttribute(name, value) { this[name] = value; } };
  const link = { href: "/patches/example", focus() { this.focused = true; } };
  const panel = { hidden: true, previousElementSibling: { querySelector: () => button }, querySelectorAll: () => [link] };
  rows.querySelectorAll = () => [button];
  rows.contains = () => true;
  ui.document.activeElement = { tagName: "A", href: link.href, closest: () => ({ id: "details-other" }) };
  ui.document.getElementById = id => id === "details-other" ? panel : null;
  tick();
  assert.equal(panel.hidden, false);
  assert.equal(button["aria-expanded"], "true");
  assert.ok(link.focused);
  ui.search(early.version);
  assert.equal(ui.count("sponsor"), "0");
  assert.equal(ui.count("released"), "0");
  assert.match(ui.html(), /Availability unconfirmed/);
  assert.doesNotMatch(ui.html(), /Awaiting publication|Publicly available|Sponsor early access/);
});

test("combined outages keep unknown counts distinct from observed development records", async () => {
  const ui = await boot(null, undefined, null, null, null);
  assert.ok(ui.disabled("verification"));
  assert.equal(ui.count("verification"), "—");
  const policyOnly = await boot(null);
  assert.equal(policyOnly.disabled("publication"), true);
  assert.match(policyOnly.html(), /brotli/);
});

test("retired build versions are visible with their source version", async () => {
  const item = JSON.parse(asset("recipes.json")).find(row => row.state === "retired");
  const ui = await boot();
  ui.select("archive");
  ui.search(item.version);
  assert.ok(ui.html().includes("<code>" + item.version + "</code>"));
  assert.ok(ui.html().includes("Source " + item.baseVersion));
});

test("best effort reports are searchable, revision-specific and never release evidence", async () => {
  const recipe = {source: "curl", state: "recipe", target: "debian-trixie-amd64",
    commit: "ed878e88f61c9242cf6e159dd7fdf69c72791b0b",
    baseVersion: "8.14.1-2+deb13u7", version: "8.14.1-2+deb13u7+getpatched1",
    patches: [
      {kind: "security", file: "a.patch", title: "Backport", cves: ["CVE-2026-94266"],
        sha256: "bfd729d32ec7b96f5a9d29fac39d0c8f8361c42c95cb96ada8924a65ed127083"},
      {kind: "build-compatibility", file: "b.patch", title: "Timing", cves: [],
        sha256: "3eab9afd330c9c8d59ddfb1c26885076223d556c774cd4d3a96455af952a4331"}
    ]};
  const snapshot = JSON.parse(asset("verification-status.json"));
  snapshot.targets = snapshot.targets.filter(r => r.source !== "curl");
  const ui = await boot([recipe], undefined, snapshot);
  ui.search("best effort");
  assert.match(ui.html(), /Awaiting publication.*Release on hold/s);
  assert.match(ui.html(), /Best effort/);
  assert.match(ui.html(), /Independent installed checks pending/);
  assert.match(ui.html(), /curl-trixie-ed878e88\.md/);
  assert.doesNotMatch(ui.html(), /Security verified|class="installer"|releases\/tag/);
  for (const change of [{commit: "a".repeat(40)}, {version: "3"}, {baseVersion: "2"},
                        {patches: [...recipe.patches].reverse()},
                        {patches: [{...recipe.patches[0], cves: ["CVE-2026-12345"]}, recipe.patches[1]]}]) {
    const changed = await boot([{...recipe, ...change}], undefined, snapshot);
    assert.doesNotMatch(changed.html(), /Best effort|curl-trixie-ed878e88/);
  }
  assert.doesNotMatch((await boot([recipe], undefined, null)).html(), /Best effort/);
});

test("missing or ambiguous reviews leave builds in verification", async () => {
  const reports = JSON.parse(asset("best-effort.json"));
  for (const data of [null, [], [...reports, ...reports], reports.map(r => ({...r, file: "../bad"}))]) {
    const ui = await boot(undefined, undefined, undefined, [], [], undefined, undefined, undefined, data);
    assert.equal(ui.count("verification"), "8");
    assert.doesNotMatch(ui.html(), /best-effort|Release on hold/);
  }
  for (const report of reports) {
    const text = asset("../docs/reports/" + report.file);
    for (const field of [report.source, report.commit, report.version, report.baseVersion,
                        ...report.patches.flatMap(([hash, , cves]) => [hash, ...cves])]) {
      assert.ok(text.includes(field), report.file + " missing " + field);
    }
  }
});

test("public legacy builds keep their terms alongside channel-only candidates", async () => {
  const catalogue = JSON.parse(asset("catalogue.json"));
  const old = build("libxml2");
  const candidate = catalogue.packages.find(p => p.source === "brotli").targets[old.target];
  delete candidate.earlyBinaryLicenseId;
  delete candidate.earlyRedistributionAllowed;
  delete candidate.earlyUse;
  candidate.restrictionScope = "official-binary-channel-only";
  const ui = await boot(undefined, catalogue, undefined, [old]);
  ui.search("brotli");
  assert.match(ui.html(), /Component licenses govern redistribution/);
  assert.doesNotMatch(ui.html(), /version 1.2 terms/);
  ui.search("libxml2");
  ui.select("public");
  assert.match(ui.html(), /version 1.2 terms/);
  assert.doesNotMatch(ui.html(), /Component licenses govern redistribution/);
});
