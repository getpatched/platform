import assert from "node:assert/strict";
import test from "node:test";
import gateway from "../src/index.js";
import { readFile } from "node:fs/promises";
import { generate, snapshot, requireDirectory, candidateRecipes } from "../../scripts/static-site.mjs";

const asset = name => readFile(new URL("../../site/" + name, import.meta.url), "utf8");
const catalogue = JSON.parse(await asset("catalogue.json"));
const recipes = JSON.parse(await asset("recipes.json"));
const home = await asset("index.html");
const evidence = { sponsorComplete: true, releases: [] };
const releases = ["one", "two", "three", "four"].map(source => ({
  source, target: "ubuntu-focal-amd64", distribution: "Ubuntu", releaseVersion: "20.04",
  architecture: "amd64", version: "1.2+getpatched1", cves: ["CVE-2025-1234"], publishedAt: "2026-12-07T04:05:00Z",
}));

test("standalone sitemap pages have one self-referencing canonical in the head", async () => {
  for (const slug of ["media", "method", "roadmap", "releases", "requests"]) {
    const html = await asset(slug + ".html");
    const head = html.split("</head>")[0];
    assert.equal(html.match(/rel="canonical"/g)?.length, 1, slug);
    assert.ok(head.includes(`<link rel="canonical" href="https://getpatched.dev/${slug}">`), slug);
  }
});

test("the initial response has counts, three builds and an indexable record graph", async () => {
  const pages = await generate(home, catalogue, recipes, { releases }, evidence);
  assert.match(pages.get("/"), /id="builds">4</);
  assert.equal(pages.get("/").match(/<time /g).length, 3);
  assert.doesNotMatch(pages.get("/"), /Loading public releases/);
  assert.match(pages.get("/package/one"), /CVE-2025-1234/);
  assert.match(pages.get("/vulnerabilities/cve-2025-1234"), /packaging-one\/releases\/tag/);
  for (const recipe of recipes) {
    assert.ok(pages.has("/package/" + recipe.source));
    for (const patch of recipe.patches) {
      for (const id of patch.cves) assert.ok(pages.has("/vulnerabilities/" + id.toLowerCase()));
    }
  }
  for (const [path, html] of pages) {
    assert.ok(html.includes('rel="canonical" href="https://getpatched.dev' + path + '"'), path);
    for (const [, href] of html.matchAll(/href="(\/(?:package|vulnerabilities|patches)\/[^"]+)"/g)) {
      if (!href.endsWith(".json")) assert.ok(pages.has(href), href);
    }
  }
});

test("incomplete feeds stop static publication", async () => {
  await assert.rejects(generate(home, catalogue, recipes, null, evidence));
  await assert.rejects(generate(home, catalogue, recipes, { releases }, {}));
});

test("canonical static CVEs retain verified media and evidence through the Worker", async () => {
  const target = "ubuntu-focal-amd64";
  const source = "libxml2";
  const { version, cves } = catalogue.packages.find(p => p.source === source).targets[target];
  const path = "/vulnerabilities/" + cves[0].toLowerCase();
  const build = { ...releases[0], source, version, cves };
  const media = { candidates: [{ key: "a".repeat(64), path, record: {}, themes: ["light"],
    builds: [{ source, target, version, run: 12345 }], patches: [] }] };
  const changed = structuredClone(recipes);
  const recipe = changed.find(r => r.source === source && r.target === target);
  recipe.patches[0].sha256 = "b".repeat(64);
  const pages = await generate(home, catalogue, changed, { releases: [build] }, evidence, media);
  const response = await gateway.fetch(new Request("https://getpatched.dev" + path), {
    ASSETS: { fetch: req => new Response(pages.get(new URL(req.url).pathname), { headers: { "content-type": "text/html" } }) },
  });
  const html = await response.text();
  assert.ok(html.includes("b".repeat(64)));
  assert.match(html, /packaging-libxml2\/releases\/tag/);
  assert.match(html, /og:image/);
  assert.match(html, /actions\/runs\/12345/);
  assert.match(html, /Published in the public signed APT repository/);
});

test("ambiguous catalogue slugs do not stop the site build or alias different patches", async () => {
  const copy = structuredClone(catalogue);
  const target = Object.values(copy.packages[0].targets)[0];
  const patch = target.patches[0];
  copy.packages.push({ ...copy.packages[0], source: "other-package" });
  const pages = await generate(home, copy, recipes, { releases }, evidence);
  assert.ok(!pages.has("/patches/" + patch.slug));
  for (const source of [copy.packages[0].source, "other-package"]) {
    const path = "/patches/" + Buffer.from(source).toString("hex") + "-" + patch.sha256;
    assert.ok(pages.get("/package/" + source).includes(path));
    assert.ok(pages.get(path).includes(patch.sha256));
  }
  assert.ok(!pages.get("/package/other-package").includes('href="/patches/' + patch.slug + '"'));
});

test("a policy transition blocks hourly replacement but permits the candidate repair path", async () => {
  const unavailable = async () => { throw Error("directory unavailable"); };
  await assert.rejects(snapshot(home, catalogue, recipes, unavailable, false));
  const pages = await snapshot(home, catalogue, recipes, unavailable, true);
  assert.equal(pages.get("/"), home);
  assert.ok(pages.has("/package/" + recipes[0].source));
  const workflow = await readFile(new URL("../../.github/workflows/worker-deploy.yml", import.meta.url), "utf8");
  assert.match(workflow, /if .*GITHUB_EVENT_NAME.*schedule.*then\s+node scripts\/static-site.mjs\s+elif .*workflow_dispatch.*REPAIR.*then\s+node scripts\/static-site.mjs --repair\s+else\s+node scripts\/static-site.mjs --candidate/);
});

test("an HTTP 200 bundled fallback cannot replace a live recipe inventory on schedule", async () => {
  assert.throws(() => requireDirectory(Response.json(recipes)), /unavailable/);
  assert.deepEqual(await requireDirectory(Response.json(recipes, {
    headers: { "x-getpatched-directory-run": "123" },
  })), recipes);
});

test("candidate builds retain newer recipes only from compatible public policy", async () => {
  const policy = { revision: 1 };
  const newer = [...recipes, { ...recipes[0], source: "new-source" }];
  const get = async path => path === "/packages.json" ? policy : newer;
  const selected = await candidateRecipes(get, policy, recipes);
  assert.ok((await generate(home, catalogue, selected, { releases }, evidence)).has("/package/new-source"));
  assert.equal(await candidateRecipes(get, { revision: 2 }, recipes), recipes);
  assert.equal(await candidateRecipes(async () => { throw Error(); }, policy, recipes), recipes);
});

test("uppercase CVE requests resolve the canonical static asset for recipe-only pages", async () => {
  const response = await gateway.fetch(new Request("https://getpatched.dev/vulnerabilities/CVE-2026-1234"), {
    ASSETS: { fetch: req => new Response(new URL(req.url).pathname, { headers: { "content-type": "text/html" } }) },
  });
  assert.equal(await response.text(), "/vulnerabilities/cve-2026-1234");
});

test("conditional static record requests preserve the asset validator", async () => {
  const request = new Request("https://getpatched.dev/vulnerabilities/cve-2026-1234", { headers: { "if-none-match": '"abc"' } });
  const response = await gateway.fetch(request, {
    ASSETS: { fetch: req => new Response(null, { status: 304, headers: { etag: req.headers.get("if-none-match") } }) },
  });
  assert.equal(response.status, 304);
  assert.equal(response.headers.get("etag"), '"abc"');
});

test("themed links to recipe-only patches and CVEs return static HTML", async () => {
  for (const path of ["/patches/" + "a".repeat(64), "/vulnerabilities/cve-2026-1234"]) {
    const response = await gateway.fetch(new Request("https://getpatched.dev" + path + "?theme=dark"), {
      ASSETS: { fetch: req => new URL(req.url).pathname === "/catalogue.json" ? Response.json(catalogue)
        : new Response(path, { headers: { "content-type": "text/html" } }) },
    });
    assert.equal(await response.text(), path);
  }
});

test("a media outage leaves public releases in candidate HTML", async () => {
  const get = async path => {
    if (path.includes("media")) throw Error("media unavailable");
    return path.includes("community") ? evidence : { releases };
  };
  await assert.rejects(snapshot(home, catalogue, recipes, get, false), /Media unavailable/);
  const pages = await snapshot(home, catalogue, recipes, get, false, false);
  assert.match(pages.get("/"), /<time /);
  assert.ok(pages.has("/package/one"));
});
