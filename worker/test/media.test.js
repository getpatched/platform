import { handleSecurityPage } from "../src/security-pages.js";
import { targetFile, checkSelection, processPending } from "../../scripts/social-evidence.mjs";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { plan, available, objectKey, sizes, renderer } from "../src/media.js";
import { uploadKit, download } from "../src/media-storage.js";

test("the same patch on two packages and two targets retains all evidence without double counting", async () => {
  const catalogue = JSON.parse(readFileSync(new URL("../../site/catalogue.json", import.meta.url)));
  const target = "ubuntu-focal-amd64", second = "ubuntu-jammy-amd64";
  const record = catalogue.packages.find(p => p.source === "libxml2").targets[target];
  const proof = { source: "first", target, version: record.version, commit: "a".repeat(40),
    run: 42, channel: "public", advisoryPackages: Object.fromEntries(record.cves.map(id => [id, ["binary"]])) };
  catalogue.packages = ["first", "second"].map(source => ({source, targets: {[target]:record,[second]:record}}));
  const releases = [proof,{...proof,target:second},{...proof,source:"second"}];
  const items = await plan(catalogue, releases);
  const cve = items.find(item => item.scope === "vulnerability");
  for (const theme of ["light", "dark"]) {
    for (const text of Object.values(cve.captions[theme])) assert.ok(text.includes(cve.link + "?theme=" + theme));
  }
  const page = path => handleSecurityPage(new Request("https://getpatched.dev" + path),
    { ASSETS: { fetch: () => Response.json(catalogue) } },
    async () => ({ item: cve, theme: "dark", ready: true, verified: true }));
  const html = await (await page(cve.path)).text();
  assert.match(html, /packaging-first\/blob\/a{40}\/patches/);
  assert.match(html, /packaging-second\/blob\/a{40}\/patches/);
  assert.match(html, /Partial target coverage/);
  assert.equal((html.match(/Fix verified for this target/g) || []).length, 3);
  const saved = record.verification;
  record.verification = null;
  const unverified = await (await page(cve.path)).text();
  assert.match(unverified, /No verified patch/);
  assert.doesNotMatch(unverified, /Fix verified for this target|verified for every listed target/);
  assert.match(unverified, /packaging-first\/blob/);
  record.verification = saved;
  assert.equal((await page("/patches/" + record.patches[0].slug)).status, 404);
  assert.equal((await (await page(cve.path + ".json")).json()).patched, false);
  assert.equal(cve.summary, "2 packages · 2 targets · 3 builds");
  assert.equal(items.filter(item=>item.scope === "vulnerability").length, 2);
  assert.equal(items.filter(item=>item.scope === "target").length, 3);
  assert.equal(items.filter(item=>item.scope === "patch").length, 2);
  assert.equal(new Set(items.map(item=>item.key)).size,items.length);
  assert.deepEqual(await plan(catalogue, [{...proof,channel:"early"}]), []);
  assert.deepEqual(await plan(catalogue,[proof,proof]), []);
  assert.deepEqual(await plan(catalogue,[{...proof,version:"wrong"}]), []);
  const collision = structuredClone(catalogue);
  collision.packages[0].targets[second] = { ...record,
    patches: record.patches.map(p => ({ ...p, id: p.id + "-other" })) };
  const collisions = [];
  assert.deepEqual(await plan(collision, releases.slice(0, 2), collisions), []);
  assert.deepEqual(collisions, [{ source:"first", target:second }]);
  const incomplete = structuredClone(catalogue);
  incomplete.packages[0].targets[second] = { ...record, patches: [] };
  const missingPatch = [];
  const omitted = { ...proof, target: second,
    advisoryPackages: { ...proof.advisoryPackages, "CVE-2026-53584": ["binary"] } };
  const mismatch = [];
  assert.deepEqual(await plan(catalogue, [proof, omitted], mismatch), []);
  assert.deepEqual(mismatch, [{ source:"first", target:second }]);
  const filtered = await plan(incomplete, releases, missingPatch);
  assert.deepEqual(missingPatch, [{ source:"first", target:second }]);
  assert.ok(!filtered.some(i => i.scope === "vulnerability"));
  const pending = [], absent = [{ source:"first", target:second }];
  const limited = await plan(catalogue, [proof, {...proof, source:"second"}], pending, absent);
  assert.deepEqual(pending, absent);
  assert.deepEqual(limited.map(i => i.scope), ["target", "package", "patch", "target"]);
  assert.equal(limited[0].builds[0].target, target);
  const rejected = [];
  const partial = await plan(catalogue, [proof, {...proof,source:"second",advisoryPackages:{}}], rejected);
  assert.deepEqual(rejected, [{ source:"second", target }]);
  assert.deepEqual(partial.map(i => i.scope), ["package","patch","target"]);
  assert.ok(partial.every(i => i.path.startsWith("/packages/first")));
  assert.notEqual((await plan(catalogue,[{...proof,run:43}]))[0].key,items[0].key);
  assert.match(readFileSync(new URL("../../.github/workflows/social-media.yml",import.meta.url),"utf8"), new RegExp(renderer));
});

test("one immutable ZIP backs the five images, with range reads and paged discovery", async () => {
  const item = { key: "a".repeat(64), captions: {light:{x:"Public build"}}, alt: "Illustration" };
  let saved;
  const bucket = {
    async put(key, bytes, options) {
      assert.equal(key,objectKey(item.key,"light"));
      assert.deepEqual(options.onlyIf,{etagDoesNotMatch:"*"});
      if (saved) return null;
      saved = { bytes, etag:"v1",size:bytes.length,customMetadata:options.customMetadata };
      return saved;
    },
    async head() { return saved; },
    async get(key,{range}) {
      return {...saved,body:range ? saved.bytes.slice(range.offset,range.offset+range.length) : saved.bytes};
    },
    async list({cursor}) {
      return cursor ? { objects: [{key:objectKey(item.key,"light")}] } : {objects:[],truncated:true,cursor:"next"};
    }
  };
  const images = {};
  for (const [key,[w,h]] of Object.entries(sizes)) {
    const data = Buffer.alloc(60);
    data.write("89504e470d0a1a0a",0,"hex");
    data.writeUInt32BE(w,16);
    data.writeUInt32BE(h,20);
    data.write("49454e44ae426082",52,"hex");
    images[key] = data.toString("base64");
  }
  assert.equal((await uploadKit(bucket,item,"light",{...images,x:"iVBORw0KGgo!"})).status,400);
  assert.equal((await uploadKit(bucket,item,"light",{...images,x:images.square})).status,400);
  assert.equal((await uploadKit(bucket,item,"light",images)).status,201);
  assert.equal((await uploadKit(bucket,item,"light",images)).status,204);
  assert.deepEqual((await available(bucket,[item]))[0].themes,["light"]);
  for (const [key,base64] of Object.entries(images)) {
    const response = await download(bucket,item,"light",key+".png",false);
    assert.equal(Buffer.from(await response.arrayBuffer()).toString("base64"),base64);
  }
  const bytes = Buffer.from(saved.bytes);
  assert.equal(bytes.readUInt32LE(bytes.length-22),0x06054b50);
  assert.ok(bytes.includes("evidence.json"));
});

test("release metadata binds each selected patch ID to its exact file and claims", () => {
  const spec = { schemaVersion: 2, patches: ["one", "two"] };
  const patches = spec.patches.map((id, i) => ({
    id, title: id, file: id + ".patch", sha256: String(i).repeat(64),
    cves: ["CVE-2026-1234" + i], kind: "security",
  }));
  const [a, b] = patches;
  const shared = { schemaVersion: 3, patches: [a, { ...b, cves: a.cves }] };
  assert.throws(() => checkSelection(spec, shared, [a], false, a.cves[0]), /Incomplete CVE/);
  checkSelection(spec, shared, shared.patches, false, a.cves[0]);
  checkSelection(spec, { schemaVersion: 3, patches }, [a], false, a.cves[0]);
  checkSelection(spec, { schemaVersion: 3, patches }, patches, true);
  checkSelection(spec, { schemaVersion: 3, patches }, [a], false);
  for (const fields of [{ file: b.file, sha256: b.sha256 }, { kind: "build-compatibility" },
    { cves: b.cves }, { title: b.title }, { sha256: b.sha256 }]) {
    assert.throws(() => checkSelection(spec, { schemaVersion: 3, patches }, [{ ...a, ...fields }], false), /release metadata/);
  }
  assert.throws(() => checkSelection(spec, { schemaVersion: 3, patches: [a, b, a] }, patches, true), /Duplicate/);
  assert.throws(() => checkSelection(spec, { schemaVersion: 3, patches }, [a, a], true), /Duplicate/);
  assert.throws(() => checkSelection(spec, { schemaVersion: 3, patches }, [a], true), /Incomplete/);
});

test("a bad release or layout cannot block other verified records", async () => {
  const items = ["bad", "wide", "good", "ready"].map((path, i) => ({
    path, key: String(i).repeat(64), themes: [[], [], ["light"], ["light", "dark"]][i],
  }));
  const verified = [], rendered = [];
  const { total, failures } = await processPending(items, ["light", "dark"], async item => {
    if (item.path === "bad") throw Error("Invalid digest");
    verified.push(item.path);
  }, async (item, theme) => {
    if (item.path === "wide") throw Error("Title overflow");
    rendered.push([item.path, theme]);
  });
  assert.equal(total, 1);
  assert.deepEqual(failures.map(f => f.path), ["bad", "wide"]);
  assert.deepEqual(verified, ["wide", "good"]);
  assert.deepEqual(rendered, [["good", "dark"]]);
});

test("pinned manifest selects a single matching source, target and metadata file", () => {
  const ref = { id: "ubuntu-focal-amd64", file: "targets/ubuntu/focal-amd64.json" };
  const manifest = { schemaVersion: 3, package: { source: "demo" },
    project: { repository: "getpatched/packaging-demo" }, patchMetadata: "patches/metadata.json", targets: [ref] };
  assert.equal(targetFile(manifest, "demo", ref.id), ref.file);
  for (const change of [{targets: []}, {targets: [ref,ref]}, {patchMetadata: "other.json"},
    {targets: [{...ref, file:"other.json"}]}, {package: {source:"other"}}, {project: {repository:"other"}}]) {
    assert.throws(() => targetFile({...manifest, ...change}, "demo", ref.id), /manifest/);
  }
});
