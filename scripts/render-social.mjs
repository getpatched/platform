import { targetFile, checkSelection, processPending } from "./social-evidence.mjs";
import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { renderer, themes, sizes } from "../worker/src/media.js";

const { post, loadImage } = await import(new URL("scripts/design.mjs", pathToFileURL(process.argv[2] + "/")));
const output = process.argv[3];
const origin = "https://getpatched.dev";
async function get(url) {
  const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(30000) });
  if (!response.ok) throw Error("Public input returned " + response.status + " for " + url);
  return response;
}
const { candidates: items, rejected = [], renderer: expected } = await (await get(origin + "/api/media?render=1")).json();
if (renderer !== expected) throw Error("Media deployment and artwork pin differ");
const verified = new Set();
const documents = new Map();
async function readJson(url) {
  if (!documents.has(url)) documents.set(url, await (await get(url)).json());
  return documents.get(url);
}

async function verify(item) {
  for (const build of item.builds) {
    const { source, target, version, commit } = build;
    if (!/^[a-z0-9][a-z0-9.+-]+$/.test(source) || !/^[a-z0-9-]+$/.test(target) || !/^[a-f0-9]{40}$/.test(commit))
      throw Error("Invalid source identity");
    const base = "https://raw.githubusercontent.com/getpatched/packaging-" + source + "/" + commit + "/";
    const manifest = await readJson(base + "package-manifest.json");
    const spec = await readJson(base + targetFile(manifest, source, target));
    if (spec.packageVersion !== version || spec.id !== target || spec.status === "ci-baseline")
      throw Error("Source revision does not match public target");
    const metadata = await readJson(base + manifest.patchMetadata);
    const expected = item.patches.filter(p => p.source === source && p.target === target);
    checkSelection(spec, metadata, expected, item.scope === "package",
      item.scope === "vulnerability" ? item.path.split("/").pop().toUpperCase() : undefined);
    for (const patch of expected) {
      const url = base + "patches/" + patch.file;
      const key = url + "@" + patch.sha256;
      if (verified.has(key)) continue;
      const digest = createHash("sha256").update(new Uint8Array(await (await get(url)).arrayBuffer())).digest("hex");
      if (digest !== patch.sha256) throw Error("Public patch digest mismatch");
      verified.add(key);
    }
  }
}

await mkdir(output, { recursive: true });
const { total, failures } = await processPending(items, themes, verify, async (item, theme) => {
  const images = {};
  for (const name of Object.keys(sizes)) {
    const png = post(item.record, name, item.art, 1, theme).toBuffer("image/png");
    const decoded = await loadImage(png);
    if (decoded.width !== sizes[name][0] || decoded.height !== sizes[name][1]) throw Error("Invalid rendered image");
    images[name] = png.toString("base64");
  }
  await writeFile(output + "/" + item.key + "-" + theme + ".json", JSON.stringify(images));
});
failures.push(...rejected);
await writeFile(output + "/count.txt", String(total));
await writeFile(output + "/failures.txt", String(failures.length));
console.log("Rendered", total, "new kits across", items.length, "public records");
for (const failure of failures) console.error("Skipped record", JSON.stringify(failure));
if (failures.length && !total) throw Error("No pending kits succeeded");
