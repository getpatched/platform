import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { renderer, themes, sizes } from "../worker/src/media.js";

const { post } = await import(new URL("scripts/design.mjs", pathToFileURL(process.argv[2] + "/")));
const output = process.argv[3];
const origin = "https://getpatched.dev";
async function get(url) {
  const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(30000) });
  if (!response.ok) throw Error("Public input returned " + response.status + " for " + url);
  return response;
}
const { items, renderer: expected } = await (await get(origin + "/api/media")).json();
if (renderer !== expected) throw Error("Media deployment and artwork pin differ");
const verified = new Set();

async function verify(item) {
  for (const build of item.builds) {
    const { source, target, version, commit } = build;
    if (!/^[a-z0-9][a-z0-9.+-]+$/.test(source) || !/^[a-z0-9-]+$/.test(target) || !/^[a-f0-9]{40}$/.test(commit))
      throw Error("Invalid source identity");
    const base = "https://raw.githubusercontent.com/getpatched/packaging-" + source + "/" + commit + "/";
    const spec = await (await get(base + "targets/" + target.replace("-", "/") + ".json")).json();
    if (spec.packageVersion !== version || spec.id !== target || spec.status === "ci-baseline")
      throw Error("Source revision does not match public target");
    const selected = [...spec.patches, ...(spec.buildPatches || [])];
    const expected = item.patches.filter(p => p.source === source && p.target === target);
    if (item.scope === "package" && (selected.length !== expected.length || !expected.every(p=>selected.includes(p.id))))
      throw Error("Incomplete package patch set");
    for (const patch of expected) {
      const match = patch.kind === "security" ? spec.patches : spec.buildPatches;
      if (!match?.includes(patch.id) || !/^[a-zA-Z0-9._+-]+\.patch$/.test(patch.file)) throw Error("Unselected patch");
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
let total = 0;
for (const item of items) {
  if (!/^[a-f0-9]{64}$/.test(item.key)) throw Error("Invalid media key");
  const pending = themes.filter(t => !item.themes.includes(t));
  if (!pending.length) continue;
  await verify(item);
  for (const theme of pending) {
    const images = {};
    for (const name of Object.keys(sizes)) {
      images[name] = post(item.record, name, item.art, 1, theme).toBuffer("image/png").toString("base64");
    }
    await writeFile(output + "/" + item.key + "-" + theme + ".json", JSON.stringify(images));
    total++;
  }
}
await writeFile(output + "/count.txt", String(total));
console.log("Rendered", total, "new kits across", items.length, "public records");
