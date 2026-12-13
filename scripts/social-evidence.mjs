import { isDeepStrictEqual } from "node:util";

export function targetFile(manifest, source, target) {
  const file = "targets/" + target.replace("-", "/") + ".json";
  const matches = manifest.targets.filter(ref => ref.id === target);
  if (manifest.schemaVersion !== 3 || manifest.package.source !== source ||
      manifest.project.repository !== "getpatched/packaging-" + source ||
      manifest.patchMetadata !== "patches/metadata.json" ||
      matches.length !== 1 || matches[0].file !== file) throw Error("Unexpected release manifest");
  return file;
}

export function checkSelection(spec, metadata, expected, wholePackage, cve) {
  if (spec.schemaVersion !== 2 || ![1, 2, 3].includes(metadata.schemaVersion) ||
      !Array.isArray(spec.patches) || !spec.patches.length || !Array.isArray(spec.buildPatches ?? []))
    throw Error("Invalid release schema");
  const selected = [...spec.patches, ...(spec.buildPatches || [])];
  const byId = new Map(metadata.patches.map(p => [p.id, p]));
  const ids = expected.map(p => p.id);
  if (new Set(selected).size !== selected.length || byId.size !== metadata.patches.length ||
      new Set(ids).size !== ids.length) throw Error("Duplicate patch ID");
  if (!ids.length || (wholePackage && ids.length !== selected.length)) throw Error("Incomplete package patch set");
  if (selected.some(id => !byId.has(id))) throw Error("Missing selected patch metadata");
  if (cve !== undefined) {
    const required = spec.patches.filter(id => byId.get(id).cves.includes(cve));
    if (!isDeepStrictEqual(required.sort(), ids.sort())) throw Error("Incomplete CVE patch set");
  }
  for (const patch of expected) {
    const pinned = byId.get(patch.id);
    const kind = spec.patches.includes(patch.id) ? "security" : "build-compatibility";
    if (!selected.includes(patch.id) || !pinned || pinned.kind !== kind || patch.kind !== kind ||
        !/^[a-zA-Z0-9._+-]+\.patch$/.test(patch.file) || pinned.file !== patch.file ||
        pinned.sha256 !== patch.sha256 || pinned.title !== patch.title ||
        !isDeepStrictEqual([...(pinned.cves ?? [])].sort(), [...patch.cves].sort())) {
      throw Error("Patch does not match release metadata");
    }
  }
}

export async function processPending(items, themes, verify, render) {
  let total = 0;
  const failures = [];
  for (const item of items) {
    try {
      if (!/^[a-f0-9]{64}$/.test(item.key)) throw Error("Invalid media key");
      const pending = themes.filter(t => !item.themes.includes(t));
      if (!pending.length) continue;
      await verify(item);
      for (const theme of pending) {
        await render(item, theme);
        total++;
      }
    } catch (error) {
      failures.push({ path: item.path, error: error.message });
    }
  }
  return { total, failures };
}
