import { isDeepStrictEqual } from "node:util";

export function checkSelection(spec, metadata, expected, wholePackage) {
  const selected = [...spec.patches, ...(spec.buildPatches || [])];
  const byId = new Map(metadata.patches.map(p => [p.id, p]));
  const ids = expected.map(p => p.id);
  if (new Set(selected).size !== selected.length || byId.size !== metadata.patches.length ||
      new Set(ids).size !== ids.length) throw Error("Duplicate patch ID");
  if (!ids.length || (wholePackage && ids.length !== selected.length)) throw Error("Incomplete package patch set");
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
