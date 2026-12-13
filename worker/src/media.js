// Public artwork is derived from the exact release, never the moving package branch.
export const renderer = "694f23ea84553e87f0595c2e1003a2ace84d17a7";
export const themes = ["light", "dark"];
export const sizes = { x: [1600, 900], facebook: [1200, 630], instagram: [1080, 1350], square: [1080, 1080], tiktok: [1080, 1920] };
const root = "https://getpatched.dev";
const prefix = "website/media/v1/";
const count = (n, word) => n + " " + word + (n === 1 ? "" : word === "patch" ? "es" : "s");
const distinct = values => [...new Set(values)].sort();
const slug = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

export function mediaGroups(catalogue, releases, rejected = [], missing = []) {
  const groups = new Map();
  const packages = new Map(catalogue.packages.map(p => [p.source, p.targets]));
  const blockedSources = new Set(), blockedCves = new Set();
  const incomplete = new Set();
  for (const { source, target, cves = [] } of missing) {
    for (const id of cves) blockedCves.add(id);
    rejected.push({ source, target });
    incomplete.add(source);
    const record = packages.get(source)?.[target];
    for (const id of record?.cves ?? []) blockedCves.add(id);
  }
  const seen = new Set(), idsByPath = new Map(), pathsById = new Map();
  for (const proof of releases) {
    const { source, target, version, commit, run, channel, advisoryPackages } = proof;
    if (channel !== "public") continue;
    const record = packages.get(source)?.[target];
    const profile = catalogue.targets[target];
    try {
      if (!profile || !record || record.version !== version || !/^[a-f0-9]{40}$/.test(commit) ||
          !Number.isSafeInteger(run) || run <= 0 || !/^[a-z0-9][a-z0-9.+-]+$/.test(source) ||
          !slug.test(target) || seen.has(source + "/" + target)) throw Error("Invalid public build");
      const declared = new Set(record.cves);
      if (!declared.size || declared.size !== record.cves.length ||
          declared.size !== record.vulnerabilities.length ||
          declared.size !== Object.keys(advisoryPackages).length ||
          new Set(record.patches.map(p => p.slug)).size !== record.patches.length ||
          new Set(record.patches.map(p => p.id)).size !== record.patches.length)
        throw Error("Inconsistent patch inventory");
      for (const id of declared) {
        const entry = record.vulnerabilities.find(v => v.id === id);
        if (!entry?.patched || !entry.patchSlugs.length || !advisoryPackages[id]?.length ||
            !entry.patchSlugs.every(name => record.patches.some(p =>
              p.kind === "security" && p.slug === name && p.cves.includes(id))))
          throw Error("Missing security patch");
      }
      seen.add(source + "/" + target);
      const platform = profile.distribution + " " + profile.releaseVersion + " / " + profile.architecture;
      const base = "/packages/" + source;
      const build = { source, target, version, commit, run, platform };
      const add = (path, scope, patch, cve) => {
        if (!groups.has(path)) groups.set(path, { path, scope, builds: [], patches: [] });
        const group = groups.get(path);
        if (!group.builds.includes(build)) group.builds.push(build);
        if (patch) group.patches.push({ ...patch, source, target });
        if (cve) group.cve = cve;
      };
      add(base, "package");
      for (const p of record.patches) {
        const file = p.fileUrl.split("/").pop();
        if (typeof p.title !== "string" || !Array.isArray(p.cves) || !slug.test(p.slug) || !/^[A-Za-z0-9._+-]+\.patch$/.test(file) ||
            !/^[a-f0-9]{64}$/.test(p.sha256) || !["security", "build-compatibility"].includes(p.kind) ||
            (p.kind === "security") !== Boolean(p.cves.length)) throw Error("Invalid patch");
        const patch = { id: p.id, slug: p.slug, kind: p.kind, file, title: p.title, sha256: p.sha256, cves: p.cves };
        const path = base + "/patches/" + patch.slug;
        const identity = base + "/" + patch.id;
        if (typeof patch.id !== "string" || !patch.id ||
            (idsByPath.has(path) && idsByPath.get(path) !== patch.id) ||
            (pathsById.has(identity) && pathsById.get(identity) !== path))
          throw Error("Conflicting package patch identity");
        idsByPath.set(path, patch.id);
        pathsById.set(identity, path);
        add(base, "package", patch);
        add(path, "patch", patch);
        add(path + "/" + target, "target", patch);
        for (const cve of patch.cves) {
          if (!/^CVE-\d{4}-\d{4,}$/.test(cve) || !advisoryPackages[cve]?.length ||
              !record.vulnerabilities.some(v => v.id === cve && v.patched === true && v.patchSlugs.includes(p.slug)))
            throw Error("Unconfirmed patch scope");
          add("/vulnerabilities/" + cve.toLowerCase(), "vulnerability", patch, cve);
        }
      }
    } catch {
      // Suppress all related aggregates, including groups added before validation failed.
      blockedSources.add(source);
      for (const id of Object.keys(advisoryPackages || {})) blockedCves.add(id);
      for (const id of Array.isArray(record?.cves) ? record.cves : []) blockedCves.add(id);
      for (const patch of Array.isArray(record?.patches) ? record.patches : []) {
        for (const id of Array.isArray(patch?.cves) ? patch.cves : []) blockedCves.add(id);
      }
      rejected.push({ source, target });
    }
  }
  const valid = [...groups.values()].filter(group => !blockedCves.has(group.cve) &&
    !group.builds.some(build => blockedSources.has(build.source) ||
      (incomplete.has(build.source) && ["package", "patch"].includes(group.scope))));
  return valid.map(group => {
    const { scope, builds, patches, cve, path } = group;
    const sources = distinct(builds.map(b => b.source));
    const systems = distinct(builds.map(b => b.platform.split(" / ")[0]));
    const targets = distinct(builds.map(b => b.target));
    const ids = distinct(patches.map(p => p.source + "/" + p.slug));
    const references = distinct(patches.flatMap(p => p.cves));
    const name = cve || sources[0];
    const label = { package: "Package", vulnerability: "Vulnerability", patch: "Patch", target: "Target" }[scope];
    const summary = [count(sources.length, "package"), count(targets.length, "target"), count(builds.length, "build")].join(" · ");
    const subject = sources.join(" + ").length < 29 && sources.length < 3 ? sources.join(" + ") : count(sources.length, "package");
    const reference = cve ? subject : scope === "package" ? count(ids.length, "patch") :
      references.length > 2 ? count(references.length, "CVE") : references.join(" / ") || "Build compatibility";
    const titles = distinct(patches.map(p => p.title));
    const title = scope === "package" ? count(references.length, "distinct CVE") + " across " + count(targets.length, "target") :
      titles.length === 1 ? titles[0] : "Security fixes for " + subject;
    const platform = builds.length === 1 ? builds[0].platform : count(systems.length, "OS release") + " / " + count(builds.length, "build");
    const detail = builds.length === 1 ? builds[0].version : systems.length <= 2 ? systems.join(" + ") : count(targets.length, "target");
    const record = { source: name, label: "Public APT / " + label, title, reference, platform, detail };
    const link = root + path;
    const heading = name + " · " + reference;
    const evidence = "https://github.com/getpatched/platform/actions/runs/" + builds[0].run;
    const alt = [heading, title, platform, detail, "Public APT"].join(". ");
    const captions = Object.fromEntries(themes.map(theme => {
      const url = link + "?theme=" + theme;
      return [theme, {
        x: heading + "\n" + title + "\n" + platform + "\n" + url + "\n" + evidence,
        linkedin: heading + "\n" + title + "\n" + summary + "\n" + url + "\nVerification for " + builds[0].source + " on " + builds[0].platform + " " + evidence,
        instagram: heading + "\n" + title + "\n" + platform + "\n" + url + "\n#GetPatched #Linux #OpenSource",
      }];
    }));
    return { ...group, name, summary, record, link, alt, captions, art: cve ? "terminal" : scope === "package" ? "parcel" : "thread" };
  });
}

export async function plan(catalogue, releases, rejected, missing) {
  return Promise.all(mediaGroups(catalogue, releases, rejected, missing).map(async item => {
    const bytes = new TextEncoder().encode(JSON.stringify([renderer, item]));
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    const key = [...digest].map(b => b.toString(16).padStart(2, "0")).join("");
    return { ...item, key };
  }));
}

export const objectKey = (key, theme) => prefix + key + "/" + theme + ".zip";

export async function hasTheme(bucket, item, theme) {
  return Boolean(await bucket.head(objectKey(item.key, theme)));
}

export async function available(bucket, items) {
  const ready = new Set();
  let cursor;
  do {
    const page = await bucket.list({ prefix, cursor });
    for (const obj of page.objects) ready.add(obj.key);
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  return items.map(item => ({ ...item, themes: themes.filter(t => ready.has(objectKey(item.key, t))) }));
}
