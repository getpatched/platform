// Shared by the homepage and catalogue. Eligibility alone is never a release.
const releaseInventory = (() => {
  const key = r => JSON.stringify([r.source, r.target, r.version]);
  const identified = r => [r?.source, r?.target, r?.version].every(v => typeof v === "string" && v.length);

  async function optional(path) {
    try {
      const response = await fetch(path, { signal: AbortSignal.timeout?.(15000) });
      if (response.ok) return await response.json();
    } catch {
      // An unavailable channel must not hide independent evidence.
    }
  }

  function publicRecords(feed) {
    const records = feed?.releases;
    if (!Array.isArray(records) || !records.every(r => identified(r) &&
        Number.isFinite(Date.parse(r.publishedAt)) && (r.cves === null || Array.isArray(r.cves)))) return;
    return [...new Map(records.map(r => [key(r), r])).values()];
  }

  function sponsorRecords(feed, catalogue, published) {
    if (feed?.sponsorComplete !== true || !Array.isArray(feed.releases) || !feed.releases.every(r => identified(r) &&
        (r.channel === "public" || (r.channel === "early" && Number.isFinite(Date.parse(r.until))))) ||
        catalogue?.schemaVersion !== 3 || !Array.isArray(catalogue.packages)) return;
    const publicKeys = new Set((published || []).map(key));
    const matches = new Map();
    for (const r of feed.releases) {
      if (r.channel !== "early" || publicKeys.has(key(r))) continue;
      const policy = catalogue.packages.find(p => p?.source === r.source)?.targets?.[r.target];
      if (policy?.access !== "sponsor" || policy.version !== r.version) continue;
      const prior = matches.get(key(r));
      if (prior && prior.until !== r.until) return;
      matches.set(key(r), r);
    }
    return [...matches.values()];
  }

  function onExpiry(records, refresh) {
    for (const record of records || []) {
      const delay = Date.parse(record.until) - Date.now();
      if (delay > 0) setTimeout(refresh, delay + 1);
    }
  }
  return { optional, publicRecords, sponsorRecords, onExpiry };
})();

// The static builder imports the same channel and identity rules through Node.
if (typeof module !== "undefined") module.exports = releaseInventory;
