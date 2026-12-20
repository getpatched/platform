import { compareDebianVersions } from "./debian-versions.js";
import { plan, available, hasTheme, renderer } from "./media.js";
import { uploadKit, download } from "./media-storage.js";
import { handleSecurityPage, notFoundJson, mediaPage } from "./security-pages.js";

const CHANNEL_ACCESS = Object.freeze({
  "policy": "sponsor-first",
  "sponsorDelayHours": 168,
  "sponsorEligibility": "any-active-individual-github-sponsorship-tier",
  "restrictionScope": "official-binary-channel-only",
  "credentialSharingAllowed": false,
  "binaryRights": "applicable-component-licenses",
  "sourceAndNotices": "public-throughout",
  "termsFile": "LICENSES/GETPATCHED-CHANNEL-1.md",
  "termsSha256": "b1ae5a6d5114850bc45070b3b0013e3703680979b2bc3dbdd996e8b10989f5a5"
});

// Enabling the channel is a separate rollout from shipping support for it.
function channelEnabled(env) {
  return env.SPONSOR_CHANNEL_SHA256 === CHANNEL_ACCESS.termsSha256;
}

function transitionOffered(env) {
  return !channelEnabled(env) && env.SPONSOR_TRANSITION_SHA256 === CHANNEL_ACCESS.termsSha256;
}

function validChannel(value) {
  return value && Object.keys(value).length === Object.keys(CHANNEL_ACCESS).length &&
    Object.entries(CHANNEL_ACCESS).every(([key, expected]) => value[key] === expected);
}

function channelPolicy(policy, access) {
  return validChannel(access) && validChannel(policy.licenses?.channel) &&
    !("earlyBinary" in policy.licenses) && policy.licenses.publicContributions?.spdx === "MIT";
}

const STATE_PREFIX = "release-state/";
const MAX_RETRIES = 5;
const MAX_RELEASE_ASSET_BYTES = 64 * 1024 * 1024;
const MAX_REGISTRATION_BYTES = 64 * 1024;
const MAX_SNAPSHOT_SIGNING_REGISTRATION_BYTES = 160 * 1024;
const MAX_SNAPSHOT_SIGNATURE_FILE_BYTES = 32 * 1024;
const MAX_SNAPSHOT_FILES = 256;
const SNAPSHOT_ROLLBACK_RETENTION = 5;
const SNAPSHOT_BUILD_RECOVERY_MS = 24 * 60 * 60 * 1000;
const MAX_RETENTION_DELETIONS_PER_TARGET = 10;
const MAX_RETENTION_LIST_PAGES = 8;
const MAX_EXACT_CLEANUP_LIST_PAGES = 16;
const PUBLIC_RELEASE_STAGING_RECOVERY_MS = 30 * 24 * 60 * 60 * 1000;
const SNAPSHOT_ID_PATTERN = /^focal-([0-9]{4})([0-9]{2})([0-9]{2})T([0-9]{2})([0-9]{2})([0-9]{2})-r[0-9]{1,20}-(public|early)$/;
const REPOSITORY_TARGETS = {
  focal: { amd64: "ubuntu-focal-amd64" },
  jammy: { amd64: "ubuntu-jammy-amd64" },
  bookworm: { amd64: "debian-bookworm-amd64" },
  trixie: { amd64: "debian-trixie-amd64" },
};
const MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024;
const MAX_SPONSOR_WEBHOOK_BYTES = 256 * 1024;
const SPONSOR_ENTITLEMENTS_KEY = "sponsor-entitlements/current.json";
const SPONSOR_SNAPSHOT_MAX_AGE_MS = 30 * 60 * 1000;
const OIDC_ISSUER = "https://token.actions.githubusercontent.com";
const OIDC_AUDIENCE = "getpatched-release-gateway";
let oidcKeys;

function base64urlBytes(text) {
  const value = text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "=");
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

async function githubActionsIdentity(request, env, scope = false) {
  const auth = request.headers.get("authorization") || "";
  if (env.RELEASE_ADMIN_TOKEN && auth === `Bearer ${env.RELEASE_ADMIN_TOKEN}`) return { type: "admin" };
  if (!auth.startsWith("Bearer ")) return null;
  try {
    const token = auth.slice(7);
    if (token.length > 8192) return null;
    const [encodedHeader, encodedClaims, encodedSignature, extra] = token.split(".");
    if (!encodedHeader || !encodedClaims || !encodedSignature || extra !== undefined) return null;
    const header = JSON.parse(new TextDecoder().decode(base64urlBytes(encodedHeader)));
    const claims = JSON.parse(new TextDecoder().decode(base64urlBytes(encodedClaims)));
    if (header.alg !== "RS256" || typeof header.kid !== "string") return null;
    if (!oidcKeys) {
      const response = await fetch(`${OIDC_ISSUER}/.well-known/jwks`);
      if (!response.ok) return null;
      oidcKeys = (await response.json()).keys || [];
    }
    let jwk = oidcKeys.find((candidate) => candidate.kid === header.kid && candidate.kty === "RSA" && candidate.use === "sig");
    if (!jwk) {
      const response = await fetch(`${OIDC_ISSUER}/.well-known/jwks`);
      if (!response.ok) return null;
      oidcKeys = (await response.json()).keys || [];
      jwk = oidcKeys.find((candidate) => candidate.kid === header.kid && candidate.kty === "RSA" && candidate.use === "sig");
    }
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    if (!await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, base64urlBytes(encodedSignature), new TextEncoder().encode(`${encodedHeader}.${encodedClaims}`))) return null;
    const now = Math.floor(Date.now() / 1000);
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    const mediaOnly = scope === "media";
    const mediaWorkflow = claims.workflow_ref === "getpatched/platform/.github/workflows/social-media.yml@refs/heads/main" &&
      ["workflow_run", "workflow_dispatch"].includes(claims.event_name) && claims.environment === "getpatched-index-build";
    const directoryWorkflow = claims.workflow_ref === "getpatched/platform/.github/workflows/recipe-directory.yml@refs/heads/main" &&
      ["workflow_run", "schedule", "workflow_dispatch"].includes(claims.event_name) && claims.environment === "getpatched-index-build";
    const stagingWorkflow = claims.workflow_ref === "getpatched/platform/.github/workflows/private-staging.yml@refs/heads/main" && claims.event_name === "workflow_run";
    const snapshotWorkflow = claims.workflow_ref === "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main" &&
      ["workflow_run", "schedule", "workflow_dispatch"].includes(claims.event_name);
    const r2SelfTestWorkflow = claims.workflow_ref === "getpatched/platform/.github/workflows/r2-storage-self-test.yml@refs/heads/main" &&
      claims.event_name === "workflow_dispatch";
    const runAttempt = typeof claims.run_attempt === "string" && /^\d+$/.test(claims.run_attempt) ? Number(claims.run_attempt) : claims.run_attempt;
    if (claims.iss !== OIDC_ISSUER || audiences.length !== 1 || audiences[0] !== (mediaOnly ? "getpatched-social-media" : OIDC_AUDIENCE) || !Number.isSafeInteger(claims.exp) || claims.exp <= now ||
        !Number.isSafeInteger(claims.iat) || claims.iat > now + 60 || claims.repository !== "getpatched/platform" || claims.repository_id !== "1433070541" ||
        claims.repository_owner !== "getpatched" || claims.repository_visibility !== "public" || (mediaOnly ? !mediaWorkflow : scope ? !directoryWorkflow : !(stagingWorkflow || snapshotWorkflow || r2SelfTestWorkflow)) ||
        claims.ref !== "refs/heads/main" ||
        claims.runner_environment !== "github-hosted" ||
        (stagingWorkflow ? claims.environment !== "getpatched-signing" :
          r2SelfTestWorkflow ? claims.environment !== "getpatched-index-build" :
            !["getpatched-index-build", "getpatched-signing"].includes(claims.environment)) ||
        !/^\d+$/.test(String(claims.run_id || "")) || !Number.isSafeInteger(runAttempt) || runAttempt < 1 ||
        (claims.nbf !== undefined && (!Number.isSafeInteger(claims.nbf) || claims.nbf > now + 60)) || typeof claims.jti !== "string" || !claims.jti) return null;
    return {
      type: "github-actions",
      run_id: Number(claims.run_id),
      run_attempt: runAttempt,
      environment: claims.environment,
      workflow: mediaOnly ? "media" : directoryWorkflow ? "recipe-directory" : stagingWorkflow ? "private-staging" : r2SelfTestWorkflow ? "r2-storage-self-test" : "repository-snapshot",
    };
  } catch { return null; }
}

async function verifyR2Binding(request, env) {
  const identity = await githubActionsIdentity(request, env);
  if (!identity || identity.type !== "github-actions" || identity.workflow !== "r2-storage-self-test" ||
      identity.environment !== "getpatched-index-build") {
    return json({ error: "protected R2 self-test workflow identity required" }, 401);
  }
  if (!env.RELEASES) return json({ error: "release storage is unavailable" }, 503);

  const nonce = crypto.randomUUID();
  const key = `diagnostics/r2-self-test/${identity.run_id}-${identity.run_attempt}-${nonce}.bin`;
  const bytes = new TextEncoder().encode(`GetPatched R2 self-test\nrun=${identity.run_id}\nattempt=${identity.run_attempt}\nnonce=${nonce}\n`);
  const digest = await sha256Hex(bytes);
  let writeAttempted = false;
  let writeRejected = false;
  let failureStage = null;
  let readBackOk = false;
  let cleanupOk = false;
  let cleanupObjectKey = null;

  try {
    writeAttempted = true;
    const stored = await env.RELEASES.put(key, bytes, {
      onlyIf: { etagDoesNotMatch: "*" },
      sha256: checksumBuffer(digest),
      httpMetadata: { contentType: "application/octet-stream" },
      customMetadata: { purpose: "r2-storage-self-test", nonce, runId: String(identity.run_id) },
    });
    if (!stored) {
      writeRejected = true;
      failureStage = "unique-write";
    }
    else {
      const metadata = await env.RELEASES.head(key);
      const object = await env.RELEASES.get(key);
      const responseBytes = object ? await object.arrayBuffer() : null;
      if (!metadata || !object || metadata.size !== bytes.byteLength || checksumHex(metadata.checksums?.sha256) !== digest ||
          metadata.customMetadata?.nonce !== nonce || !responseBytes || responseBytes.byteLength !== bytes.byteLength ||
          await sha256Hex(responseBytes) !== digest) {
        failureStage = "readback";
      } else readBackOk = true;
    }
  } catch {
    failureStage ||= "write-readback";
  } finally {
    if (writeAttempted) {
      try {
        const metadata = await env.RELEASES.head(key);
        if (!metadata) cleanupOk = true;
        else if (metadata.customMetadata?.nonce === nonce) {
          await env.RELEASES.delete(key);
          const remaining = await env.RELEASES.head(key);
          cleanupOk = !remaining;
          if (remaining?.customMetadata?.nonce === nonce) cleanupObjectKey = key;
        } else if (writeRejected) cleanupOk = true;
        else failureStage ||= "cleanup";
      } catch {
        failureStage ||= "cleanup";
        try {
          const remaining = await env.RELEASES.head(key);
          cleanupOk = !remaining;
          if (remaining?.customMetadata?.nonce === nonce) cleanupObjectKey = key;
        } catch { /* Keep cleanup failed when R2 cannot confirm object state. */ }
      }
    }
  }

  if (!readBackOk || !cleanupOk) return json({
    error: "R2 storage self-test failed",
    stage: failureStage || (!cleanupOk ? "cleanup" : "readback"),
    cleaned: cleanupOk,
    object_key: cleanupObjectKey,
  }, 502);
  return json({ ok: true, operation: "write-read-delete", bytes: bytes.byteLength, sha256: digest, run_id: identity.run_id, cleaned: true });
}

function requestError(message, status) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

function parseUtc(value) {
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || !/(Z|[+-]\d\d:\d\d)$/.test(value)) {
    throw new Error("timestamps must include a valid UTC offset");
  }
  return parsed;
}

function snapshotJsonError(error, fallbackStatus) {
  const response = json({ error: String(error.message || error) }, error.status || fallbackStatus);
  if (error.snapshotLeaseBusy) response.headers.set("retry-after", "5");
  return response;
}

function validChannelClock(record) {
  if (!("channel_terms_sha256" in record)) return true;
  if (record.sponsor_clock_pending !== false || record.sponsor_publication_complete !== true) return false;
  try {
    return parseSponsorDeadline(record.public_after) - parseSponsorDeadline(record.sponsor_published_at) === 168 * 3600000;
  } catch {
    return false;
  }
}

function parseSponsorDeadline(value) {
  const parts = typeof value === "string" && value.match(
    /^(\d{4}|[+-]\d{6})(?:-(\d{2})(?:-(\d{2}))?)?[Tt ](\d{2}:\d{2})(?::(\d{2})(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/,
  );
  if (!parts) throw new Error("sponsor deadline must be an ISO timestamp with a valid UTC offset");
  const [, year, month = "01", day = "01", hoursMinutes, seconds = "00", fraction = "", offset] = parts;
  const date = `${year}-${month}-${day}`;
  // Gregorian dates repeat every 400 years. Validate the calendar within Date's range.
  const calendarYear = 2400 + Number(year) % 400;
  const calendarDate = new Date(Date.UTC(calendarYear, Number(month) - 1, Number(day)));
  if (calendarDate.getUTCMonth() !== Number(month) - 1 || calendarDate.getUTCDate() !== Number(day) ||
      (hoursMinutes === "24:00" && /[1-9]/.test(fraction))) {
    throw new Error("sponsor deadline must contain a valid calendar date and time");
  }
  const deadline = parseUtc(`${date}T${hoursMinutes}:${seconds}${fraction.slice(0, 4)}${offset}`);
  // The clock has millisecond resolution. Never promote before a finer-grained stored deadline.
  if (/[1-9]/.test(fraction.slice(4))) deadline.setTime(deadline.getTime() + 1);
  if (!Number.isFinite(deadline.getTime())) throw new Error("sponsor deadline exceeds the supported date range");
  return deadline;
}

function canonicalAssets(assets) {
  if (!Array.isArray(assets) || assets.length === 0) throw new Error("assets must be a non-empty array");
  const names = new Set();
  return assets.map((asset) => {
    if (!asset || typeof asset.name !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._+~-]*$/.test(asset.name)) {
      throw new Error("asset names must be safe basenames");
    }
    if (names.has(asset.name)) throw new Error("asset names must be unique");
    names.add(asset.name);
    if (!/^[a-f0-9]{64}$/.test(asset.sha256)) throw new Error("asset sha256 must be lowercase hex");
    if (typeof asset.r2_key !== "string" || !asset.r2_key.startsWith("staging/")) {
      throw new Error("asset must point to a private staging object");
    }
    return { name: asset.name, sha256: asset.sha256, r2_key: asset.r2_key };
  }).sort((a, b) => a.name.localeCompare(b.name));
}

function releaseAssets(assets, id) {
  stateKey(id);
  if (!Array.isArray(assets)) throw new Error("assets must be a non-empty array");
  return canonicalAssets(assets.map((asset) => ({
    ...asset,
    r2_key: `staging/${id}/${asset?.sha256}`,
  })));
}

function sourceReleaseTag(record) {
  return `getpatched-source/${record.tag.slice("getpatched/".length)}`;
}

function checksumBuffer(hex) {
  return Uint8Array.from(hex.match(/.{2}/g), (pair) => Number.parseInt(pair, 16)).buffer;
}

function checksumHex(value) {
  if (!value) return null;
  return [...new Uint8Array(value)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function repositoryTarget(suite, architecture) {
  if (!Object.hasOwn(REPOSITORY_TARGETS, suite) || !Object.hasOwn(REPOSITORY_TARGETS[suite], architecture)) {
    throw requestError("unsupported repository suite and architecture", 400);
  }
  return { suite, architecture, targetId: REPOSITORY_TARGETS[suite][architecture] };
}

function repositoryCurrentKey(channel, target) {
  if (!["public", "early"].includes(channel)) throw requestError("invalid repository channel", 400);
  return target.suite === "focal" && target.architecture === "amd64"
    ? `repository-current/${channel}.json`
    : `repository-current/${channel}/${target.suite}/${target.architecture}.json`;
}

function snapshotLeaseKey(channel, suite, architecture) {
  return `release-reconciliation-lock/${channel}-${suite}-${architecture}.json`;
}

function snapshotInventoryLeaseKey(targetId) {
  return `release-reconciliation-lock/inventory/${targetId}.json`;
}

function targetFromRelease(record) {
  const id = record.target_id || "ubuntu-focal-amd64";
  for (const [suite, architectures] of Object.entries(REPOSITORY_TARGETS)) {
    for (const [architecture, target] of Object.entries(architectures)) {
      if (target === id) return repositoryTarget(suite, architecture);
    }
  }
  throw requestError("release repository target is unsupported", 409);
}

function snapshotIdPrefix(suite, architecture) {
  return suite === "focal" && architecture === "amd64" ? "focal-" : `${suite}-${architecture}-`;
}

function validSnapshotId(id, channel, suite, architecture) {
  const channelPattern = channel === "public" || channel === "early" ? channel : "(?!)";
  const prefix = snapshotIdPrefix(suite, architecture);
  return typeof id === "string" && new RegExp(`^${prefix}([0-9]{8})T([0-9]{6})-r[0-9]{1,20}-${channelPattern}$`).test(id);
}

function targetFromSnapshotId(id, channel) {
  for (const [suite, architectures] of Object.entries(REPOSITORY_TARGETS)) {
    for (const architecture of Object.keys(architectures)) {
      if (validSnapshotId(id, channel, suite, architecture)) return repositoryTarget(suite, architecture);
    }
  }
  throw requestError("snapshot ID does not match a supported target and channel", 400);
}

function snapshotKey(channel, id) {
  if (!['public', 'early'].includes(channel) || !/^[A-Za-z0-9][A-Za-z0-9-]{2,79}$/.test(id)) {
    throw requestError("invalid repository snapshot identity", 400);
  }
  return `repository-snapshots/${channel}/${id}.json`;
}

function snapshotBuildKey(channel, id) {
  if (!['public', 'early'].includes(channel) || !/^[A-Za-z0-9][A-Za-z0-9-]{2,79}$/.test(id)) {
    throw requestError("invalid repository snapshot build identity", 400);
  }
  return `repository-snapshot-builds/${channel}/${id}.json`;
}

async function snapshotPayloadExists(bucket, manifestKey) {
  const prefix = `${manifestKey.slice(0, -5)}/`;
  const page = await bucket.list({ prefix, limit: 1 });
  if (!page || !Array.isArray(page.objects) || typeof page.truncated !== "boolean") throw new Error("R2 returned an invalid snapshot payload listing");
  return page.objects.length > 0 || page.truncated;
}

function snapshotBuildFilePath(value, suite = "focal") {
  if (!Object.hasOwn(REPOSITORY_TARGETS, suite)) return false;
  const root = `dists/${suite}`;
  return typeof value === "string" && value.length <= 512 &&
    new RegExp(`^${root}/(?:[A-Za-z0-9][A-Za-z0-9._+~-]*/)*[A-Za-z0-9][A-Za-z0-9._+~-]*$`).test(value) &&
    ![`${root}/InRelease`, `${root}/Release.gpg`].includes(value);
}

function canonicalSnapshotBuildFiles(files, suite = "focal", architecture = "amd64") {
  const target = repositoryTarget(suite, architecture);
  if (!Array.isArray(files) || files.length < 7 || files.length > MAX_SNAPSHOT_FILES) throw requestError(`snapshot build must contain ${suite} indexes`, 400);
  const seen = new Set();
  let total = 0;
  const normalized = files.map((file) => {
    if (!file || !snapshotBuildFilePath(file.path, suite) || seen.has(file.path) || !/^[a-f0-9]{64}$/.test(file.sha256) ||
        !Number.isSafeInteger(file.size) || file.size <= 0 || file.size > MAX_RELEASE_ASSET_BYTES) {
      throw requestError("snapshot build file path, size or SHA-256 is invalid", 400);
    }
    total += file.size;
    if (total > MAX_SNAPSHOT_BYTES) throw requestError("snapshot build exceeds the 128 MiB limit", 413);
    seen.add(file.path);
    return { path: file.path, size: file.size, sha256: file.sha256, content_type: snapshotContentType(file.path) };
  }).sort((a, b) => a.path.localeCompare(b.path));
  const required = [
    `dists/${suite}/Release`,
    `dists/${suite}/main/binary-${target.architecture}/Packages`, `dists/${suite}/main/binary-${target.architecture}/Packages.gz`, `dists/${suite}/main/binary-${target.architecture}/Packages.xz`,
    `dists/${suite}/main/source/Sources`, `dists/${suite}/main/source/Sources.gz`, `dists/${suite}/main/source/Sources.xz`,
  ];
  if (required.some((path) => !seen.has(path))) throw requestError(`snapshot build is missing required ${suite} indexes`, 400);
  return normalized;
}

function snapshotFilePath(value, suite = "focal") {
  if (typeof value !== "string" || value.length > 512) return false;
  if (value === "getpatched-archive-keyring.gpg") return true;
  if (!Object.hasOwn(REPOSITORY_TARGETS, suite)) return false;
  const root = `dists/${suite}`;
  return new RegExp(`^${root}/(?:[A-Za-z0-9][A-Za-z0-9._+~-]*/)*[A-Za-z0-9][A-Za-z0-9._+~-]*$`).test(value) ||
    new RegExp(`^${root}/(?:[A-Za-z0-9][A-Za-z0-9._+~-]*/)*[A-Za-z0-9][A-Za-z0-9._+~-]*/by-hash/SHA256/[a-f0-9]{64}$`).test(value);
}

function snapshotContentType(path) {
  if (path === "getpatched-archive-keyring.gpg") return "application/pgp-keys";
  if (path.endsWith(".gz")) return "application/gzip";
  if (path.endsWith(".xz")) return "application/x-xz";
  if (path.endsWith(".gpg")) return "application/pgp-signature";
  return "text/plain; charset=utf-8";
}

function canonicalSnapshotFiles(files, suite = "focal", architecture = "amd64") {
  const target = repositoryTarget(suite, architecture);
  if (!Array.isArray(files) || files.length < 10 || files.length > MAX_SNAPSHOT_FILES) {
    throw requestError(`snapshot must contain signed ${suite} indexes and the public archive key`, 400);
  }
  const seen = new Set();
  let total = 0;
  const normalized = files.map((file) => {
    if (!file || !snapshotFilePath(file.path, suite) || seen.has(file.path)) throw requestError("snapshot file path is invalid or duplicated", 400);
    if (!/^[a-f0-9]{64}$/.test(file.sha256) || !Number.isSafeInteger(file.size) || file.size <= 0 || file.size > MAX_RELEASE_ASSET_BYTES) {
      throw requestError("snapshot file size or SHA-256 is invalid", 400);
    }
    const contentType = snapshotContentType(file.path);
    if (file.content_type !== undefined && file.content_type !== contentType) throw requestError("snapshot content type is not allowed for this path", 400);
    total += file.size;
    if (total > MAX_SNAPSHOT_BYTES) throw requestError("snapshot exceeds the 128 MiB limit", 413);
    seen.add(file.path);
    return { path: file.path, sha256: file.sha256, size: file.size, content_type: contentType };
  }).sort((a, b) => a.path.localeCompare(b.path));
  const required = [
    `dists/${suite}/Release`, `dists/${suite}/InRelease`, `dists/${suite}/Release.gpg`,
    `dists/${suite}/main/binary-${target.architecture}/Packages`, `dists/${suite}/main/binary-${target.architecture}/Packages.gz`, `dists/${suite}/main/binary-${target.architecture}/Packages.xz`,
    `dists/${suite}/main/source/Sources`, `dists/${suite}/main/source/Sources.gz`, `dists/${suite}/main/source/Sources.xz`,
    "getpatched-archive-keyring.gpg",
  ];
  if (required.some((path) => !seen.has(path))) throw requestError(`snapshot is missing signed ${suite} indexes or the public archive key`, 400);
  return normalized;
}

async function snapshotEligibilityError(env, channel, releaseIds, now = Date.now(), suite = "focal", architecture = "amd64") {
  const target = repositoryTarget(suite, architecture);
  for (const id of releaseIds) {
    let releaseKey;
    try { releaseKey = stateKey(id); }
    catch { return "snapshot references an invalid release id"; }
    const release = (await readRecord(env.RELEASES, releaseKey))?.record;
    if (!release) return `snapshot release is missing: ${id}`;
    try { assertRelease(release); }
    catch (error) { return String(error.message || error); }
    if ((release.target_id || "ubuntu-focal-amd64") !== target.targetId) return `release does not match the ${suite}/${architecture} repository target: ${id}`;
    const allowed = channel === "public" ? release.state === "public" :
      release.state === "public" || (release.state === "sponsor-period" && release.sponsor_publication_complete === true && Number.isFinite(Date.parse(release.public_after)));
    if (!allowed || release.release_checks_passed !== true) return `release is not eligible for the ${channel} repository snapshot: ${id}`;
  }
  return null;
}

async function activeSnapshotHealth(env, channel, activeId, suite = "focal", architecture = "amd64") {
  if (!activeId) return null;
  let key;
  try { key = snapshotKey(channel, activeId); } catch { return null; }
  const snapshot = (await readRecord(env.RELEASES, key))?.record;
  if (!snapshot || snapshot.id !== activeId || snapshot.channel !== channel ||
      (snapshot.suite || "focal") !== suite || (snapshot.architecture || "amd64") !== architecture || !Array.isArray(snapshot.release_ids)) return null;
  let files;
  try { files = canonicalSnapshotFiles(snapshot.files, suite, architecture); } catch { return null; }
  if (await snapshotEligibilityError(env, channel, snapshot.release_ids, Date.now(), suite, architecture)) return { id: activeId, release_ids: snapshot.release_ids, healthy: false };
  for (const file of files) {
    const object = await env.RELEASES.head(`repository-snapshots/${channel}/${activeId}/${file.path}`);
    if (!object || object.size !== file.size || checksumHex(object.checksums?.sha256) !== file.sha256 ||
        object.customMetadata?.snapshotId !== activeId || object.customMetadata?.channel !== channel || object.customMetadata?.path !== file.path) {
      return { id: activeId, release_ids: snapshot.release_ids, healthy: false };
    }
  }
  return { id: activeId, release_ids: snapshot.release_ids, healthy: true };
}

async function listRetentionEntries(bucket, root, channel, suite, architecture, now, cursor) {
  const prefix = `${root}${snapshotIdPrefix(suite, architecture)}`;
  const manifests = new Set();
  const expiredGroups = new Set();
  for (let count = 0; count < MAX_RETENTION_LIST_PAGES; count++) {
    const page = await bucket.list({ prefix, delimiter: "/", cursor: cursor ?? undefined, limit: 128 });
    if (!page || !Array.isArray(page.objects) || !Array.isArray(page.delimitedPrefixes) ||
        typeof page.truncated !== "boolean") throw new Error("R2 returned an invalid retention listing");
    for (const object of page.objects) {
      if (typeof object.key !== "string" || !object.key.startsWith(prefix)) throw new Error("R2 retention listing escaped its prefix");
      if (!object.key.endsWith(".json")) continue;
      const id = object.key.slice(root.length, -5);
      if (!/^[A-Za-z0-9][A-Za-z0-9-]{2,79}$/.test(id)) throw new Error("snapshot retention found an invalid manifest key");
      if (validSnapshotId(id, channel, suite, architecture)) manifests.add(id);
    }
    for (const group of page.delimitedPrefixes) {
      if (typeof group !== "string" || !group.startsWith(prefix)) {
        throw new Error("R2 retention listing escaped its grouped prefix");
      }
      const id = group.slice(root.length).replace(/\/$/, "");
      if (validSnapshotId(id, channel, suite, architecture) && snapshotIdExpired(id, suite, architecture, now)) expiredGroups.add(id);
    }
    if (!page.truncated) return { manifests, expiredGroups, cursor: null };
    if (typeof page.cursor !== "string" || !page.cursor || page.cursor === cursor) throw new Error("R2 retention listing returned an invalid cursor");
    cursor = page.cursor;
  }
  return { manifests, expiredGroups, cursor };
}

async function listR2CleanupKeys(bucket, prefix) {
  const keys = [];
  let cursor;
  let pages = 0;
  do {
    const remaining = 1000 - keys.length;
    const page = await bucket.list({ prefix, cursor, limit: remaining });
    if (!page || !Array.isArray(page.objects) || typeof page.truncated !== "boolean") throw new Error("R2 returned an invalid cleanup listing");
    if (page.objects.length > remaining) throw new Error("R2 cleanup listing exceeded its requested limit");
    for (const object of page.objects) {
      if (typeof object.key !== "string" || !object.key.startsWith(prefix)) throw new Error("R2 cleanup listing escaped its exact object prefix");
      keys.push(object.key);
    }
    pages++;
    if (!page.truncated) return { keys, complete: true };
    if (typeof page.cursor !== "string" || !page.cursor || page.cursor === cursor) throw new Error("R2 cleanup listing returned an invalid cursor");
    cursor = page.cursor;
  } while (cursor && pages < MAX_EXACT_CLEANUP_LIST_PAGES && keys.length < 1000);
  return { keys, complete: false };
}

async function deleteSnapshotRecord(bucket, key, assertSafe, { retireSigned, manifestPresent = true } = {}) {
  const { keys, complete } = await listR2CleanupKeys(bucket, `${key.slice(0, -5)}/`);
  if (retireSigned) {
    await retireSigned();
  }
  if (keys.length) {
    await assertSafe();
    await bucket.delete(keys);
  }
  if (manifestPresent && complete) {
    await assertSafe();
    await bucket.delete(key);
  }
  return { complete, deletedObjects: keys.length + Number(manifestPresent && complete) };
}

function snapshotTimestampFromId(id, suite, architecture) {
  const prefix = snapshotIdPrefix(suite, architecture);
  const match = typeof id === "string"
    ? new RegExp(`^${prefix}([0-9]{4})([0-9]{2})([0-9]{2})T([0-9]{2})([0-9]{2})([0-9]{2})-r[0-9]{1,20}-(?:public|early)$`).exec(id)
    : null;
  if (!match) return null;
  const value = `${match[1]}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}Z`;
  const timestamp = Date.parse(value);
  if (!Number.isFinite(timestamp) || new Date(timestamp).toISOString() !== value.replace("Z", ".000Z")) return null;
  return timestamp;
}

function snapshotCanRegister(id, suite, architecture, now = Date.now()) {
  const timestamp = snapshotTimestampFromId(id, suite, architecture);
  return timestamp !== null && timestamp > now - SNAPSHOT_BUILD_RECOVERY_MS && timestamp <= now + 5 * 60 * 1000;
}

function snapshotIdExpired(id, suite, architecture, now) {
  const timestamp = snapshotTimestampFromId(id, suite, architecture);
  // Legacy IDs may be future-dated. They can still enter the admission window.
  return timestamp === null || timestamp <= now - SNAPSHOT_BUILD_RECOVERY_MS;
}

function validRetainedSnapshot(snapshot, channel, id, suite = "focal", architecture = "amd64") {
  if (!snapshot || snapshot.retired === true || snapshot.id !== id || snapshot.channel !== channel || !Array.isArray(snapshot.release_ids) ||
      !snapshot.release_ids.length || snapshot.release_ids.length > 32 || new Set(snapshot.release_ids).size !== snapshot.release_ids.length ||
      snapshot.release_ids.some((releaseId) => typeof releaseId !== "string" || !/^[a-z0-9][a-z0-9-]{1,100}$/.test(releaseId)) ||
      (snapshot.suite || "focal") !== suite || (snapshot.architecture || "amd64") !== architecture) return false;
  try { canonicalSnapshotFiles(snapshot.files, suite, architecture); } catch { return false; }
  return true;
}

async function pruneRepositorySnapshotTarget(env, channel, suite, architecture, assertLease) {
  const now = Date.now();
  const target = repositoryTarget(suite, architecture);
  const currentKey = repositoryCurrentKey(channel, target);
  let active = await readRecord(env.RELEASES, currentKey);
  const pointer = active?.record;
  const activeId = pointer?.id ?? null;
  if (activeId !== null && !validSnapshotId(activeId, channel, suite, architecture)) {
    throw new Error(`active ${channel} ${suite}/${architecture} snapshot pointer is invalid`);
  }
  if (activeId) {
    const activeSnapshot = (await readRecord(env.RELEASES, snapshotKey(channel, activeId)))?.record;
    if (!validRetainedSnapshot(activeSnapshot, channel, activeId, suite, architecture)) throw new Error("active snapshot manifest is invalid; retention stopped");
    if (await snapshotEligibilityError(env, channel, activeSnapshot.release_ids, now, suite, architecture)) throw new Error("active snapshot is no longer eligible; retention stopped");
    for (const file of canonicalSnapshotFiles(activeSnapshot.files, suite, architecture)) {
      const object = await env.RELEASES.head(`repository-snapshots/${channel}/${activeId}/${file.path}`);
      if (!object || object.size !== file.size || checksumHex(object.checksums?.sha256) !== file.sha256 ||
          object.customMetadata?.snapshotId !== activeId || object.customMetadata?.channel !== channel || object.customMetadata?.path !== file.path) {
        throw new Error("active snapshot failed readback; retention stopped");
      }
    }
  }

  const historyKey = snapshotHistoryKey(channel, suite, architecture);
  const history = (await readRecord(env.RELEASES, historyKey))?.record;
  if (history && (history.channel !== channel || (history.suite || "focal") !== suite || (history.architecture || "amd64") !== architecture ||
      !Array.isArray(history.snapshot_ids) || history.snapshot_ids.length > SNAPSHOT_ROLLBACK_RETENTION + 1 ||
      new Set(history.snapshot_ids).size !== history.snapshot_ids.length || history.snapshot_ids.some((id) =>
        !validSnapshotId(id, channel, suite, architecture)))) {
    throw new Error("repository snapshot activation history is invalid; retention stopped");
  }
  if (activeId) {
    try { await reconcileSnapshotHistory(env, channel, target, active); }
    catch { throw new Error("repository snapshot activation history could not be reconciled; retention stopped"); }
  }
  const updatedHistory = (await readRecord(env.RELEASES, historyKey))?.record;
  const retainedIds = new Set(activeId ? [activeId] : []);
  for (const id of updatedHistory?.snapshot_ids || []) {
    if (id === activeId) continue;
    const snapshot = (await readRecord(env.RELEASES, snapshotKey(channel, id)))?.record;
    if (!validRetainedSnapshot(snapshot, channel, id, suite, architecture) ||
        await snapshotEligibilityError(env, channel, snapshot.release_ids, now, suite, architecture)) continue;
    retainedIds.add(id);
  }

  const progressKey = `repository-retention/${channel}/${suite}/${architecture}.json`;
  const progress = await readRecord(env.RELEASES, progressKey);
  const position = progress?.record || { unsigned: null, signed: null };
  if ([position.unsigned, position.signed].some((cursor) => cursor !== null && (typeof cursor !== "string" || !cursor))) {
    throw new Error("snapshot retention checkpoint is invalid");
  }
  const unsigned = await listRetentionEntries(env.RELEASES, `repository-snapshot-builds/${channel}/`, channel, suite, architecture, now, position.unsigned);
  const signed = await listRetentionEntries(env.RELEASES, `repository-snapshots/${channel}/`, channel, suite, architecture, now, position.signed);
  const retiring = active?.record.retiring_id;
  const retiringIsEligible = retiring && retainedIds.has(retiring);
  // Finish an interrupted retirement even when that manifest precedes the cursor.
  if (retiring && retiring !== activeId && validSnapshotId(retiring, channel, suite, architecture) &&
      await env.RELEASES.head(snapshotKey(channel, retiring))) signed.manifests.add(retiring);

  const retainedBuilds = new Set();
  const expiredBuilds = new Set();
  for (const id of unsigned.manifests) {
    if (snapshotIdExpired(id, suite, architecture, now)) expiredBuilds.add(id);
    else retainedBuilds.add(id);
  }
  for (const id of signed.manifests) {
    if (!snapshotIdExpired(id, suite, architecture, now)) retainedIds.add(id);
  }
  const assertSnapshotSafe = async () => {
    if ((await readRecord(env.RELEASES, currentKey))?.etag !== active?.etag) {
      throw requestError("repository pointer moved during retention", 409);
    }
    await assertLease();
  };
  const retireSnapshot = async (id) => {
    const key = snapshotKey(channel, id);
    const stored = await readRecord(env.RELEASES, key);
    if (!stored || stored.record.retired === true) return;
    await assertSnapshotSafe();
    const pendingId = active?.record.retiring_id;
    if (pendingId !== id) {
      if (pendingId) {
        const pending = (await readRecord(env.RELEASES, snapshotKey(channel, pendingId)))?.record;
        if (pending && pending.retired !== true) throw requestError("another snapshot retirement is unfinished", 409);
      }
      const fenced = { ...(active?.record || { id: null, channel }), revision: crypto.randomUUID(),
        inventory_etag: snapshotInventoryBinding(active), retiring_id: id };
      if (!await writeRecord(env.RELEASES, currentKey, fenced, active?.etag ?? null)) {
        throw requestError("repository pointer moved before retention could fence activation", 409);
      }
      active = await readRecord(env.RELEASES, currentKey);
      if (active?.record.revision !== fenced.revision) {
        throw requestError("repository pointer moved during retention", 409);
      }
    }
    await assertSnapshotSafe();
    if (!await writeRecord(env.RELEASES, key, { ...stored.record, retired: true }, stored.etag)) {
      throw requestError("snapshot changed before retention could retire it", 409);
    }
  };
  if (retiringIsEligible) {
    // Eligibility can recover between attempts. Restore rollback access before pruning other IDs.
    await assertSnapshotSafe();
    const { retiring_id, ...pointerWithoutRetirement } = active.record;
    const restored = { ...pointerWithoutRetirement, revision: crypto.randomUUID(), inventory_etag: snapshotInventoryBinding(active) };
    if (!await writeRecord(env.RELEASES, currentKey, restored, active.etag)) {
      throw requestError("repository pointer moved before retention could clear the fence", 409);
    }
    active = await readRecord(env.RELEASES, currentKey);
    if (active?.record.revision !== restored.revision) throw requestError("repository pointer moved during retention", 409);
  } else if (retiring && signed.manifests.has(retiring)) {
    // Finish a prior fence without removing the immutable record before its admission window closes.
    await retireSnapshot(retiring);
  }
  const expiredSnapshots = new Set([...signed.manifests].filter((id) => !retainedIds.has(id)));
  const counts = {
    retained_snapshots: retainedIds.size,
    deleted_snapshots: 0,
    pending_snapshots: expiredSnapshots.size,
    retained_builds: retainedBuilds.size,
    deleted_builds: 0,
    pending_builds: expiredBuilds.size,
    swept_orphan_prefixes: 0,
    pending_orphan_prefixes: 0,
    pending_scan_targets: Number(unsigned.cursor !== null || signed.cursor !== null),
    deleted_objects: 0,
  };
  const sweep = async (listing, expired, signedSnapshots) => {
    const keyForId = signedSnapshots ? snapshotKey : snapshotBuildKey;
    const assertCurrent = signedSnapshots ? assertSnapshotSafe : assertLease;
    const protectedIds = signedSnapshots ? retainedIds : retainedBuilds;
    const groups = [...listing.expiredGroups].filter((id) => !listing.manifests.has(id) && !protectedIds.has(id));
    // Reserve room for late writes when old registered snapshots also need cleanup.
    const manifestLimit = MAX_RETENTION_DELETIONS_PER_TARGET - Math.min(groups.length, 2);
    const candidates = [...expired].sort().slice(0, manifestLimit);
    candidates.push(...groups.slice(0, MAX_RETENTION_DELETIONS_PER_TARGET - candidates.length));
    const kind = signedSnapshots ? "snapshots" : "builds";
    counts.pending_orphan_prefixes += groups.length;
    for (const id of candidates) {
      const key = keyForId(channel, id);
      const manifestPresent = expired.has(id) || Boolean(await env.RELEASES.head(key));
      // The unsigned scan can be at a different position. Its manifest must be gone before signed cleanup.
      if (signedSnapshots && await env.RELEASES.head(snapshotBuildKey(channel, id))) continue;
      const assertSafe = async () => {
        if (!manifestPresent && await env.RELEASES.head(key)) throw requestError("snapshot manifest appeared during orphan cleanup", 409);
        await assertCurrent();
      };
      const cleanup = await deleteSnapshotRecord(env.RELEASES, key, assertSafe, {
        manifestPresent, retireSigned: signedSnapshots && manifestPresent ? () => retireSnapshot(id) : undefined,
      });
      counts.deleted_objects += cleanup.deletedObjects;
      if (!cleanup.complete) continue;
      if (manifestPresent) counts[`deleted_${kind}`]++;
      else counts.swept_orphan_prefixes++;
      if (expired.has(id)) counts[`pending_${kind}`]--;
      else counts.pending_orphan_prefixes--;
    }
  };
  // A retry must never see an unsigned manifest survive its signed record.
  await sweep(unsigned, expiredBuilds, false);
  await sweep(signed, expiredSnapshots, true);
  // Save progress only after the selected deletions complete. Wrapping at EOF revisits earlier prefixes.
  if (unsigned.cursor !== position.unsigned || signed.cursor !== position.signed) {
    await assertLease();
    if (!await writeRecord(env.RELEASES, progressKey, { unsigned: unsigned.cursor, signed: signed.cursor }, progress?.etag)) {
      throw requestError("snapshot retention checkpoint changed concurrently", 409);
    }
  }
  return counts;
}

async function pruneRepositorySnapshotChannel(env, channel, targetId) {
  const results = [];
  for (const [suite, architectures] of Object.entries(REPOSITORY_TARGETS)) {
    for (const architecture of Object.keys(architectures)) {
      if (targetId && repositoryTarget(suite, architecture).targetId !== targetId) continue;
      results.push(await withReleaseLease(env, snapshotLeaseKey(channel, suite, architecture),
        (assertLease) => pruneRepositorySnapshotTarget(env, channel, suite, architecture, assertLease)));
    }
  }
  return results.reduce((total, result) => Object.fromEntries(
    Object.keys(result).map((key) => [key, (total[key] || 0) + result[key]]),
  ), {});
}

async function pruneRepositorySnapshots(request, env, targeted = false) {
  if (!await snapshotPublisherIdentity(request, env)) return json({ error: "protected snapshot signer identity required" }, 401);
  if (!env.RELEASES) return json({ error: "release storage is unavailable" }, 503);
  let body;
  try { body = await readBoundedJson(request, 4096); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  if (!body || !Array.isArray(body.channels) || !body.channels.length || body.channels.length > 2 ||
      new Set(body.channels).size !== body.channels.length || body.channels.some((channel) => !["public", "early"].includes(channel))) {
    return json({ error: "retention requires unique public and/or early channels" }, 400);
  }
  if (targeted && (body.channels.length !== 1 ||
      !Object.values(REPOSITORY_TARGETS).some((architectures) => Object.values(architectures).includes(body.target_id)))) {
    return json({ error: "targeted retention requires one channel and a supported target ID" }, 400);
  }
  const targetId = targeted ? body.target_id : undefined;
  const results = {};
  try {
    for (const channel of body.channels) results[channel] = await pruneRepositorySnapshotChannel(env, channel, targetId);
  } catch (error) {
    // A previous target may already have been pruned. Do not retry the whole batch automatically.
    return json({ error: String(error.message || error) }, error.status || 503);
  }
  return json({ channels: results, rollback_snapshots_kept_per_channel: SNAPSHOT_ROLLBACK_RETENTION,
    ...(targetId ? { target_id: targetId } : {}) });
}

async function snapshotPublisherIdentity(request, env) {
  const identity = await githubActionsIdentity(request, env);
  if (!identity || identity.type !== "github-actions" || identity.environment !== "getpatched-signing") return null;
  const claims = await githubActionsClaims(request, env);
  return claims?.workflow_ref === "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main" ? identity : null;
}

async function snapshotBuilderIdentity(request, env) {
  const identity = await githubActionsIdentity(request, env);
  if (!identity || identity.type !== "github-actions" || identity.environment !== "getpatched-index-build") return null;
  const claims = await githubActionsClaims(request, env);
  return claims?.workflow_ref === "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main" ? identity : null;
}

async function githubActionsClaims(request, env) {
  const auth = request.headers.get("authorization") || "";
  if (!auth.startsWith("Bearer ")) return null;
  try {
    const encoded = auth.slice(7).split(".")[1];
    return JSON.parse(new TextDecoder().decode(base64urlBytes(encoded)));
  } catch { return null; }
}

async function snapshotInventoryRecords(env, channel, target) {
  let cursor;
  const releases = [];
  do {
    const page = await env.RELEASES.list({ prefix: STATE_PREFIX, cursor, limit: 1000 });
    for (const item of page.objects) {
      const loaded = await readRecord(env.RELEASES, item.key);
      const record = loaded?.record;
      if (!record || !["public", "sponsor-period"].includes(record.state)) continue;
      if ((record.target_id || "ubuntu-focal-amd64") !== target.targetId) continue;
      try { assertRelease(record); } catch { throw requestError("stored release state failed validation", 503); }
      if (record.release_checks_passed !== true || (channel === "public" && record.state !== "public")) continue;
      if (channel === "early" && record.state === "sponsor-period" &&
          (record.sponsor_publication_complete !== true || !Number.isFinite(Date.parse(record.public_after)))) continue;
      releases.push(record);
      if (releases.length > 32) throw requestError(`too many releases for one ${target.suite} snapshot`, 413);
    }
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  return releases;
}

async function listSnapshotReleases(request, env, channel) {
  if (!await snapshotBuilderIdentity(request, env)) return json({ error: "protected snapshot builder identity required" }, 401);
  if (!env.RELEASES) return json({ error: "release storage is unavailable" }, 503);
  let target;
  try {
    const url = new URL(request.url);
    target = repositoryTarget(url.searchParams.get("suite") || "focal", url.searchParams.get("architecture") || "amd64");
  } catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  const activePointer = await readRecord(env.RELEASES, repositoryCurrentKey(channel, target));
  const records = await snapshotInventoryRecords(env, channel, target);
  const releases = records.sort((a, b) => a.id.localeCompare(b.id)).map((record) => ({
    id: record.id, state: record.state, repository: record.repository, tag: record.tag, source_commit: record.source_commit,
    public_release_id: record.public_release_id ?? null, source_release_id: record.source_release_id ?? null,
    public_after: record.public_after ?? null,
    required_assets: canonicalAssets(record.required_assets).map(({ name, sha256 }) => ({ name, sha256 })),
    source_assets: (record.source_assets?.length ? canonicalAssets(record.source_assets) : []).map(({ name, sha256 }) => ({ name, sha256 })),
  }));
  const activeSnapshot = await activeSnapshotHealth(env, channel, activePointer?.record.id, target.suite, target.architecture);
  return json({ channel, suite: target.suite, architecture: target.architecture, releases,
    active_snapshot: activeSnapshot,
    active_pointer_etag: snapshotInventoryBinding(activePointer) });
}

function snapshotInventoryBinding(active) {
  return active && Object.hasOwn(active.record, "inventory_etag") ? active.record.inventory_etag : active?.etag ?? null;
}

function snapshotBindingMatches(expected, active) {
  return expected === snapshotInventoryBinding(active);
}

// Fence pending release-state changes on the same objects that activation updates.
// A stale activation either commits before this fence or loses its pointer CAS.
async function updateSnapshotInventory(env, target, channels, releaseKey, state, transform) {
  return withReleaseLease(env, snapshotInventoryLeaseKey(target.targetId), async (assertLease) => {
    const pending = { key: releaseKey, state };
    const fenced = [];
    for (const channel of channels) {
      const key = repositoryCurrentKey(channel, target);
      for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
        const pointer = await readRecord(env.RELEASES, key);
        const previous = pointer?.record.inventory_pending;
        if (previous && (previous.key !== releaseKey || previous.state !== state) &&
            !await releaseTransitionFinished(env, previous)) {
          throw requestError("repository inventory has an unfinished release transition", 409);
        }
        const next = { ...(pointer?.record || { id: null, channel }), revision: crypto.randomUUID(),
          inventory_pending: pending, inventory_etag: snapshotInventoryBinding(pointer) };
        await assertLease();
        const saved = await writeRecord(env.RELEASES, key, next, pointer?.etag ?? null);
        if (saved) {
          fenced.push({ key, record: next, etag: saved.etag });
          break;
        }
        if (attempt === MAX_RETRIES - 1) throw requestError("repository pointer moved while fencing release inventory", 409);
      }
    }
    const next = await updateState(env.RELEASES, releaseKey, transform, assertLease);
    for (const pointer of fenced) {
      const { inventory_pending, inventory_etag, ...record } = pointer.record;
      await assertLease();
      // Rollback or retention may have moved the pointer while retaining the fence.
      // A forward activation can clear it after confirming the release state.
      await writeRecord(env.RELEASES, pointer.key, { ...record, revision: crypto.randomUUID() }, pointer.etag);
    }
    return next;
  });
}

async function releaseTransitionFinished(env, pending) {
  if (typeof pending.key !== "string" || !/^release-state\/[a-z0-9][a-z0-9-]*\.json$/.test(pending.key)) return false;
  const record = (await readRecord(env.RELEASES, pending.key))?.record;
  return record?.state === pending.state || record?.state === "public";
}

async function readSnapshotReleaseAsset(request, env, channel, id, name) {
  if (!await snapshotBuilderIdentity(request, env)) return json({ error: "protected snapshot builder identity required" }, 401);
  let key;
  try { key = stateKey(id); } catch { return json({ error: "invalid release id" }, 400); }
  if (!/^[A-Za-z0-9][A-Za-z0-9._+~-]*$/.test(name)) return json({ error: "invalid asset name" }, 400);
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded) return json({ error: "release not found" }, 404);
  const record = loaded.record;
  try { assertRelease(record); } catch { return json({ error: "stored release state failed validation" }, 503); }
  const eligible = record.release_checks_passed === true && (channel === "public" ? record.state === "public" :
    record.state === "public" || (record.state === "sponsor-period" && record.sponsor_publication_complete === true && Number.isFinite(Date.parse(record.public_after))));
  if (!eligible) return json({ error: "release is not eligible for the requested repository channel" }, 409);
  if (record.state !== "sponsor-period") return json({ error: "private snapshot export is only available for gated releases" }, 409);
  const asset = canonicalAssets(record.required_assets).find((candidate) => candidate.name === name);
  if (!asset) return json({ error: "asset is not in the release manifest" }, 404);
  const object = await env.RELEASES.get(asset.r2_key);
  if (!object || !Number.isSafeInteger(object.size) || object.size <= 0 || object.size > MAX_RELEASE_ASSET_BYTES ||
      checksumHex(object.checksums?.sha256) !== asset.sha256 || object.customMetadata?.releaseId !== id || object.customMetadata?.assetName !== name) {
    return json({ error: "private asset failed stored identity or checksum verification" }, 502);
  }
  return new Response(request.method === "HEAD" ? null : object.body, { headers: {
    "content-type": "application/vnd.debian.binary-package", "content-length": String(object.size),
    "cache-control": "private, no-store", "x-content-type-options": "nosniff",
  } });
}

async function registerRepositorySnapshotBuild(request, env, channel) {
  if (!await snapshotBuilderIdentity(request, env)) return json({ error: "protected snapshot builder identity required" }, 401);
  let body;
  try { body = await readBoundedJson(request, MAX_REGISTRATION_BYTES); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  let target;
  try { target = repositoryTarget(body.suite || "focal", body.architecture || "amd64"); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  if (!validSnapshotId(body.id, channel, target.suite, target.architecture)) return json({ error: "snapshot build ID does not match its target and channel" }, 400);
  let key;
  try { key = snapshotBuildKey(channel, body.id); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  if (!Array.isArray(body.release_ids) || body.release_ids.length === 0 || body.release_ids.length > 32 ||
      new Set(body.release_ids).size !== body.release_ids.length) return json({ error: "snapshot build must name unique release ids" }, 400);
  let files;
  try { files = canonicalSnapshotBuildFiles(body.files, target.suite, target.architecture); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  const ineligibility = await snapshotEligibilityError(env, channel, body.release_ids, Date.now(), target.suite, target.architecture);
  if (ineligibility) return json({ error: ineligibility }, 409);
  const record = { id: body.id, channel, suite: target.suite, architecture: target.architecture,
    release_ids: [...body.release_ids].sort(), files, created_at: new Date().toISOString() };
  if (Object.hasOwn(body, "active_pointer_etag")) {
    if (body.active_pointer_etag !== null && (typeof body.active_pointer_etag !== "string" || !/^[!-~]{1,256}$/.test(body.active_pointer_etag))) {
      return json({ error: "invalid snapshot build pointer ETag" }, 400);
    }
    record.active_pointer_etag = body.active_pointer_etag;
  }
  return withReleaseLease(env, snapshotLeaseKey(channel, target.suite, target.architecture), async (assertLease) => {
    const prior = await readRecord(env.RELEASES, key);
    if (prior && JSON.stringify({ ...prior.record, created_at: undefined }) === JSON.stringify({ ...record, created_at: undefined })) return json({ id: body.id, channel, replay: true }, 200);
    if (prior) return json({ error: "snapshot build id is immutable and already registered" }, 409);
    if (await readRecord(env.RELEASES, snapshotKey(channel, body.id))) {
      return json({ error: "snapshot build ID has already been signed" }, 409);
    }
    if (!snapshotCanRegister(body.id, target.suite, target.architecture)) {
      return json({ error: "snapshot build ID is outside the registration window" }, 409);
    }
    if (await snapshotWasActivated(env, channel, target, body.id)) {
      return json({ error: "snapshot build ID has already been activated" }, 409);
    }
    if (await snapshotPayloadExists(env.RELEASES, key) || await snapshotPayloadExists(env.RELEASES, snapshotKey(channel, body.id))) {
      return json({ error: "snapshot build ID has existing payloads without a manifest" }, 409);
    }
    await assertLease();
    const saved = await writeRecord(env.RELEASES, key, record, null);
    return saved ? json({ id: body.id, channel, files: files.length }, 201) : json({ error: "snapshot build id already exists" }, 409);
  });
}

async function uploadRepositorySnapshotBuildFile(request, env, channel, id, encodedPath) {
  if (!await snapshotBuilderIdentity(request, env)) return json({ error: "protected snapshot builder identity required" }, 401);
  let path;
  try { path = decodeURIComponent(encodedPath); }
  catch { return json({ error: "invalid snapshot build path encoding" }, 400); }
  let key;
  try { key = snapshotBuildKey(channel, id); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  const build = (await readRecord(env.RELEASES, key))?.record;
  if (!build) return json({ error: "snapshot build is not registered" }, 404);
  const suite = build.suite || "focal";
  const architecture = build.architecture || "amd64";
  return withReleaseLease(env, snapshotLeaseKey(channel, suite, architecture), async () => {
    const currentBuild = (await readRecord(env.RELEASES, key))?.record;
    if (!currentBuild) return json({ error: "snapshot build is no longer registered" }, 404);
    return uploadRepositorySnapshotBuildFileLocked(request, env, channel, id, path, currentBuild, suite, architecture);
  });
}

async function uploadRepositorySnapshotBuildFileLocked(request, env, channel, id, path, build, suite, architecture) {
  if (!snapshotBuildFilePath(path, suite)) return json({ error: "invalid snapshot build file path" }, 400);
  const ineligibility = await snapshotEligibilityError(env, channel, build.release_ids, Date.now(), suite, architecture);
  if (ineligibility) return json({ error: ineligibility }, 409);
  const file = build.files.find((candidate) => candidate.path === path);
  if (!file) return json({ error: "file is not in the immutable snapshot build manifest" }, 404);
  const length = Number(request.headers.get("content-length"));
  if (!Number.isSafeInteger(length) || length !== file.size || !request.body) return json({ error: "file content length must match the snapshot build manifest" }, 400);
  const objectKey = `repository-snapshot-builds/${channel}/${id}/${path}`;
  const stored = await env.RELEASES.put(objectKey, request.body, {
    onlyIf: { etagDoesNotMatch: "*" }, sha256: checksumBuffer(file.sha256),
    httpMetadata: { contentType: file.content_type },
    customMetadata: { snapshotBuildId: id, channel, path, sha256: file.sha256 },
  });
  if (stored && stored.size === file.size && checksumHex(stored.checksums?.sha256) === file.sha256) return json({ path, sha256: file.sha256, stored: true }, 201);
  const existing = await env.RELEASES.head(objectKey);
  if (existing?.size === file.size && checksumHex(existing.checksums?.sha256) === file.sha256 &&
      existing.customMetadata?.snapshotBuildId === id && existing.customMetadata?.channel === channel && existing.customMetadata?.path === path) {
    return json({ path, sha256: file.sha256, stored: true, replay: true }, 200);
  }
  return json({ error: "snapshot build object already exists with different content or failed checksum validation" }, 409);
}

async function readRepositorySnapshotBuild(request, env, channel, id, encodedPath) {
  if (!await snapshotPublisherIdentity(request, env)) return json({ error: "protected snapshot signer identity required" }, 401);
  let path;
  try { path = decodeURIComponent(encodedPath); }
  catch { return json({ error: "invalid snapshot build path encoding" }, 400); }
  let key;
  try { key = snapshotBuildKey(channel, id); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  const build = (await readRecord(env.RELEASES, key))?.record;
  if (!build) return json({ error: "snapshot build is not available" }, 404);
  const suite = build.suite || "focal";
  const architecture = build.architecture || "amd64";
  const ineligibility = await snapshotEligibilityError(env, channel, build.release_ids, Date.now(), suite, architecture);
  if (ineligibility) return json({ error: "snapshot build release set is no longer eligible" }, 409);
  if (path === "manifest.json") return json(build);
  if (!snapshotBuildFilePath(path, suite)) return json({ error: "invalid snapshot build file path" }, 400);
  const file = build.files.find((candidate) => candidate.path === path);
  if (!file) return json({ error: "file is not in the snapshot build manifest" }, 404);
  const objectKey = `repository-snapshot-builds/${channel}/${id}/${path}`;
  const metadata = await env.RELEASES.head(objectKey);
  if (!metadata || metadata.size !== file.size || checksumHex(metadata.checksums?.sha256) !== file.sha256 ||
      metadata.customMetadata?.snapshotBuildId !== id || metadata.customMetadata?.channel !== channel || metadata.customMetadata?.path !== path) {
    return json({ error: "snapshot build file failed R2 readback verification" }, 502);
  }
  const object = request.method === "HEAD" ? metadata : await env.RELEASES.get(objectKey);
  if (!object || object.size !== file.size || checksumHex(object.checksums?.sha256) !== file.sha256) return json({ error: "snapshot build file failed R2 integrity verification" }, 502);
  return new Response(request.method === "HEAD" ? null : object.body, { headers: {
    "content-type": file.content_type, "content-length": String(file.size), "cache-control": "private, no-store",
    "x-content-type-options": "nosniff",
  } });
}

async function discardRepositorySnapshotBuild(env, channel, id) {
  const key = snapshotBuildKey(channel, id);
  const build = (await readRecord(env.RELEASES, key))?.record;
  if (!build) return true;
  try {
    await Promise.all(build.files.map((file) => env.RELEASES.delete(`repository-snapshot-builds/${channel}/${id}/${file.path}`)));
    await env.RELEASES.delete(key);
    return true;
  } catch { return false; }
}

function snapshotHistoryKey(channel, suite = "focal", architecture = "amd64") {
  if (!["public", "early"].includes(channel)) throw new Error("invalid repository snapshot channel");
  const target = repositoryTarget(suite, architecture);
  return target.suite === "focal" && target.architecture === "amd64"
    ? `repository-history/${channel}.json`
    : `repository-history/${channel}/${suite}/${architecture}.json`;
}

function snapshotHistoryHasId(history, id) {
  return [history?.snapshot_ids, history?.completed_build_ids].some((ids) => Array.isArray(ids) && ids.includes(id));
}

async function snapshotWasActivated(env, channel, target, id) {
  const active = (await readRecord(env.RELEASES, repositoryCurrentKey(channel, target)))?.record;
  if ([active?.id, active?.previous_id, active?.retiring_id].includes(id)) return true;
  const history = (await readRecord(env.RELEASES, snapshotHistoryKey(channel, target.suite, target.architecture)))?.record;
  return snapshotHistoryHasId(history, id);
}

async function reconcileSnapshotHistory(env, channel, target, active) {
  const { suite, architecture } = target;
  const { id, previous_id: previousId = null } = active.record;
  if (previousId !== null && !validSnapshotId(previousId, channel, suite, architecture)) {
    throw new Error("previous snapshot ID is invalid");
  }
  const pointerKey = repositoryCurrentKey(channel, target);
  const key = snapshotHistoryKey(channel, suite, architecture);
  for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
    const loaded = await readRecord(env.RELEASES, key);
    const previous = loaded?.record;
    if (previous && (previous.channel !== channel || (previous.suite || "focal") !== suite || (previous.architecture || "amd64") !== architecture ||
        !Array.isArray(previous.snapshot_ids) || previous.snapshot_ids.length > SNAPSHOT_ROLLBACK_RETENTION + 1 ||
        new Set(previous.snapshot_ids).size !== previous.snapshot_ids.length || previous.snapshot_ids.some((value) =>
          !validSnapshotId(value, channel, suite, architecture)))) {
      throw new Error("repository snapshot activation history is invalid");
    }
    const ordered = [id, previousId, ...(previous?.snapshot_ids || [])]
      .filter(Boolean).filter((value, index, values) => values.indexOf(value) === index)
      .slice(0, SNAPSHOT_ROLLBACK_RETENTION + 1);
    // Keep retry receipts for the staging window independently of rollback retention.
    const now = Date.now();
    const priorCompleted = previous?.completed_build_ids || [];
    if (!Array.isArray(priorCompleted) || priorCompleted.some((value) => !validSnapshotId(value, channel, suite, architecture))) {
      throw new Error("repository snapshot completion history is invalid");
    }
    const completedBuildIds = [...new Set([id, previousId, ...priorCompleted].filter((value) => {
      const stamp = snapshotTimestampFromId(value, suite, architecture);
      return stamp !== null && stamp > now - SNAPSHOT_BUILD_RECOVERY_MS && stamp <= now + 5 * 60 * 1000;
    }))];
    // Load history first so a newer history write always invalidates this CAS.
    if ((await readRecord(env.RELEASES, pointerKey))?.etag !== active.etag) {
      throw requestError("repository pointer moved before history reconciliation", 409);
    }
    if (previous?.snapshot_ids.length === ordered.length &&
        previous.snapshot_ids.every((value, index) => value === ordered[index]) &&
        JSON.stringify(priorCompleted) === JSON.stringify(completedBuildIds)) return previous;
    const next = { channel, suite, architecture, snapshot_ids: ordered,
      completed_build_ids: completedBuildIds, updated_at: new Date(now).toISOString() };
    const saved = await writeRecord(env.RELEASES, key, next, loaded?.etag || null);
    if (saved) return next;
  }
  throw new Error("repository snapshot activation history changed concurrently; retry activation");
}

async function registerRepositorySnapshot(request, env, channel) {
  const identity = await snapshotPublisherIdentity(request, env);
  if (!identity) return json({ error: "protected snapshot workflow identity required" }, 401);
  let body;
  try { body = await readBoundedJson(request, MAX_SNAPSHOT_SIGNING_REGISTRATION_BYTES); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  let target;
  try { target = repositoryTarget(body.suite || "focal", body.architecture || "amd64"); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  if (!validSnapshotId(body.id, channel, target.suite, target.architecture)) return json({ error: "snapshot ID does not match its target and channel" }, 400);
  let key;
  try { key = snapshotKey(channel, body.id); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  if (!Array.isArray(body.release_ids) || body.release_ids.length === 0 || body.release_ids.length > 32 ||
      new Set(body.release_ids).size !== body.release_ids.length) return json({ error: "snapshot must name unique verified release ids" }, 400);
  let files;
  try { files = canonicalSnapshotFiles(body.files, target.suite, target.architecture); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  const ineligibility = await snapshotEligibilityError(env, channel, body.release_ids, Date.now(), target.suite, target.architecture);
  if (ineligibility) return json({ error: ineligibility }, 409);
  const snapshot = { id: body.id, channel, suite: target.suite, architecture: target.architecture,
    release_ids: [...body.release_ids].sort(), files, created_at: new Date().toISOString() };
  if (Object.hasOwn(body, "signature_files")) {
    if (!body.id.endsWith(`-r${identity.run_id}-${channel}`)) {
      return json({ error: "signature recovery requires a snapshot from this signing run" }, 409);
    }
    snapshot.signature_files = await validateSnapshotSignatureFiles(body.signature_files, files, target.suite);
  }
  return withReleaseLease(env, snapshotLeaseKey(channel, target.suite, target.architecture),
    (assertLease) => saveRepositorySnapshot(env, channel, key, snapshot, body, assertLease));
}

async function validateSnapshotSignatureFiles(signatureFiles, files, suite) {
  const paths = [`dists/${suite}/InRelease`, `dists/${suite}/Release.gpg`, "getpatched-archive-keyring.gpg"];
  if (!signatureFiles || typeof signatureFiles !== "object" || Object.keys(signatureFiles).length !== paths.length) {
    throw requestError("snapshot recovery requires exactly the three signature and key files", 400);
  }
  const verified = {};
  for (const path of paths) {
    const file = files.find((item) => item.path === path);
    const encoded = signatureFiles[path];
    if (typeof encoded !== "string" || file.size > MAX_SNAPSHOT_SIGNATURE_FILE_BYTES ||
        encoded.length !== Math.ceil(file.size / 3) * 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
      throw requestError("snapshot recovery file encoding or size is invalid", 400);
    }
    let bytes;
    try { bytes = atob(encoded); }
    catch { throw requestError("snapshot recovery file encoding is invalid", 400); }
    if (bytes.length !== file.size || btoa(bytes) !== encoded ||
        checksumHex(await crypto.subtle.digest("SHA-256", Uint8Array.from(bytes, (byte) => byte.charCodeAt(0)))) !== file.sha256) {
      throw requestError("snapshot recovery file failed immutable manifest verification", 400);
    }
    verified[path] = encoded;
  }
  return verified;
}

async function saveRepositorySnapshot(env, channel, key, snapshot, body, assertLease) {
  const prior = await readRecord(env.RELEASES, key);
  const buildKey = snapshotBuildKey(channel, body.id);
  const binding = prior?.record ?? (await readRecord(env.RELEASES, buildKey))?.record;
  const hasBinding = Boolean(binding && Object.hasOwn(binding, "active_pointer_etag"));
  if ((snapshot.signature_files || Object.hasOwn(body, "active_pointer_etag")) &&
      (!hasBinding || !Object.hasOwn(body, "active_pointer_etag") || body.active_pointer_etag !== binding.active_pointer_etag)) {
    return json({ error: "signed snapshot must match its registered build inventory binding" }, 409);
  }
  if (hasBinding) snapshot.active_pointer_etag = binding.active_pointer_etag;
  if (prior && JSON.stringify({ ...prior.record, created_at: undefined }) === JSON.stringify({ ...snapshot, created_at: undefined })) return json({ id: body.id, channel, replay: true }, 200);
  if (prior) return json({ error: "snapshot id is immutable and already registered" }, 409);
  // An existing unsigned build still gates first signing of an older ID. Orphan
  // cleanup excludes those IDs, and new unsigned registration cannot recreate one.
  if (!snapshotCanRegister(body.id, snapshot.suite, snapshot.architecture) && !hasBinding) {
    return json({ error: "snapshot ID is outside the registration window" }, 409);
  }
  if (await snapshotWasActivated(env, channel, snapshot, body.id)) {
    return json({ error: "snapshot ID has already been activated" }, 409);
  }
  if (await snapshotPayloadExists(env.RELEASES, key) || (!binding && await snapshotPayloadExists(env.RELEASES, buildKey))) {
    return json({ error: "snapshot ID has existing payloads without a manifest" }, 409);
  }
  await assertLease();
  const saved = await writeRecord(env.RELEASES, key, snapshot, null);
  return saved ? json({ id: body.id, channel, files: snapshot.files.length }, 201) : json({ error: "snapshot id already exists" }, 409);
}

async function readSnapshotSigningState(request, env, channel, id) {
  const identity = await snapshotPublisherIdentity(request, env);
  if (!identity) return json({ error: "protected snapshot signer identity required" }, 401);
  if (!id.endsWith(`-r${identity.run_id}-${channel}`)) {
    return json({ error: "signing state requires a snapshot from this signing run" }, 409);
  }
  const target = targetFromSnapshotId(id, channel);
  const pointerKey = repositoryCurrentKey(channel, target);
  for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
    const active = await readRecord(env.RELEASES, pointerKey);
    const snapshot = (await readRecord(env.RELEASES, snapshotKey(channel, id)))?.record;
    const history = (await readRecord(env.RELEASES, snapshotHistoryKey(channel, target.suite, target.architecture)))?.record;
    const confirmed = await readRecord(env.RELEASES, pointerKey);
    if (confirmed?.etag !== active?.etag) continue;
    if (((snapshot && snapshot.retired !== true) || active?.record.id === id) &&
        !validRetainedSnapshot(snapshot, channel, id, target.suite, target.architecture)) {
      return json({ error: "stored signed snapshot manifest is missing or invalid" }, 503);
    }
    if (active?.record.id === id) return json({ id, state: "active", active_pointer_etag: active.etag });
    if (snapshotHistoryHasId(history, id)) {
      return json({ id, state: "superseded" });
    }
    if (!snapshot || snapshot.retired === true) return json({ id, state: "unregistered" });
    return json({ id, state: "registered", signature_files: snapshot.signature_files ?? null });
  }
  return json({ error: "active snapshot changed while reading signing state" }, 409);
}

async function uploadRepositorySnapshotFile(request, env, channel, id, encodedPath) {
  if (!await snapshotPublisherIdentity(request, env)) return json({ error: "protected snapshot workflow identity required" }, 401);
  let path;
  try { path = decodeURIComponent(encodedPath); }
  catch { return json({ error: "invalid snapshot file path encoding" }, 400); }
  let key;
  try { key = snapshotKey(channel, id); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  const snapshot = (await readRecord(env.RELEASES, key))?.record;
  if (!snapshot) return json({ error: "repository snapshot is not registered" }, 404);
  const suite = snapshot.suite || "focal";
  const architecture = snapshot.architecture || "amd64";
  return withReleaseLease(env, snapshotLeaseKey(channel, suite, architecture), async () => {
    const currentSnapshot = (await readRecord(env.RELEASES, key))?.record;
    if (!currentSnapshot) return json({ error: "repository snapshot is no longer registered" }, 404);
    return uploadRepositorySnapshotFileLocked(request, env, channel, id, path, currentSnapshot, suite, architecture);
  });
}

async function uploadRepositorySnapshotFileLocked(request, env, channel, id, path, snapshot, suite, architecture) {
  if (snapshot.retired === true) return json({ error: "repository snapshot has been retired" }, 409);
  if (!snapshotFilePath(path, suite)) return json({ error: "invalid snapshot file path" }, 400);
  const ineligibility = await snapshotEligibilityError(env, channel, snapshot.release_ids, Date.now(), suite, architecture);
  if (ineligibility) return json({ error: ineligibility }, 409);
  const file = snapshot.files.find((candidate) => candidate.path === path);
  if (!file) return json({ error: "file is not in the immutable snapshot manifest" }, 404);
  const length = Number(request.headers.get("content-length"));
  if (!Number.isSafeInteger(length) || length !== file.size || !request.body) return json({ error: "file content length must match the verified snapshot manifest" }, 400);
  const objectKey = `repository-snapshots/${channel}/${id}/${path}`;
  let stored;
  try {
    stored = await env.RELEASES.put(objectKey, request.body, {
      onlyIf: { etagDoesNotMatch: "*" }, sha256: checksumBuffer(file.sha256),
      httpMetadata: { contentType: file.content_type },
      customMetadata: { snapshotId: id, channel, path, sha256: file.sha256 },
    });
  } catch {
    return json({ error: "R2 rejected the snapshot object checksum or upload" }, 422);
  }
  if (stored && stored.size === file.size && checksumHex(stored.checksums?.sha256) === file.sha256) return json({ path, sha256: file.sha256, stored: true }, 201);
  const existing = await env.RELEASES.head(objectKey);
  if (existing?.size === file.size && checksumHex(existing.checksums?.sha256) === file.sha256 &&
      existing.customMetadata?.snapshotId === id && existing.customMetadata?.channel === channel && existing.customMetadata?.path === path) {
    return json({ path, sha256: file.sha256, stored: true, replay: true }, 200);
  }
  return json({ error: "snapshot object already exists with different content or failed R2 checksum validation" }, 409);
}

async function activateRepositorySnapshot(request, env, channel, id, guarded = false) {
  const identity = await snapshotPublisherIdentity(request, env);
  if (!identity) return json({ error: "protected snapshot workflow identity required" }, 401);
  if (!guarded && !id.endsWith(`-r${identity.run_id}-${channel}`)) {
    return json({ error: "activate requires a snapshot from this signing run; use guarded rollback for retained snapshots" }, 409);
  }
  let expectedActiveId;
  let expectedActiveEtag;
  if (guarded) {
    const body = await readBoundedJson(request, MAX_REGISTRATION_BYTES);
    expectedActiveId = body?.expected_active_id;
    expectedActiveEtag = body?.expected_active_etag;
    if (typeof expectedActiveId !== "string") return json({ error: "expected active snapshot ID is required" }, 400);
    if (typeof expectedActiveEtag !== "string" || !/^[!-~]{1,256}$/.test(expectedActiveEtag)) {
      return json({ error: "expected active pointer ETag is required" }, 400);
    }
  }
  let key;
  try { key = snapshotKey(channel, id); }
  catch { return json({ error: "invalid snapshot id" }, 400); }
  const snapshot = (await readRecord(env.RELEASES, key))?.record;
  if (!snapshot) return json({ error: "repository snapshot is not registered" }, 404);
  if (snapshot.retired === true) return json({ error: "repository snapshot has been retired" }, 409);
  let target;
  try { target = repositoryTarget(snapshot.suite || "focal", snapshot.architecture || "amd64"); }
  catch (error) { return json({ error: String(error.message || error) }, 400); }
  try {
    return await withReleaseLease(env, snapshotLeaseKey(channel, target.suite, target.architecture),
      (assertLease) => activateRepositorySnapshotUnlocked(env, channel, id, expectedActiveId, expectedActiveEtag, assertLease));
  } catch (error) { return snapshotJsonError(error, 503); }
}

async function activateRepositorySnapshotUnlocked(env, channel, id, expectedActiveId, expectedActiveEtag, assertLease) {
  let key;
  try { key = snapshotKey(channel, id); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  const snapshot = (await readRecord(env.RELEASES, key))?.record;
  if (!snapshot) return json({ error: "repository snapshot is not registered" }, 404);
  const suite = snapshot.suite || "focal";
  const architecture = snapshot.architecture || "amd64";
  if (!validSnapshotId(id, channel, suite, architecture)) return json({ error: "snapshot ID does not match its repository target and channel" }, 400);
  if (expectedActiveId !== undefined && !validSnapshotId(expectedActiveId, channel, suite, architecture)) {
    return json({ error: "expected active snapshot ID does not match its repository target and channel" }, 400);
  }
  let normalizedFiles;
  try { normalizedFiles = canonicalSnapshotFiles(snapshot.files, suite, architecture); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  const ineligibility = await snapshotEligibilityError(env, channel, snapshot.release_ids, Date.now(), suite, architecture);
  if (ineligibility) return json({ error: ineligibility }, 409);
  for (const file of normalizedFiles) {
    const objectKey = `repository-snapshots/${channel}/${id}/${file.path}`;
    const object = await env.RELEASES.head(objectKey);
    if (!object || object.size !== file.size || checksumHex(object.checksums?.sha256) !== file.sha256 ||
        object.customMetadata?.snapshotId !== id || object.customMetadata?.channel !== channel || object.customMetadata?.path !== file.path) {
      return json({ error: `snapshot upload is incomplete or failed readback: ${file.path}` }, 409);
    }
  }
  const target = repositoryTarget(suite, architecture);
  const currentKey = repositoryCurrentKey(channel, target);
  const active = await readRecord(env.RELEASES, currentKey);
  if (active?.record.retiring_id === id) {
    return json({ error: "repository snapshot is being retired" }, 409);
  }
  if (expectedActiveId !== undefined && (active?.record.id !== expectedActiveId || active.etag !== expectedActiveEtag)) {
    return json({ error: "active snapshot changed; recheck before requesting recovery" }, 409);
  }
  if (expectedActiveId === undefined && active?.record.id !== id) {
    if (active?.record.inventory_pending && !await releaseTransitionFinished(env, active.record.inventory_pending)) {
      return json({ error: "repository inventory has an unfinished release transition" }, 409);
    }
    const pointerBound = Object.hasOwn(snapshot, "active_pointer_etag");
    if (pointerBound && !snapshotBindingMatches(snapshot.active_pointer_etag, active)) {
      return json({ error: "active snapshot changed since build inventory; rebuild before publishing" }, 409);
    }
    if (active?.record.id) {
      const history = (await readRecord(env.RELEASES, snapshotHistoryKey(channel, suite, architecture)))?.record;
      if (history && (!Array.isArray(history.snapshot_ids) || history.snapshot_ids.includes(id))) {
        return json({ error: "publication would reactivate an older snapshot; use guarded rollback" }, 409);
      }
      if (!pointerBound) {
        const candidateTime = snapshotTimestampFromId(id, suite, architecture);
        const activeTime = snapshotTimestampFromId(active.record.id, suite, architecture);
        const pointerTime = active.record.activated_at === undefined ? activeTime : Date.parse(active.record.activated_at);
        if (candidateTime === null || activeTime === null || candidateTime <= activeTime ||
            !Number.isFinite(pointerTime) || candidateTime <= pointerTime) {
          return json({ error: "publication would reactivate an older snapshot; use guarded rollback" }, 409);
        }
      }
    }
  }
  if (channel === "early" && active?.record.id && active.record.id !== id) {
    const previous = (await readRecord(env.RELEASES, snapshotKey(channel, active.record.id)))?.record;
    if (!previous || !Array.isArray(previous.release_ids)) return json({ error: "active early snapshot is invalid" }, 409);
    for (const releaseId of previous.release_ids) {
      if (snapshot.release_ids.includes(releaseId)) continue;
      const release = (await readRecord(env.RELEASES, stateKey(releaseId)))?.record;
      if (!release || release.state === "sponsor-period") {
        return json({ error: `early snapshot would remove private sponsor release: ${releaseId}` }, 409);
      }
    }
  }
  if (active?.record.id === id) {
    try { await reconcileSnapshotHistory(env, channel, target, active); }
    catch (error) {
      if (error.status === 409) return snapshotJsonError(error, 409);
      return json({ error: String(error.message || error), active: true, history_update_pending: true }, 503);
    }
    const cleanupPending = !await discardRepositorySnapshotBuild(env, channel, id);
    return json({ id, channel, active: true, replay: true, cleanup_pending: cleanupPending }, 200);
  }
  if (active?.record.id) {
    const history = await reconcileSnapshotHistory(env, channel, target, active);
    if (expectedActiveId !== undefined && !history.snapshot_ids.includes(id)) {
      return json({ error: "requested snapshot is outside the rollback history" }, 409);
    }
  }
  const next = { id, channel, activated_at: new Date().toISOString(), revision: crypto.randomUUID(), previous_id: active?.record.id ?? null };
  if (active?.record.retiring_id) next.retiring_id = active.record.retiring_id;
  if (expectedActiveId !== undefined && active?.record.inventory_pending) {
    next.inventory_pending = active.record.inventory_pending;
  }
  const writePointer = async () => {
    await assertLease();
    const confirmedSnapshot = await readRecord(env.RELEASES, key);
    if (!confirmedSnapshot || confirmedSnapshot.record.retired === true) {
      throw requestError("repository snapshot was retired before activation", 409);
    }
    return writeRecord(env.RELEASES, currentKey, next, active?.etag || null);
  };
  const saved = expectedActiveId === undefined
    ? await withReleaseLease(env, snapshotInventoryLeaseKey(target.targetId), async (assertInventoryLease) => {
      const eligible = await snapshotInventoryRecords(env, channel, target);
      if (eligible.length !== snapshot.release_ids.length || eligible.some(({ id: releaseId }) => !snapshot.release_ids.includes(releaseId))) {
        throw requestError("eligible releases changed since build inventory; rebuild before publishing", 409);
      }
      await assertInventoryLease();
      return writePointer();
    })
    : await writePointer();
  if (!saved) return json({ error: "repository pointer changed concurrently; retry activation" }, 409);
  try { await reconcileSnapshotHistory(env, channel, target, { record: next, etag: saved.etag }); }
  catch (error) { return json({ error: String(error.message || error), active: true, history_update_pending: true }, 503); }
  const cleanupPending = !await discardRepositorySnapshotBuild(env, channel, id);
  return json({ id, channel, active: true, cleanup_pending: cleanupPending }, 201);
}

async function serveRepositoryFile(request, env, channel, path) {
  const requestedSuite = path.startsWith("dists/") ? path.split("/", 3)[1] : "focal";
  let target;
  try {
    // This APT path currently contains suite but not architecture. amd64 is
    // the only published architecture for these suite-specific streams.
    target = repositoryTarget(requestedSuite || "focal", "amd64");
  } catch { return json({ error: "invalid repository metadata path" }, 400); }
  if (!snapshotFilePath(path, target.suite)) return json({ error: "invalid repository metadata path" }, 400);
  const keyring = path === "getpatched-archive-keyring.gpg";
  if (channel === "early" && !keyring && !await deviceTokenUser(request, env)) return new Response("sponsor authentication required", {
    status: 401,
    headers: { "www-authenticate": 'Basic realm="getpatched.dev early repository"', "cache-control": "private, no-store", vary: "Authorization" },
  });
  const selectedChannel = keyring ? "public" : channel;
  const selectedTarget = repositoryTarget(target.suite, target.architecture);
  const active = (await readRecord(env.RELEASES, repositoryCurrentKey(selectedChannel, selectedTarget)))?.record;
  if (!active?.id) return json({ error: "repository snapshot is not available" }, 503);
  const snapshot = (await readRecord(env.RELEASES, snapshotKey(selectedChannel, active.id)))?.record;
  if (!snapshot || snapshot.retired === true || (snapshot.suite || "focal") !== target.suite || (snapshot.architecture || "amd64") !== target.architecture) return json({ error: "repository snapshot is not available" }, 503);
  const ineligibility = await snapshotEligibilityError(env, selectedChannel, snapshot.release_ids, Date.now(), target.suite, target.architecture);
  if (ineligibility) return json({ error: "repository snapshot is unavailable pending release promotion" }, 503);
  let file = snapshot.files.find((candidate) => candidate.path === path);
  let object;
  if (!file && path.includes("/by-hash/SHA256/")) {
    const hash = path.slice(path.lastIndexOf("/") + 1);
    const hashPattern = /^[a-f0-9]{64}$/;
    if (!hashPattern.test(hash)) return json({ error: "invalid repository metadata path" }, 400);
    let cursor;
    let failedReadback = false;
    do {
      const pages = await env.RELEASES.list({ prefix: `repository-snapshots/${selectedChannel}/`, cursor, limit: 1000 });
      for (const item of pages.objects) {
        const prefix = `repository-snapshots/${selectedChannel}/`;
        if (!item.key.startsWith(prefix) || !item.key.endsWith(".json")) continue;
        const id = item.key.slice(prefix.length, -5);
        if (id === active.id || !/^[A-Za-z0-9][A-Za-z0-9-]{2,79}$/.test(id)) continue;
        const candidate = (await readRecord(env.RELEASES, snapshotKey(selectedChannel, id)))?.record;
        if (!candidate || candidate.retired === true || (candidate.suite || "focal") !== target.suite || (candidate.architecture || "amd64") !== target.architecture ||
            await snapshotEligibilityError(env, selectedChannel, candidate.release_ids, Date.now(), target.suite, target.architecture)) continue;
        const oldFile = candidate.files?.find((entry) => entry.path === path);
        if (!oldFile || oldFile.sha256 !== hash) continue;
        object = await readSnapshotObject(request, env, selectedChannel, candidate.id, oldFile);
        if (!object) {
          failedReadback = true;
          continue;
        }
        file = oldFile;
        break;
      }
      cursor = file || !pages.truncated ? undefined : pages.cursor;
    } while (cursor);
    if (!file && failedReadback) return json({ error: "repository file failed integrity verification" }, 502);
  }
  if (!file) return json({ error: "repository file not found" }, 404);
  object ??= await readSnapshotObject(request, env, selectedChannel, snapshot.id, file);
  if (!object) return json({ error: "repository file failed integrity verification" }, 502);
  const headers = new Headers({
    "content-type": file.content_type,
    "content-length": String(file.size),
    "cache-control": channel === "early" ? "private, no-store" : (path.includes("/by-hash/") ? "public, max-age=31536000, immutable" : "public, max-age=300"),
    "x-content-type-options": "nosniff",
  });
  if (channel === "early") headers.set("vary", "Authorization");
  return new Response(request.method === "HEAD" ? null : object.body, { headers });
}

async function readSnapshotObject(request, env, channel, id, file) {
  const key = `repository-snapshots/${channel}/${id}/${file.path}`;
  const object = request.method === "HEAD" ? await env.RELEASES.head(key) : await env.RELEASES.get(key);
  return object?.size === file.size && checksumHex(object.checksums?.sha256) === file.sha256 ? object : null;
}

async function readRecord(bucket, key) {
  const object = await bucket.get(key);
  if (!object) return null;
  return { record: await object.json(), etag: object.etag };
}

async function readBoundedJson(request, maxBytes) {
  const declaredHeader = request.headers.get("content-length");
  if (declaredHeader !== null) {
    const declared = Number(declaredHeader);
    if (!Number.isSafeInteger(declared) || declared < 0) throw requestError("invalid content-length", 400);
    if (declared > maxBytes) throw requestError("request body exceeds the allowed size", 413);
  }
  if (!request.body) throw requestError("JSON request body is required", 400);
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw requestError("request body exceeds the allowed size", 413);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try { return JSON.parse(new TextDecoder().decode(bytes)); }
  catch { throw requestError("request body must be valid JSON", 400); }
}

function constantTimeEqual(left, right) {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return difference === 0;
}

async function verifyGithubSignature(secret, rawBody, signature) {
  if (typeof secret !== "string" || !secret || typeof signature !== "string" || !/^sha256=[a-f0-9]{64}$/.test(signature)) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, rawBody));
  const expected = `sha256=${[...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("")}`;
  return constantTimeEqual(expected, signature);
}

async function acceptSponsorWebhook(request, env, context) {
  if (!env.SPONSOR_WEBHOOK_SECRET) return json({ error: "sponsor webhook is not configured" }, 503);
  if (request.headers.get("x-github-event") !== "sponsorship") return json({ error: "unsupported webhook event" }, 400);
  const delivery = request.headers.get("x-github-delivery");
  if (!delivery || !/^[0-9a-f-]{16,80}$/i.test(delivery)) return json({ error: "invalid delivery id" }, 400);
  let bytes;
  try {
    const declaredHeader = request.headers.get("content-length");
    if (declaredHeader !== null && (!Number.isSafeInteger(Number(declaredHeader)) || Number(declaredHeader) < 0 || Number(declaredHeader) > MAX_SPONSOR_WEBHOOK_BYTES)) {
      throw requestError("invalid or oversized webhook content-length", Number(declaredHeader) > MAX_SPONSOR_WEBHOOK_BYTES ? 413 : 400);
    }
    if (!request.body) throw requestError("webhook body is required", 400);
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_SPONSOR_WEBHOOK_BYTES) {
          await reader.cancel();
          throw requestError("webhook body exceeds the allowed size", 413);
        }
        chunks.push(value);
      }
    } finally { reader.releaseLock(); }
    bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    if (!await verifyGithubSignature(env.SPONSOR_WEBHOOK_SECRET, bytes, request.headers.get("x-hub-signature-256"))) {
      return json({ error: "invalid webhook signature" }, 401);
    }
    let payload;
    try { payload = JSON.parse(new TextDecoder().decode(bytes)); }
    catch { throw requestError("webhook body must be valid JSON", 400); }
    const supportedActions = new Set(["created", "cancelled", "pending_cancellation", "tier_changed"]);
    if (!supportedActions.has(payload.action) || !Number.isSafeInteger(payload.sponsorship?.sponsor?.id)) {
      return json({ error: "unsupported or incomplete sponsorship event" }, 422);
    }
    const receivedAt = new Date().toISOString();
    // GitHub emits `cancelled` after a recurring sponsorship's final billing
    // cycle ends. Persist a deny marker before acknowledging the event so a
    // cached sponsor snapshot cannot keep early binary access alive if the
    // follow-up GraphQL reconciliation fails.
    if (payload.action === "cancelled") {
      try {
        await recordSponsorRevocation(env.RELEASES, payload.sponsorship.sponsor.id, delivery, receivedAt);
      } catch {
        return json({ error: "sponsor access revocation could not be persisted; retry delivery" }, 503);
      }
    }
    const key = `sponsor-deliveries/${delivery}.json`;
    const result = await env.RELEASES.put(key, JSON.stringify({
      delivery_id: delivery,
      action: payload.action,
      sponsor_id: payload.sponsorship.sponsor.id,
      received_at: receivedAt,
      effect: payload.action === "cancelled" ? "early-access-revoked" : "reconciliation-required",
    }), { onlyIf: { etagDoesNotMatch: "*" }, httpMetadata: { contentType: "application/json" } });
    if (!result) return json({ accepted: true, duplicate: true, reconciliation_required: true, access_revoked: payload.action === "cancelled" }, 200);
    if (context?.waitUntil) {
      context.waitUntil(reconcileSponsors(env).catch((error) => {
        console.error("immediate sponsor reconciliation failed", String(error?.message || error));
      }));
    }
    return json({ accepted: true, reconciliation_required: true, access_revoked: payload.action === "cancelled" }, 202);
  } catch (error) {
    return json({ error: String(error.message || error) }, error.status || 400);
  }
}

async function recordSponsorRevocation(bucket, githubUserId, deliveryId, revokedAt) {
  const key = `sponsor-revocations/${githubUserId}.json`;
  for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
    const previous = await bucket.get(key);
    if (previous) {
      const current = await previous.json();
      if (current.delivery_id === deliveryId || Date.parse(current.revoked_at) >= Date.parse(revokedAt)) return current;
    }
    const record = {
      github_user_id: githubUserId,
      delivery_id: deliveryId,
      revoked_at: revokedAt,
      reason: "github-sponsorship-cancelled",
    };
    const options = {
      onlyIf: previous ? { etagMatches: previous.etag } : { etagDoesNotMatch: "*" },
      httpMetadata: { contentType: "application/json", cacheControl: "no-store" },
    };
    const saved = await bucket.put(key, JSON.stringify(record), options);
    if (saved) return record;
  }
  throw new Error("sponsor access revocation changed concurrently; retry webhook delivery");
}

async function hasActiveSponsorship(bucket, snapshot, githubUserId) {
  if (!snapshot || !snapshot.sponsors.some((sponsor) => sponsor.github_user_id === githubUserId)) return false;
  const revocation = await readRecord(bucket, `sponsor-revocations/${githubUserId}.json`);
  if (!revocation) return true;
  const snapshotAt = Date.parse(snapshot.reconciled_at);
  const revokedAt = Date.parse(revocation.record.revoked_at);
  // Fail closed on malformed markers. A later authoritative active-only
  // snapshot may re-enable a sponsor who starts a new sponsorship.
  return Number.isFinite(snapshotAt) && Number.isFinite(revokedAt) && snapshotAt > revokedAt;
}

function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function derLength(length) {
  if (length < 0x80) return Uint8Array.of(length);
  const bytes = [];
  for (let value = length; value > 0; value = Math.floor(value / 256)) bytes.unshift(value & 0xff);
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

function der(tag, value) {
  const length = derLength(value.length);
  const result = new Uint8Array(1 + length.length + value.length);
  result[0] = tag;
  result.set(length, 1);
  result.set(value, 1 + length.length);
  return result;
}

function rsaPkcs1ToPkcs8(pkcs1) {
  const algorithm = Uint8Array.of(0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00);
  const version = Uint8Array.of(0x02, 0x01, 0x00);
  const privateKey = der(0x04, pkcs1);
  const contents = new Uint8Array(version.length + algorithm.length + privateKey.length);
  contents.set(version);
  contents.set(algorithm, version.length);
  contents.set(privateKey, version.length + algorithm.length);
  return der(0x30, contents);
}

async function createGitHubAppInstallationToken(env) {
  const appId = env.SPONSOR_GITHUB_APP_ID;
  const installationId = env.SPONSOR_GITHUB_INSTALLATION_ID;
  const privateKeyPem = env.SPONSOR_GITHUB_PRIVATE_KEY;
  if (!/^\d+$/.test(appId || "") || !/^\d+$/.test(installationId || "") || !privateKeyPem) {
    throw new Error("GitHub Sponsors reconciliation credentials are not configured");
  }
  const pemMatch = privateKeyPem.match(/-----BEGIN (RSA )?PRIVATE KEY-----([\s\S]+?)-----END (RSA )?PRIVATE KEY-----/);
  if (!pemMatch) throw new Error("GitHub App private key is invalid");
  const keyBytes = Uint8Array.from(atob(pemMatch[2].replace(/\s/g, "")), (char) => char.charCodeAt(0));
  const pkcs8 = pemMatch[1] ? rsaPkcs1ToPkcs8(keyBytes) : keyBytes;
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const issuedAt = Math.floor(Date.now() / 1000) - 60;
  const header = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const payload = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ iat: issuedAt, exp: issuedAt + 600, iss: appId })));
  const unsignedToken = `${header}.${payload}`;
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsignedToken));
  const appJwt = `${unsignedToken}.${base64UrlEncode(new Uint8Array(signature))}`;
  const response = await fetch(`https://api.github.com/app/installations/${installationId}/access_tokens`, {
    method: "POST",
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${appJwt}`,
      "content-type": "application/json",
      "user-agent": "getpatched-release-gateway",
      "x-github-api-version": "2022-11-28",
    },
    body: "{}",
  });
  if (!response.ok) {
    let message = "";
    try { message = String((await response.json()).message || "").toLowerCase(); } catch { /* response may not be JSON */ }
    const reason = message.includes("secondary rate limit") ? "secondary rate limit"
      : message.includes("rate limit") ? "rate limit"
      : message.includes("bad credentials") ? "bad credentials"
      : message.includes("suspend") ? "installation suspended"
      : message.includes("resource not accessible") ? "resource not accessible"
      : "unrecognized GitHub response";
    throw new Error(`GitHub App installation token request returned ${response.status}: ${reason}`);
  }
  const result = await response.json();
  if (typeof result.token !== "string" || !result.token) throw new Error("GitHub App installation token response is incomplete");
  return result.token;
}

async function fetchSponsorSnapshot(env, now) {
  const hasAppCredentials = Boolean(env.SPONSOR_GITHUB_APP_ID || env.SPONSOR_GITHUB_INSTALLATION_ID || env.SPONSOR_GITHUB_PRIVATE_KEY);
  const sponsorToken = hasAppCredentials
    ? await createGitHubAppInstallationToken(env)
    : env.SPONSOR_GRAPHQL_TOKEN;
  if (!sponsorToken) throw new Error("GitHub Sponsors reconciliation credentials are not configured");
  let after = null;
  const sponsors = new Map();
  let pages = 0;
  do {
    if (++pages > 100) throw new Error("GitHub Sponsors pagination limit exceeded");
    const response = await fetch("https://api.github.com/graphql", {
      method: "POST",
      headers: {
        accept: "application/json",
        authorization: `Bearer ${sponsorToken}`,
        "content-type": "application/json",
        "user-agent": "getpatched-release-gateway",
      },
      body: JSON.stringify({
        query: `query GetPatchedSponsorReconciliation($after: String) {
          organization(login: "getpatched") {
            login
            hasSponsorsListing
            sponsorshipsAsMaintainer(activeOnly: true, includePrivate: true, first: 100, after: $after) {
              nodes {
                isActive
                isOneTimePayment
                sponsorEntity {
                  __typename
                  ... on User { databaseId login }
                  ... on Organization { databaseId login }
                }
              }
              pageInfo { hasNextPage endCursor }
            }
          }
        }`,
        variables: { after },
      }),
    });
    if (!response.ok) throw new Error(`GitHub Sponsors GraphQL returned ${response.status}`);
    const result = await response.json();
    if (result.errors?.length) throw new Error("GitHub Sponsors GraphQL query failed");
    const organization = result.data?.organization;
    if (organization?.login?.toLowerCase() !== "getpatched" || organization.hasSponsorsListing !== true) {
      throw new Error("getpatched GitHub Sponsors listing is unavailable");
    }
    const connection = organization.sponsorshipsAsMaintainer;
    if (!connection || !Array.isArray(connection.nodes) || !connection.pageInfo) throw new Error("GitHub Sponsors response is incomplete");
    for (const sponsorship of connection.nodes) {
      const sponsor = sponsorship?.sponsorEntity;
      // Organization sponsors do not grant access to every member. Device entitlements
      // are mapped only to the individual user's immutable GitHub database ID.
      if (sponsorship.isActive === true && sponsor?.__typename === "User" && Number.isSafeInteger(sponsor.databaseId)) {
        const current = sponsors.get(sponsor.databaseId);
        sponsors.set(sponsor.databaseId, {
          github_user_id: sponsor.databaseId,
          github_login: sponsor.login,
          has_one_time_sponsorship: current?.has_one_time_sponsorship === true || sponsorship.isOneTimePayment === true,
        });
      }
    }
    after = connection.pageInfo.hasNextPage ? connection.pageInfo.endCursor : null;
    if (connection.pageInfo.hasNextPage && (typeof after !== "string" || !after)) throw new Error("GitHub Sponsors pagination cursor is missing");
  } while (after);
  return {
    organization: "getpatched",
    sponsors: [...sponsors.values()].sort((a, b) => a.github_user_id - b.github_user_id),
    reconciled_at: now.toISOString(),
    valid_until: new Date(now.getTime() + SPONSOR_SNAPSHOT_MAX_AGE_MS).toISOString(),
    authority: "github-sponsors-graphql-active-only",
    tier_policy: "any-active-individual-github-sponsorship-tier",
  };
}

async function saveSponsorSnapshot(bucket, snapshot) {
  const key = SPONSOR_ENTITLEMENTS_KEY;
  for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
    const previous = await bucket.get(key);
    if (previous) {
      const current = await previous.json();
      if (Date.parse(current.reconciled_at) >= Date.parse(snapshot.reconciled_at)) return current;
    }
    const options = {
      onlyIf: previous ? { etagMatches: previous.etag } : { etagDoesNotMatch: "*" },
      httpMetadata: { contentType: "application/json", cacheControl: "no-store" },
    };
    const saved = await bucket.put(key, JSON.stringify(snapshot), options);
    if (saved) return snapshot;
  }
  throw new Error("sponsor snapshot changed concurrently; retry reconciliation");
}

async function markSponsorEventsReconciled(bucket, snapshot) {
  let cursor;
  const failures = [];
  const active = new Set(snapshot.sponsors.map((sponsor) => sponsor.github_user_id));
  do {
    const page = await bucket.list({ prefix: "sponsor-deliveries/", cursor, limit: 1000 });
    for (const item of page.objects) {
      try {
        const loaded = await readRecord(bucket, item.key);
        if (!loaded || loaded.record.reconciled_at) continue;
        const updated = {
          ...loaded.record,
          reconciled_at: snapshot.reconciled_at,
          sponsor_active: active.has(loaded.record.sponsor_id),
          entitlement_source: "authoritative-snapshot",
        };
        const saved = await bucket.put(item.key, JSON.stringify(updated), {
          onlyIf: { etagMatches: loaded.etag },
          httpMetadata: { contentType: "application/json" },
        });
        if (!saved) failures.push(item.key);
      } catch { failures.push(item.key); }
    }
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  return failures;
}

async function reconcileSponsors(env, now = new Date()) {
  const snapshot = await fetchSponsorSnapshot(env, now);
  const saved = await saveSponsorSnapshot(env.RELEASES, snapshot);
  const eventFailures = await markSponsorEventsReconciled(env.RELEASES, saved);
  if (eventFailures.length) throw new Error(`sponsor snapshot saved but ${eventFailures.length} webhook events still need reconciliation`);
  return saved;
}

async function readFreshSponsorSnapshot(bucket, now = new Date()) {
  const loaded = await readRecord(bucket, SPONSOR_ENTITLEMENTS_KEY);
  if (!loaded) return null;
  const snapshot = loaded.record;
  if (snapshot.organization !== "getpatched" || snapshot.authority !== "github-sponsors-graphql-active-only" ||
      !Number.isFinite(Date.parse(snapshot.valid_until)) || now.getTime() >= Date.parse(snapshot.valid_until)) return null;
  return snapshot;
}

function randomToken(bytes = 32) {
  const value = crypto.getRandomValues(new Uint8Array(bytes));
  return [...value].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function cookieValue(request, name) {
  const cookies = request.headers.get("cookie") || "";
  for (const part of cookies.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      try { return decodeURIComponent(part.slice(separator + 1).trim()); } catch { return null; }
    }
  }
  return null;
}

function setCookie(name, value, path, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=${path}; Max-Age=${maxAge}; Secure; HttpOnly; SameSite=Lax`;
}

function clearCookie(name, path) {
  return `${name}=; Path=${path}; Max-Age=0; Secure; HttpOnly; SameSite=Lax`;
}

function assertSameOrigin(request, env) {
  const expected = env.PUBLIC_ORIGIN || new URL(request.url).origin;
  if (request.headers.get("origin") !== expected) throw requestError("request origin is not allowed", 403);
}

async function beginGithubLogin(request, env) {
  if (!env.GITHUB_OAUTH_CLIENT_ID || !env.PUBLIC_ORIGIN) return json({ error: "GitHub sign-in is not configured" }, 503);
  const state = randomToken();
  const codeVerifier = randomToken(48);
  const challengeDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier)));
  const codeChallenge = btoa(String.fromCharCode(...challengeDigest)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  const stateHash = await sha256Hex(new TextEncoder().encode(state));
  await env.RELEASES.put(`oauth-states/${stateHash}.json`, JSON.stringify({
    created_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
    code_verifier: codeVerifier,
  }), { onlyIf: { etagDoesNotMatch: "*" }, httpMetadata: { contentType: "application/json" } });
  const redirect = new URL("https://github.com/login/oauth/authorize");
  redirect.searchParams.set("client_id", env.GITHUB_OAUTH_CLIENT_ID);
  redirect.searchParams.set("redirect_uri", `${env.PUBLIC_ORIGIN}/auth/github/callback`);
  redirect.searchParams.set("scope", "read:user");
  redirect.searchParams.set("state", state);
  redirect.searchParams.set("code_challenge", codeChallenge);
  redirect.searchParams.set("code_challenge_method", "S256");
  return new Response(null, {
    status: 302,
    headers: { location: redirect.toString(), "cache-control": "no-store", "set-cookie": setCookie("getpatched_oauth_state", state, "/auth/github/callback", 600) },
  });
}

async function consumeOauthState(request, env, returnedState) {
  const cookieState = cookieValue(request, "getpatched_oauth_state") || cookieValue(request, "aptto_oauth_state");
  if (!cookieState || !returnedState || !constantTimeEqual(cookieState, returnedState)) return false;
  const key = `oauth-states/${await sha256Hex(new TextEncoder().encode(returnedState))}.json`;
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded || loaded.record.consumed_at || Date.now() > Date.parse(loaded.record.expires_at)) return null;
  const saved = await env.RELEASES.put(key, JSON.stringify({ ...loaded.record, code_verifier: null, consumed_at: new Date().toISOString() }), {
    onlyIf: { etagMatches: loaded.etag }, httpMetadata: { contentType: "application/json" },
  });
  return saved ? loaded.record : null;
}

async function githubLoginCallback(request, env) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  const oauthState = code ? await consumeOauthState(request, env, state) : null;
  if (!oauthState?.code_verifier) return json({ error: "invalid or expired sign-in state" }, 400);
  if (!env.GITHUB_OAUTH_CLIENT_ID || !env.GITHUB_OAUTH_CLIENT_SECRET || !env.PUBLIC_ORIGIN) return json({ error: "GitHub sign-in is not configured" }, 503);
  const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { accept: "application/json", "content-type": "application/json" },
    body: JSON.stringify({
      client_id: env.GITHUB_OAUTH_CLIENT_ID,
      client_secret: env.GITHUB_OAUTH_CLIENT_SECRET,
      code,
      redirect_uri: `${env.PUBLIC_ORIGIN}/auth/github/callback`,
      code_verifier: oauthState.code_verifier,
    }),
  });
  if (!tokenResponse.ok) return json({ error: "GitHub sign-in token exchange failed" }, 502);
  const tokenResult = await tokenResponse.json();
  const scopes = new Set(String(tokenResult.scope || "").split(/[ ,]+/).filter(Boolean));
  if (tokenResult.error || !tokenResult.access_token || !scopes.has("read:user")) return json({ error: "GitHub sign-in did not grant user identity permission" }, 403);
  const userResponse = await fetch("https://api.github.com/user", {
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${tokenResult.access_token}`,
      "user-agent": "GetPatched",
      "x-github-api-version": "2022-11-28",
    },
  });
  if (!userResponse.ok) {
    console.error("GitHub identity lookup failed", userResponse.status, userResponse.headers.get("x-github-request-id"));
    return json({ error: "GitHub identity lookup failed" }, 502);
  }
  const user = await userResponse.json();
  if (!Number.isSafeInteger(user.id) || typeof user.login !== "string") return json({ error: "GitHub identity response is incomplete" }, 502);
  const session = randomToken();
  const sessionHash = await sha256Hex(new TextEncoder().encode(session));
  const now = new Date();
  await env.RELEASES.put(`apt-sessions/${sessionHash}.json`, JSON.stringify({
    github_user_id: user.id,
    github_login: user.login,
    created_at: now.toISOString(),
    expires_at: new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000).toISOString(),
  }), { onlyIf: { etagDoesNotMatch: "*" }, httpMetadata: { contentType: "application/json" } });
  return new Response(null, {
    status: 302,
    headers: (() => {
      const headers = new Headers({ location: `${env.PUBLIC_ORIGIN}/account`, "cache-control": "no-store" });
      headers.append("set-cookie", clearCookie("getpatched_oauth_state", "/auth/github/callback"));
      headers.append("set-cookie", clearCookie("aptto_oauth_state", "/auth/github/callback"));
      headers.append("set-cookie", setCookie("getpatched_session", session, "/", 7 * 24 * 60 * 60));
      return headers;
    })(),
  });
}

async function sessionUser(request, env) {
  const session = cookieValue(request, "getpatched_session") || cookieValue(request, "aptto_session");
  if (!session) return null;
  const key = `apt-sessions/${await sha256Hex(new TextEncoder().encode(session))}.json`;
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded || loaded.record.revoked_at || Date.now() > Date.parse(loaded.record.expires_at)) return null;
  return loaded.record;
}

async function accountStatus(request, env) {
  if (!env.GITHUB_OAUTH_CLIENT_ID || !env.GITHUB_OAUTH_CLIENT_SECRET || !env.PUBLIC_ORIGIN) {
    return json({ error: "GitHub sign-in is not configured" }, 503);
  }
  const user = await sessionUser(request, env);
  if (!user) return json({ error: "sign-in required" }, 401);
  const snapshot = await readFreshSponsorSnapshot(env.RELEASES);
  const eligible = await hasActiveSponsorship(env.RELEASES, snapshot, user.github_user_id);
  return json({
    github_login: user.github_login,
    sponsorship: snapshot ? (eligible ? "eligible" : "not-eligible") : "unavailable",
    snapshot_valid_until: snapshot?.valid_until || null,
  });
}

async function logout(request, env) {
  assertSameOrigin(request, env);
  const session = cookieValue(request, "getpatched_session") || cookieValue(request, "aptto_session");
  if (session) {
    const key = `apt-sessions/${await sha256Hex(new TextEncoder().encode(session))}.json`;
    const loaded = await readRecord(env.RELEASES, key);
    if (loaded && !loaded.record.revoked_at) {
      const saved = await env.RELEASES.put(key, JSON.stringify({ ...loaded.record, revoked_at: new Date().toISOString() }), {
        onlyIf: { etagMatches: loaded.etag }, httpMetadata: { contentType: "application/json" },
      });
      if (!saved) return json({ error: "session changed concurrently; retry logout" }, 409);
    }
  }
  const headers = new Headers({ "cache-control": "no-store" });
  headers.append("set-cookie", clearCookie("getpatched_session", "/"));
  headers.append("set-cookie", clearCookie("aptto_session", "/"));
  return new Response(null, { status: 204, headers });
}

async function issueDeviceToken(request, env) {
  assertSameOrigin(request, env);
  const user = await sessionUser(request, env);
  if (!user) return json({ error: "sign-in required" }, 401);
  const snapshot = await readFreshSponsorSnapshot(env.RELEASES);
  if (!snapshot) return json({ error: "sponsor status is temporarily unavailable" }, 503);
  if (!await hasActiveSponsorship(env.RELEASES, snapshot, user.github_user_id)) return json({ error: "active GitHub sponsorship at any tier required" }, 403);
  let body;
  try { body = await readBoundedJson(request, 4096); }
  catch (error) { return json({ error: String(error.message || error) }, error.status || 400); }
  const channel = channelEnabled(env);
  if (!channel && (body?.earlyBinaryLicenseId !== "LicenseRef-GetPatched-Early-Binary-1.2" || "channelTermsSha256" in body)) {
    return json({ error: "accept the early-binary terms before creating a device credential" }, 400);
  }
  if (channel && (body?.channelTermsSha256 !== CHANNEL_ACCESS.termsSha256 || "earlyBinaryLicenseId" in body)) {
    return json({ error: "accept the current sponsor channel terms before creating a device credential" }, 400);
  }
  const optIn = "nextChannelTermsSha256" in body;
  if (optIn && (!transitionOffered(env) || body.nextChannelTermsSha256 !== CHANNEL_ACCESS.termsSha256)) {
    return json({ error: "channel transition terms changed, refresh your account" }, 409);
  }
  const label = typeof body.label === "string" ? body.label.trim() : "APT device";
  if (!label || label.length > 80) return json({ error: "device label must be 1 to 80 characters" }, 400);
  const token = `getpatched_${randomToken()}`;
  const tokenHash = await sha256Hex(new TextEncoder().encode(token));
  const now = new Date();
  const record = {
    github_user_id: user.github_user_id,
    created_at: now.toISOString(),
    expires_at: new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000).toISOString(),
    device_label: label,
    ...(channel ? {
      channel_terms_sha256: body.channelTermsSha256,
      channel_terms_accepted_at: now.toISOString(),
    } : {
      early_binary_license_id: body.earlyBinaryLicenseId,
      early_binary_terms_accepted_at: now.toISOString(),
      ...(optIn ? {
        next_channel_terms_sha256: body.nextChannelTermsSha256,
        next_channel_terms_accepted_at: now.toISOString(),
      } : {}),
    }),
  };
  const saved = await env.RELEASES.put(`apt-device-tokens/${tokenHash}.json`, JSON.stringify(record), {
    onlyIf: { etagDoesNotMatch: "*" }, httpMetadata: { contentType: "application/json" },
  });
  if (!saved) return json({ error: "could not issue a unique device token; retry" }, 503);
  return json({ token, label, expires_at: record.expires_at }, 201);
}

async function listDeviceTokens(request, env) {
  const user = await sessionUser(request, env);
  if (!user) return json({ error: "sign-in required" }, 401);
  const tokens = [];
  let cursor;
  do {
    const page = await env.RELEASES.list({ prefix: "apt-device-tokens/", cursor, limit: 1000 });
    for (const item of page.objects) {
      const loaded = await readRecord(env.RELEASES, item.key);
      if (loaded?.record.github_user_id === user.github_user_id) {
        tokens.push({
          id: item.key.slice("apt-device-tokens/".length, -5),
          label: loaded.record.device_label,
          created_at: loaded.record.created_at,
          expires_at: loaded.record.expires_at,
          revoked_at: loaded.record.revoked_at || null,
          replacement_required: !acceptedDeviceTerms(env, loaded.record, Date.now()),
        });
      }
    }
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  return json({
    channel_terms_sha256: channelEnabled(env) ? CHANNEL_ACCESS.termsSha256 : null,
    next_channel_terms_sha256: transitionOffered(env) ? CHANNEL_ACCESS.termsSha256 : null,
    devices: tokens.sort((a, b) => a.created_at.localeCompare(b.created_at)),
  });
}

async function revokeDeviceToken(request, env, tokenId) {
  assertSameOrigin(request, env);
  const user = await sessionUser(request, env);
  if (!user) return json({ error: "sign-in required" }, 401);
  if (!/^[a-f0-9]{64}$/.test(tokenId)) return json({ error: "invalid device token id" }, 400);
  const key = `apt-device-tokens/${tokenId}.json`;
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded || loaded.record.github_user_id !== user.github_user_id) return json({ error: "device token not found" }, 404);
  if (loaded.record.revoked_at) return json({ revoked: true, already_revoked: true });
  const saved = await env.RELEASES.put(key, JSON.stringify({ ...loaded.record, revoked_at: new Date().toISOString() }), {
    onlyIf: { etagMatches: loaded.etag }, httpMetadata: { contentType: "application/json" },
  });
  if (!saved) return json({ error: "device token changed concurrently; retry" }, 409);
  return json({ revoked: true });
}

function acceptedDeviceTerms(env, record, now) {
  if (!channelEnabled(env)) return !("channel_terms_sha256" in record);
  const transition = !("channel_terms_sha256" in record) &&
    record.early_binary_license_id === "LicenseRef-GetPatched-Early-Binary-1.2" &&
    Date.parse(record.early_binary_terms_accepted_at) <= now;
  const digest = transition ? record.next_channel_terms_sha256 : record.channel_terms_sha256;
  const accepted = transition ? record.next_channel_terms_accepted_at : record.channel_terms_accepted_at;
  return digest === CHANNEL_ACCESS.termsSha256 && typeof accepted === "string" && Date.parse(accepted) <= now;
}

async function deviceTokenUser(request, env, now = new Date()) {
  const header = request.headers.get("authorization") || "";
  const match = header.match(/^Basic ([A-Za-z0-9+/]+=*)$/);
  if (!match) return null;
  let credentials;
  try { credentials = atob(match[1]); } catch { return null; }
  const separator = credentials.indexOf(":");
  if (separator < 0 || credentials.slice(0, separator) !== "apt") return null;
  const token = credentials.slice(separator + 1);
  if (!/^(?:getpatched|aptto)_[a-f0-9]{64}$/.test(token)) return null;
  const tokenHash = await sha256Hex(new TextEncoder().encode(token));
  const loaded = await readRecord(env.RELEASES, `apt-device-tokens/${tokenHash}.json`);
  if (!loaded || loaded.record.revoked_at || !Number.isSafeInteger(loaded.record.github_user_id) || !(Date.parse(loaded.record.expires_at) > now.getTime()) ||
      !acceptedDeviceTerms(env, loaded.record, now.getTime())) return null;
  const snapshot = await readFreshSponsorSnapshot(env.RELEASES, now);
  if (!await hasActiveSponsorship(env.RELEASES, snapshot, loaded.record.github_user_id)) return null;
  return loaded.record;
}

function parseByteRange(value, total) {
  if (typeof value !== "string" || !value.startsWith("bytes=") || value.includes(",")) return null;
  const match = value.slice(6).match(/^(\d*)-(\d*)$/);
  if (!match || (!match[1] && !match[2])) return null;
  const startText = match[1];
  const endText = match[2];
  if (!startText) {
    const suffix = Number(endText);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return null;
    if (total <= 0) return { unsatisfiable: true };
    const length = Math.min(suffix, total);
    return { offset: total - length, length, end: total - 1 };
  }
  const offset = Number(startText);
  if (!Number.isSafeInteger(offset) || offset < 0 || offset >= total) return { unsatisfiable: true };
  const requestedEnd = endText ? Number(endText) : total - 1;
  if (!Number.isSafeInteger(requestedEnd) || requestedEnd < offset) return { unsatisfiable: true };
  const end = Math.min(requestedEnd, total - 1);
  return { offset, length: end - offset + 1, end };
}

function ifRangeMatches(value, object, etag) {
  if (!value) return true;
  if (value.startsWith('"')) return value === etag;
  if (value.startsWith("W/")) return false;
  const requestedDate = Date.parse(value);
  const uploadedDate = object.uploaded instanceof Date ? object.uploaded.getTime() : NaN;
  return Number.isFinite(requestedDate) && Number.isFinite(uploadedDate) && uploadedDate <= requestedDate;
}

function redirectPublicReleaseAsset(record, tag, asset) {
  // Publication has already validated the immutable release and stored its manifest.
  // The download route must remain available when the GitHub API quota is exhausted.
  const encodedTag = tag.split("/").map(encodeURIComponent).join("/");
  const location = `https://github.com/${record.repository}/releases/download/${encodedTag}/${encodeURIComponent(asset.name)}`;
  return new Response(null, { status: 302, headers: {
    location, "cache-control": "public, max-age=300", "referrer-policy": "no-referrer",
  } });
}

async function serveEarlyAsset(request, env, id, name, now = new Date(), channel = "early") {
  if (!/^[A-Za-z0-9][A-Za-z0-9._+~-]*$/.test(name)) return json({ error: "invalid asset name" }, 400);
  let key;
  try { key = stateKey(id); } catch { return json({ error: "invalid release id" }, 400); }
  const loaded = await readRecord(env.RELEASES, key);
  const release = loaded?.record;
  if (!release) {
    return json({ error: "sponsor release is unavailable" }, 404);
  }
  if (channel === "public" && release.state !== "public") {
    return json({ error: "package is not publicly available" }, 404);
  }
  const asset = canonicalAssets(release.required_assets).find((candidate) => candidate.name === name);
  if (!asset) return json({ error: "release asset not found" }, 404);
  if (release.state === "public") {
    if (!Number.isSafeInteger(release.public_release_id)) return json({ error: "public release mapping is missing" }, 502);
    assertRelease(release);
    return redirectPublicReleaseAsset(release, release.tag, asset);
  }
  if (release.state !== "sponsor-period" || release.sponsor_delay_hours !== 168 || release.sponsor_publication_complete !== true ||
      !Number.isFinite(Date.parse(release.public_after))) {
    return json({ error: "sponsor release is unavailable" }, 404);
  }
  const user = await deviceTokenUser(request, env, now);
  if (!user) return new Response("sponsor authentication required", {
    status: 401,
    headers: { "www-authenticate": 'Basic realm="getpatched.dev early repository"', "cache-control": "private, no-store", vary: "Authorization" },
  });
  // Snapshot assembly may require a pending record. Do not serve its
  // binaries until the verified sponsor clock and accepted terms agree.
  if (release.channel_terms_sha256 !== (channelEnabled(env) ? CHANNEL_ACCESS.termsSha256 : undefined) ||
      !validChannelClock(release)) {
    return json({ error: "sponsor release is unavailable" }, 404);
  }
  const metadata = await env.RELEASES.head(asset.r2_key);
  if (!metadata || !Number.isSafeInteger(metadata.size) || metadata.size <= 0 || checksumHex(metadata.checksums?.sha256) !== asset.sha256) {
    return json({ error: "release asset failed integrity verification" }, 502);
  }
  const etag = metadata.httpEtag || `"sha256-${asset.sha256}"`;
  const range = ifRangeMatches(request.headers.get("if-range"), metadata, etag)
    ? parseByteRange(request.headers.get("range"), metadata.size)
    : null;
  if (range?.unsatisfiable) {
    return new Response(null, { status: 416, headers: {
      "content-range": `bytes */${metadata.size}`, "cache-control": "private, no-store", vary: "Authorization",
    } });
  }
  const object = request.method === "HEAD"
    ? metadata
    : await env.RELEASES.get(asset.r2_key, range ? { range: { offset: range.offset, length: range.length } } : undefined);
  if (!object || !Number.isSafeInteger(object.size) || checksumHex(object.checksums?.sha256) !== asset.sha256) {
    return json({ error: "release asset failed integrity verification" }, 502);
  }
  const headers = new Headers({
    "content-type": object.httpMetadata?.contentType || "application/octet-stream",
    "content-length": String(range ? range.length : metadata.size),
    "content-disposition": `attachment; filename="${name}"`,
    "cache-control": "private, no-store",
    vary: "Authorization",
    "x-content-type-options": "nosniff",
    etag,
    "accept-ranges": "bytes",
  });
  if (range) headers.set("content-range", `bytes ${range.offset}-${range.end}/${metadata.size}`);
  return new Response(request.method === "HEAD" ? null : object.body, { status: range ? 206 : 200, headers });
}

function servePublicSourceAsset(record, asset) {
  if (!Number.isSafeInteger(record.source_release_id)) return json({ error: "public source release is unavailable" }, 404);
  const tag = sourceReleaseTag(record);
  if (record.source_release_tag !== undefined && record.source_release_tag !== tag) {
    return json({ error: "public source release mapping is invalid" }, 502);
  }
  return redirectPublicReleaseAsset(record, tag, asset);
}

async function servePoolAsset(request, env, path, channel) {
  const parts = path.split("/");
  if (parts.length !== 5 || parts[0] !== "pool" || parts[1] !== "main" ||
      parts.some((part) => !/^[A-Za-z0-9][A-Za-z0-9._+~-]*$/.test(part))) {
    return json({ error: "invalid repository pool path" }, 400);
  }
  const name = parts[4];
  let cursor;
  const matches = [];
  do {
    const page = await env.RELEASES.list({ prefix: STATE_PREFIX, cursor, limit: 1000 });
    for (const item of page.objects) {
      const loaded = await readRecord(env.RELEASES, item.key);
      const record = loaded?.record;
      if (!record || record.repository !== "getpatched/packaging-" + parts[3]) continue;
      assertRelease(record);
      const source = packageName(record.repository);
      if (path !== `pool/main/${source[0]}/${source}/${name}`) continue;
      const binary = canonicalAssets(record.required_assets).find((asset) => asset.name === name);
      const sourceAssets = record.source_assets?.length ? canonicalAssets(record.source_assets) : [];
      const sourceAsset = sourceAssets.find((asset) => asset.name === name);
      if (binary) matches.push({ record, id: record.id, asset: binary, name, kind: "binary" });
      if (sourceAsset) matches.push({ record, asset: sourceAsset, kind: "source" });
    }
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  if (matches.length === 0) return json({ error: "repository asset not found" }, 404);
  const match = matches[0];
  if (matches.some((candidate) => candidate.kind !== match.kind || candidate.asset.sha256 !== match.asset.sha256)) {
    return json({ error: "repository asset mapping is ambiguous" }, 409);
  }
  if (match.kind === "source") {
    // A prepared release can share an original tarball with an existing public source release.
    const published = matches.find(({ record }) => Number.isSafeInteger(record.source_release_id) &&
      (record.source_release_tag === undefined || record.source_release_tag === sourceReleaseTag(record)));
    const selected = published || match;
    return servePublicSourceAsset(selected.record, selected.asset);
  }
  return serveEarlyAsset(request, env, match.id, match.name, new Date(), channel);
}

async function startSponsorPublication(env, key, id, clock = () => new Date()) {
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded) throw requestError("release not found", 404);
  const record = loaded.record;
  if (record.channel_terms_sha256 !== (channelEnabled(env) ? CHANNEL_ACCESS.termsSha256 : undefined)) {
    throw requestError("sponsor publication requires the release's original download terms", 409);
  }
  if (record.sponsor_delay_hours !== 168 || record.release_checks_passed !== true) {
    throw requestError("release is not eligible for sponsor publication", 409);
  }
  if (record.state === "sponsor-period" && record.sponsor_publication_complete === true && !record.sponsor_clock_pending) {
    return { record, status: 200 };
  }
  const target = targetFromRelease(record);
  let pending = record;
  if (record.state === "prepared") {
    if (!Number.isSafeInteger(record.source_release_id)) throw requestError("release and public source must be prepared", 409);
    for (const asset of canonicalAssets(record.required_assets)) {
      const stored = await env.RELEASES.head(asset.r2_key);
      if (!stored || !Number.isSafeInteger(stored.size) || stored.size <= 0 || checksumHex(stored.checksums?.sha256) !== asset.sha256 ||
          stored.customMetadata?.releaseId !== id || stored.customMetadata?.assetName !== asset.name) {
        throw requestError(`private sponsor publication is incomplete or failed integrity check: ${asset.name}`, 409);
      }
    }
    pending = await updateSnapshotInventory(env, target, ["early"], key, "sponsor-period", (current) => {
      if (current.state === "sponsor-period" && current.sponsor_publication_complete === true) return current;
      if (current.state !== "prepared" || current.sponsor_delay_hours !== 168 || current.release_checks_passed !== true ||
          !Number.isSafeInteger(current.source_release_id)) {
        throw requestError("release state changed before sponsor publication", 409);
      }
      return { ...current, state: "sponsor-period", sponsor_publication_complete: true,
        sponsor_clock_pending: true, public_after: "9999-12-31T23:59:59.999Z" };
    });
  }
  if (pending.state !== "sponsor-period" || pending.sponsor_publication_complete !== true) {
    throw requestError("release and public source must be prepared", 409);
  }
  if (!pending.sponsor_clock_pending) return { record: pending, status: 200 };
  return withReleaseLease(env, snapshotLeaseKey("early", target.suite, target.architecture), async () => {
  const pointer = await readRecord(env.RELEASES, repositoryCurrentKey("early", target));
  const health = await activeSnapshotHealth(env, "early", pointer?.record.id, target.suite, target.architecture);
  if (!health?.healthy || !health.release_ids.includes(id)) return { record: pending, status: 200 };
  const confirmed = await readRecord(env.RELEASES, repositoryCurrentKey("early", target));
  if (!confirmed || confirmed.etag !== pointer.etag) return { record: pending, status: 200 };
  const publishedAt = clock();
  const next = await updateState(env.RELEASES, key, (current) => {
    if (current.state !== "sponsor-period" || current.sponsor_publication_complete !== true) {
      throw requestError("release state changed before sponsor clock was recorded", 409);
    }
    if (!current.sponsor_clock_pending) return current;
    return {
      ...current, sponsor_clock_pending: false, sponsor_published_at: publishedAt.toISOString(),
      public_after: new Date(publishedAt.getTime() + 168 * 60 * 60 * 1000).toISOString(),
    };
  });
  return { record: next, status: 201 };
  });
}

function stagingRunAuthorized(record, identity) {
  return identity.type === "admin" || record.staging_run_id === identity.run_id ||
    (record.staging_run_ids || []).includes(identity.run_id);
}

async function beginSponsorPublication(request, env, id, now) {
  const identity = await githubActionsIdentity(request, env);
  if (!identity || (identity.type !== "admin" && identity.workflow !== "private-staging")) {
    return json({ error: "unauthorized" }, 401);
  }
  let key;
  try { key = stateKey(id); } catch { return json({ error: "invalid release id" }, 400); }
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded) return json({ error: "release not found" }, 404);
  if (!stagingRunAuthorized(loaded.record, identity)) return json({ error: "OIDC run identity does not match staged release" }, 403);
  try {
    const result = await withReleaseLease(env, `release-reconciliation-lock/${key.slice(STATE_PREFIX.length)}`,
      () => startSponsorPublication(env, key, id, now ? () => now : undefined));
    return json({ id, state: result.record.state, sponsor_clock_pending: !!result.record.sponsor_clock_pending, sponsor_published_at: result.record.sponsor_published_at, public_after: result.record.public_after }, result.status);
  } catch (error) {
    if (error.status === 409 && error.message === "release reconciliation is already running") {
      return json({ id, publication_in_progress: true }, 202);
    }
    return releaseStorageError(error, "sponsor publication", 409);
  }
}

async function publishImmediateRelease(request, env, id, now = new Date()) {
  const identity = await githubActionsIdentity(request, env);
  if (!identity || (identity.type !== "admin" && (identity.type !== "github-actions" || identity.workflow !== "private-staging"))) return json({ error: "private staging workflow identity required" }, 401);
  let key;
  try { key = stateKey(id); } catch { return json({ error: "invalid release id" }, 400); }
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded) return json({ error: "release not found" }, 404);
  const record = loaded.record;
  if (!stagingRunAuthorized(record, identity)) return json({ error: "OIDC run identity does not match staged release" }, 403);
  if (record.sponsor_delay_hours !== 0 || record.release_checks_passed !== true) {
    return json({ error: "release is not eligible for immediate public publication" }, 409);
  }
  if (!["prepared", "public"].includes(record.state)) return json({ error: "release is not ready for public publication" }, 409);
  for (const asset of canonicalAssets(record.required_assets)) {
    const stored = await env.RELEASES.head(asset.r2_key);
    if (!stored || !Number.isSafeInteger(stored.size) || stored.size <= 0 || checksumHex(stored.checksums?.sha256) !== asset.sha256 ||
        stored.customMetadata?.releaseId !== id || stored.customMetadata?.assetName !== asset.name) {
      return json({ error: `public release staging is incomplete or failed integrity check: ${asset.name}` }, 409);
    }
  }
  if (record.source_release_id === undefined) return json({ error: "public Debian source release must be completed first" }, 409);
  let complete;
  try {
    complete = await publishOne(env, key, now);
  } catch (error) {
    if (error.status === 409 && error.message === "release reconciliation is already running") {
      return json({ id, state: "prepared", publication_in_progress: true }, 202);
    }
    throw error;
  }
  if (complete === false) return json({ id, state: "prepared", publication_in_progress: true }, 202);
  const published = await readRecord(env.RELEASES, key);
  if (published?.record.state !== "public") return json({ error: "immediate public release did not reach the public state" }, 502);
  return json({ id, state: published.record.state, source_release_tag: published.record.source_release_tag, public_published_at: published.record.public_published_at }, 200);
}

async function publishSourcesForRecord(env, key, id, now) {
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded) throw requestError("release not found", 404);
  const record = loaded.record;
  if (record.state === "public" && Number.isSafeInteger(record.source_release_id)) {
    await verifyRecordedSourceTag(env, record);
    if (!await auditPublicSourceRelease(env, record)) return null;
    await resetAuditProgress(env, record, "audit-source", record.source_release_id);
    return record;
  }
  if (!record.release_checks_passed || !["prepared", "sponsor-period", "public"].includes(record.state)) {
    throw requestError("source release is not eligible for publication", 409);
  }
  if (!Array.isArray(record.source_assets) || record.source_assets.length === 0) throw requestError("verified Debian source assets are required", 409);
  for (const asset of canonicalAssets(record.source_assets)) {
    const stored = await env.RELEASES.head(asset.r2_key);
    if (!stored || !Number.isSafeInteger(stored.size) || stored.size <= 0 || checksumHex(stored.checksums?.sha256) !== asset.sha256 ||
        stored.customMetadata?.releaseId !== id || stored.customMetadata?.assetName !== asset.name || stored.customMetadata?.assetKind !== "source") {
      throw requestError(`source staging is incomplete or failed integrity check: ${asset.name}`, 409);
    }
  }
  await verifyRecordedSourceTag(env, record);
  const release = await publishSourceAssets(env, record);
  if (!release) return null;
  return updateState(env.RELEASES, key, (current) => ({
    ...current, source_release_id: release.id, source_release_tag: release.tag_name,
    source_release_published_at: current.source_release_published_at || now.toISOString(),
  }));
}

async function publishPublicSources(request, env, id, now = new Date()) {
  const identity = await githubActionsIdentity(request, env);
  if (!identity || (identity.type !== "admin" && (identity.type !== "github-actions" || identity.workflow !== "private-staging"))) return json({ error: "private staging workflow identity required" }, 401);
  let key;
  try { key = stateKey(id); } catch { return json({ error: "invalid release id" }, 400); }
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded) return json({ error: "release not found" }, 404);
  if (!stagingRunAuthorized(loaded.record, identity)) return json({ error: "OIDC run identity does not match staged release" }, 403);
  try {
    const next = await withReleaseLease(env, `release-reconciliation-lock/${key.slice(STATE_PREFIX.length)}`,
      () => publishSourcesForRecord(env, key, id, now));
    if (!next) return json({ id, publication_in_progress: true }, 202);
    return json({ id, source_release_id: next.source_release_id, source_release_tag: next.source_release_tag, state: next.state }, 200);
  } catch (error) {
    if (error.status === 409 && error.message === "release reconciliation is already running") {
      return json({ id, publication_in_progress: true }, 202);
    }
    return releaseGithubRetry(error, "source publication check") || releaseStorageError(error, "source publication", 502);
  }
}

async function writeRecord(bucket, key, record, etag) {
  const options = { httpMetadata: { contentType: "application/json" } };
  options.onlyIf = etag ? { etagMatches: etag } : { etagDoesNotMatch: "*" };
  return bucket.put(key, JSON.stringify(record), options);
}

async function updateState(bucket, key, transform, assertLease) {
  for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
    const previous = await readRecord(bucket, key);
    if (!previous) throw new Error("release state does not exist");
    const next = transform(previous.record);
    await assertLease?.();
    const saved = await writeRecord(bucket, key, next, previous.etag);
    if (saved) return next;
  }
  const error = new Error("release state changed concurrently; retry later");
  error.releaseStateContention = true;
  throw error;
}

function stateKey(id) {
  if (typeof id !== "string" || !/^[a-z0-9][a-z0-9-]{1,100}$/.test(id)) throw new Error("invalid release id");
  return `${STATE_PREFIX}${id}.json`;
}

function assertRelease(record) {
  if (!record || !["prepared", "sponsor-period", "public"].includes(record.state)) throw new Error("invalid release state");
  const approvedRepositories = new Map([
    ["getpatched/packaging-libxml2", { sponsorDelayHours: 0, sponsorTargets: ["ubuntu-focal-amd64"], targetIds: ["ubuntu-focal-amd64", "debian-bookworm-amd64", "debian-trixie-amd64"] }],
    ["getpatched/packaging-libarchive", { sponsorDelayHours: 0, targetIds: ["ubuntu-focal-amd64", "debian-trixie-amd64"] }],
    ["getpatched/packaging-curl", { sponsorDelayHours: 0, targetIds: ["debian-trixie-amd64"] }],
    ["getpatched/packaging-expat", { sponsorDelayHours: 0, targetIds: ["debian-trixie-amd64"] }],
    ["getpatched/packaging-python-msgpack", { sponsorDelayHours: 0, targetIds: ["debian-bookworm-amd64", "debian-trixie-amd64"] }],
    ["getpatched/packaging-libpng1.6", { sponsorDelayHours: 0, targetIds: ["ubuntu-focal-amd64"] }],
    ["getpatched/packaging-libgit2", { sponsorDelayHours: 0, targetIds: ["ubuntu-focal-amd64", "ubuntu-jammy-amd64"] }],
    ["getpatched/packaging-tiff", { sponsorDelayHours: 0, targetIds: ["ubuntu-focal-amd64", "debian-bookworm-amd64", "debian-trixie-amd64"] }],
    ["getpatched/packaging-poppler", { sponsorDelayHours: 0, targetIds: ["ubuntu-focal-amd64", "debian-bookworm-amd64", "debian-trixie-amd64"] }],
    ["getpatched/packaging-c-ares", { sponsorDelayHours: 168, targetIds: ["ubuntu-focal-amd64"] }],
    ["getpatched/packaging-brotli", { sponsorDelayHours: 168, targetIds: ["ubuntu-focal-amd64"] }],
  ]);
  const configuredRepository = approvedRepositories.get(record.repository);
  if (!configuredRepository) throw new Error("repository is not an approved package repository");
  if (typeof record.tag !== "string" || !/^getpatched\/(?:[a-z0-9-]+\/)?[A-Za-z0-9.+~-]+$/.test(record.tag)) throw new Error("invalid immutable release tag");
  if (record.platform_policy_sha256 !== undefined && !/^[a-f0-9]{64}$/.test(record.platform_policy_sha256)) throw new Error("invalid immutable platform policy digest");
  const targetId = record.target_id || "ubuntu-focal-amd64";
  const supportedTargetIds = new Set(Object.values(REPOSITORY_TARGETS).flatMap((architectures) => Object.values(architectures)));
  if (!supportedTargetIds.has(targetId)) throw new Error("release target is not a configured repository suite and architecture");
  if (!configuredRepository.targetIds.includes(targetId)) throw new Error("release target is not configured for this package repository");
  if (record.public_contribution_spdx !== undefined && record.public_contribution_spdx !== "MIT") throw new Error("public GetPatched contributions must use the configured MIT license");
  if (!Number.isInteger(record.sponsor_delay_hours) || ![0, 168].includes(record.sponsor_delay_hours)) throw new Error("policy must be 0 or 168 hours");
  const channel = "channel_terms_sha256" in record;
  if (channel && (record.channel_terms_sha256 !== CHANNEL_ACCESS.termsSha256 ||
      "early_binary_license_id" in record || record.public_contribution_spdx !== "MIT")) {
    throw new Error("invalid sponsor channel terms");
  }
  const expectedDelay = channel ? 168 : configuredRepository.sponsorTargets?.includes(targetId) ? 168 : configuredRepository.sponsorDelayHours;
  if (record.sponsor_delay_hours !== expectedDelay) throw new Error("release policy does not match the configured package");
  if (expectedDelay === 0 && record.state === "sponsor-period") throw new Error("immediately public packages cannot enter a sponsor period");
  if (expectedDelay === 168 && record.early_binary_license_id !== undefined && record.early_binary_license_id !== "LicenseRef-GetPatched-Early-Binary-1.2") throw new Error("sponsor-first release has an unsupported early-binary license");
  if (!Array.isArray(record.required_assets) || record.required_assets.length === 0) throw new Error("required assets missing");
  canonicalAssets(record.required_assets);
}

function packageName(repository) {
  return repository.slice("getpatched/packaging-".length);
}

function immutableReleaseDataMatches(current, candidate) {
  return current.repository === candidate.repository && current.tag === candidate.tag && current.source_commit === candidate.source_commit &&
    (current.target_id || "ubuntu-focal-amd64") === (candidate.target_id || "ubuntu-focal-amd64") &&
    (current.platform_policy_sha256 === undefined || current.platform_policy_sha256 === candidate.platform_policy_sha256) &&
    current.sponsor_delay_hours === candidate.sponsor_delay_hours &&
    current.channel_terms_sha256 === candidate.channel_terms_sha256 &&
    (current.early_binary_license_id === undefined || current.early_binary_license_id === candidate.early_binary_license_id) &&
    JSON.stringify(canonicalAssets(current.required_assets)) === JSON.stringify(canonicalAssets(candidate.required_assets)) &&
    JSON.stringify(canonicalAssets(current.source_assets || [])) === JSON.stringify(canonicalAssets(candidate.source_assets));
}

async function verifyPackageRun(env, repository, sourceCommit, tag, runId, targetId = "ubuntu-focal-amd64", sourceBranch = "getpatched/focal", expectedPolicySha256) {
  if (!Number.isSafeInteger(runId) || runId <= 0) throw new Error("verification_run_id must be a positive integer");
  if (typeof sourceCommit !== "string" || !/^[a-f0-9]{40}$/.test(sourceCommit)) throw new Error("source_commit must be a full Git commit SHA");
  const runResponse = await githubRequest(env, `/repos/getpatched/platform/actions/runs/${runId}`, {}, "actions");
  const run = await githubJson(runResponse);
  const expectedPath = ".github/workflows/package-verification.yml";
  const expectedTitle = `Verify ${packageName(repository)} on ${targetId} at ${sourceCommit}`;
  if (run.event !== "workflow_dispatch" || run.conclusion !== "success" || run.head_branch !== "main" || run.path !== expectedPath || run.display_title !== expectedTitle) {
    throw new Error("verification run must be a successful package-verification dispatch from main");
  }
  if (typeof run.head_sha !== "string" || !/^[a-f0-9]{40}$/.test(run.head_sha)) throw new Error("verification run platform commit is invalid");
  const policyResponse = await githubRequest(env, `/repos/getpatched/platform/contents/packages.json?ref=${run.head_sha}`, {}, "actions");
  const policyFile = await githubJson(policyResponse);
  if (policyFile.encoding !== "base64" || typeof policyFile.content !== "string") throw new Error("verified platform policy contents are unavailable");
  const policyBytes = Uint8Array.from(atob(policyFile.content.replace(/\s/g, "")), (character) => character.charCodeAt(0));
  const platformPolicySha256 = await sha256Hex(policyBytes);
  const policy = JSON.parse(new TextDecoder().decode(policyBytes));
  if (platformPolicySha256 !== expectedPolicySha256) throw new Error("candidate platform policy digest does not match the verified run commit");
  const jobsResponse = await githubRequest(env, `/repos/getpatched/platform/actions/runs/${runId}/jobs?per_page=100`, {}, "actions");
  const jobs = await githubJson(jobsResponse);
  const requiredJob = `package (${packageName(repository)})`;
  const job = jobs.jobs?.find((candidate) => candidate.name === requiredJob && candidate.run_attempt === run.run_attempt);
  if (!job || job.conclusion !== "success") throw new Error(`required verification job did not pass: ${requiredJob}`);
  await verifySignedSourceTag(env, repository, tag, sourceCommit, sourceBranch);
  return {
    run_id: run.id,
    run_url: run.html_url,
    head_sha: run.head_sha,
    completed_at: run.updated_at,
    job_name: job.name,
    job_id: job.id,
    platform_policy_sha256: platformPolicySha256,
    policy,
  };
}

async function verifySignedSourceTag(env, repository, tag, sourceCommit, sourceBranch = "getpatched/focal") {
  if (typeof sourceBranch !== "string" || !/^getpatched\/[a-z0-9-]+$/.test(sourceBranch)) {
    throw new Error("configured package source branch is invalid");
  }
  const allowedSigner = String(env.GETPATCHED_RELEASE_TAG_SIGNER || "").trim().toLowerCase();
  if (!allowedSigner) throw new Error("allowed GitHub release-tag signer is not configured");
  const encodedTag = tag.split("/").map(encodeURIComponent).join("/");
  const refResponse = await githubRequest(env, `/repos/${repository}/git/ref/tags/${encodedTag}`);
  const ref = await githubJson(refResponse);
  if (ref.ref !== `refs/tags/${tag}`) throw new Error("package tag reference must resolve exactly");
  let object = ref.object;
  if (object?.type !== "tag" || typeof object.sha !== "string") throw new Error("package release tag must be an annotated signed tag");
  const tagResponse = await githubRequest(env, `/repos/${repository}/git/tags/${object.sha}`);
  const annotated = await githubJson(tagResponse);
  if (annotated.sha !== object.sha || annotated.verification?.verified !== true || annotated.verification?.reason !== "valid" || annotated.object?.type !== "commit" || annotated.object.sha !== sourceCommit) {
    throw new Error("signed package tag must verify and point to the tested source commit");
  }
  const [owner, name] = repository.split("/");
  const signerRequest = JSON.stringify({
    query: "query($owner: String!, $name: String!, $oid: GitObjectID!) { repository(owner: $owner, name: $name) { object(oid: $oid) { __typename ... on Tag { oid name tagger { email user { login } } } } } }",
    variables: { owner, name, oid: object.sha },
  });
  const signerResponse = await githubGraphqlRequest(env, signerRequest);
  if (!signerResponse.ok) throw await githubHttpError(signerResponse, `GitHub signer lookup returned ${signerResponse.status}`);
  const signerPayload = await githubJson(signerResponse);
  if (signerPayload.errors?.length) {
    const throttled = signerResponse.headers.get("x-ratelimit-remaining") === "0" || githubRateLimitErrors(signerPayload);
    if (throttled) throw await githubHttpError(signerResponse, "GitHub signer lookup failed", true);
    throw requestError("GitHub signer lookup failed", 400);
  }
  const signedTag = signerPayload.data?.repository?.object;
  if (signedTag?.__typename !== "Tag" || signedTag.oid !== object.sha || signedTag.name !== tag ||
      !signedTag.tagger?.email || signedTag.tagger.email.toLowerCase() !== annotated.tagger?.email?.toLowerCase() ||
      signedTag.tagger.user?.login?.toLowerCase() !== allowedSigner) {
    throw new Error("package release tag signer is not the configured GitHub account");
  }
  const ancestry = await githubRequest(env, `/repos/${repository}/compare/${encodeURIComponent(sourceBranch)}...${sourceCommit}`);
  const comparison = await githubJson(ancestry);
  if (comparison.merge_base_commit?.sha !== sourceCommit) {
    throw new Error(`tested source commit must be reachable from ${sourceBranch}`);
  }
  return annotated;
}

async function loadPlatformPolicy(env) {
  if (!env.ASSETS) throw requestError("platform package policy is unavailable", 503);
  const policyResponse = await env.ASSETS.fetch(new Request("https://getpatched.dev/packages.json"));
  if (!policyResponse.ok) throw requestError("platform package policy is unavailable", 503);
  return policyResponse.json();
}

async function verifyRecordedSourceTag(env, record) {
  // Records written before multi-target registration belong to Focal.
  let branch = "getpatched/focal";
  if (record.target_id !== undefined) {
    const policy = await loadPlatformPolicy(env);
    branch = policy.targets?.[record.target_id]?.sourceBranch;
    if (!branch) throw requestError("release target has no configured source branch", 503);
  }
  return verifySignedSourceTag(env, record.repository, record.tag, record.source_commit, branch);
}

function vendorAssetListsMatch(reported, registered) {
  if (!Array.isArray(reported) || reported.length !== registered.length) return false;
  const assets = new Map(reported.map((asset) => [asset?.name, asset?.sha256]));
  return registered.every((asset) => assets.get(asset.name) === asset.sha256);
}

function passingVendorVersions(version, row) {
  try {
    return compareDebianVersions(version, row.highestVendorVersion) > 0 &&
      compareDebianVersions(row.highestVendorVersion, row.vendorCandidate) >= 0;
  }
  catch { return false; }
}

function requireVendorAptReport(report, record, packageTarget, targetProfile, now = Date.now()) {
  const candidate = report?.candidate;
  const packageKey = packageName(record.repository);
  const version = record.tag.split("/").at(-1);
  const observed = typeof report?.observedAt === "string" && /(?:Z|\+00:00)$/.test(report.observedAt)
    ? Date.parse(report.observedAt) : NaN;
  const indexes = Object.entries(report?.vendorInReleaseSha256 || {});
  const binaries = packageTarget?.binaryPackages;
  const rows = report?.comparisons;
  const binaryNames = record.required_assets.map((asset) => asset.name.split("_", 1)[0]);
  const filenameVersion = version.split(":").at(-1);
  if (packageTarget?.packageVersion !== version || candidate?.source !== packageKey || candidate.version !== version || candidate.sourceCommit !== record.source_commit ||
      !/^[a-f0-9]{64}$/.test(candidate.manifestSha256 || "") || report.targetId !== record.target_id ||
      report.platformPolicySha256 !== record.platform_policy_sha256 || report.baseImage !== targetProfile?.baseImage ||
      !Number.isFinite(observed) || observed > now + 60_000 || observed < now - 7_200_000 || !indexes.length ||
      indexes.some(([name, digest]) => !/^[A-Za-z0-9._%+-]+_InRelease$/.test(name) || !/^[a-f0-9]{64}$/.test(digest)) ||
      !vendorAssetListsMatch(candidate.binaryAssets, record.required_assets) ||
      !vendorAssetListsMatch(candidate.sourceAssets, record.source_assets) ||
      !Array.isArray(binaries) || binaryNames.length !== binaries.length || new Set(binaryNames).size !== binaries.length ||
      record.required_assets.some((asset, index) => !binaries.includes(binaryNames[index]) ||
        ![targetProfile.architecture, "all"].some((arch) => asset.name === `${binaryNames[index]}_${filenameVersion}_${arch}.deb`)) ||
      !Array.isArray(rows) || rows.length !== binaries.length ||
      new Set(rows.map((row) => row?.binary)).size !== binaries.length ||
      rows.some((row) => row?.source !== packageKey || row.configuredVersion !== version || row.ordering !== "newer" ||
        !binaries.includes(row.binary) || !passingVendorVersions(version, row))) {
    throw requestError("new releases require a recent stock vendor APT report for the exact candidate", 428);
  }
  return report;
}

async function registerRelease(request, env, { replayOnly = false } = {}) {
  const identity = await githubActionsIdentity(request, env);
  if (!identity || (identity.type !== "admin" && identity.workflow !== "private-staging")) {
    return json({ error: "unauthorized" }, 401);
  }
  const body = await readBoundedJson(request, MAX_REGISTRATION_BYTES);
  const platformPolicy = await loadPlatformPolicy(env);
  const packageKey = typeof body.repository === "string" && body.repository.startsWith("getpatched/packaging-")
    ? body.repository.slice("getpatched/packaging-".length) : "";
  const key = stateKey(body.id);
  let existing = await readRecord(env.RELEASES, key);
  const targetProfile = platformPolicy.targets?.[body.target_id];
  const sourceBranch = targetProfile?.sourceBranch;
  // A replay has no creation authority. Verify the original policy from
  // the successful run, even if today's catalogue has moved on.
  let verified;
  if (existing?.record.platform_policy_sha256 && typeof sourceBranch === "string" && /^getpatched\/[a-z0-9-]+$/.test(sourceBranch)) {
    const stored = existing.record;
    if (stored.id !== body.id || stored.repository !== body.repository || stored.tag !== body.tag ||
        stored.source_commit !== body.source_commit || (stored.target_id || "ubuntu-focal-amd64") !== body.target_id ||
        stored.platform_policy_sha256 !== body.platform_policy_sha256) {
      throw requestError("release id already exists with different immutable release data", 409);
    }
    verified = await verifyPackageRun(env, stored.repository, stored.source_commit, stored.tag, body.verification_run_id,
      body.target_id, sourceBranch, stored.platform_policy_sha256);
    if (verified.policy.targets?.[body.target_id]?.sourceBranch !== sourceBranch) {
      throw requestError("verified source branch differs from replay", 422);
    }
  }
  const accessPolicy = verified?.policy || platformPolicy;
  const packageTarget = accessPolicy.packages?.[packageKey]?.targets?.[body.target_id];
  const configured = packageTarget?.releaseAccess;
  if (!configured || typeof sourceBranch !== "string" || !/^getpatched\/[a-z0-9-]+$/.test(sourceBranch)) {
    throw requestError("release package target or source branch is not configured", 422);
  }
  if (packageTarget.candidateStatus !== "development-verified-production-release-pending") {
    throw requestError("package candidate has not passed its verification gates", 422);
  }
  const requiredDelay = configured.sponsorDelayHours;
  const expectedPolicy = requiredDelay === 168 ? "sponsor-first" : "public-after-checks";
  const channel = channelPolicy(accessPolicy, configured);
  if (!channel && ("restrictionScope" in Object(configured) || "channel" in (accessPolicy.licenses || {}) ||
      ![0, 168].includes(requiredDelay) || configured.policy !== expectedPolicy ||
      configured.publicContributionSpdx !== "MIT" ||
      JSON.stringify(configured.earlyUse) !== JSON.stringify(["private", "commercial"]) ||
      configured.earlyRedistributionAllowed !== false || configured.publicLicenseScope !== "getpatched-authored-contributions-only" ||
      (requiredDelay === 168 && (configured.sponsorEligibility !== "any-active-individual-github-sponsorship-tier" ||
        configured.earlyBinaryLicenseId !== "LicenseRef-GetPatched-Early-Binary-1.2")) ||
      (requiredDelay === 0 && (configured.sponsorEligibility !== null || configured.earlyBinaryLicenseId !== null)))) {
    throw requestError("configured release access or license policy is invalid", 503);
  }
  const supportedTargetIds = new Set(Object.values(REPOSITORY_TARGETS).flatMap((architectures) => Object.values(architectures)));
  if (!supportedTargetIds.has(body.target_id) || body.public_contribution_spdx !== "MIT" ||
      body.sponsor_delay_hours !== requiredDelay ||
      (channel ? body.channel_terms_sha256 !== CHANNEL_ACCESS.termsSha256 || "early_binary_license_id" in body :
        "channel_terms_sha256" in body || body.early_binary_license_id !== (requiredDelay ? configured.earlyBinaryLicenseId : null))) {
    throw requestError("release target, sponsorship, or license policy is incomplete or unsupported", 422);
  }
  const record = {
    id: body.id,
    state: "prepared",
    repository: body.repository,
    tag: body.tag,
    target_id: body.target_id || "ubuntu-focal-amd64",
    source_commit: body.source_commit,
    platform_policy_sha256: body.platform_policy_sha256,
    sponsor_delay_hours: body.sponsor_delay_hours,
    ...(channel ? { channel_terms_sha256: body.channel_terms_sha256 } :
      { early_binary_license_id: body.early_binary_license_id }),
    public_contribution_spdx: body.public_contribution_spdx,
    release_checks_passed: false,
    required_assets: releaseAssets(body.required_assets, body.id),
    source_assets: releaseAssets(body.source_assets, body.id).map((asset) => ({ ...asset, r2_key: `staging/${body.id}/source/${asset.sha256}` })),
    created_at: new Date().toISOString(),
    ...(identity.type === "github-actions" ? { staging_run_id: identity.run_id } : {}),
  };
  if (!/^[a-f0-9]{64}$/.test(record.platform_policy_sha256 || "")) return json({ error: "platform_policy_sha256 must be a lowercase SHA-256 digest" }, 422);
  assertRelease(record);
  if (!existing && !replayOnly && Boolean(channel) !== channelEnabled(env)) {
    throw requestError("release terms do not match the active download channel", 422);
  }
  if (!existing && replayOnly) {
    throw requestError("no existing release can be replayed", 404);
  }
  if (!existing) {
    if (targetProfile.repository?.enabled !== true) {
      throw requestError("repository publication is disabled for this target", 422);
    }
    try {
      await requireImmutableReleasesEnabled(env, record.repository);
      const { creationRestricted } = await requireSourceTagProtection(env, record.repository);
      const sourceTagExists = await verifySourceReleaseTag(env, record, false);
      if (creationRestricted && !sourceTagExists) {
        throw requestError("protected source release tag must already exist when its creation is restricted", 412);
      }
    } catch (error) {
      existing = await readRecord(env.RELEASES, key);
      if (!existing) {
        const retry = releaseGithubRetry(error, "release repository protection check");
        if (retry) return retry;
        throw requestError("GitHub release repository protections could not be verified with the Worker release credential", 412);
      }
    }
  }
  const { policy: verifiedPolicy, ...verifiedRun } = verified ?? await verifyPackageRun(env, record.repository, record.source_commit, record.tag, body.verification_run_id, record.target_id, sourceBranch, record.platform_policy_sha256);
  if (channel && !channelPolicy(verifiedPolicy, verifiedPolicy.packages?.[packageKey]?.targets?.[body.target_id]?.releaseAccess)) {
    throw requestError("verified channel policy differs from registration", 422);
  }
  if (!existing) {
    record.vendor_apt = requireVendorAptReport(body.vendor_apt, record,
      verifiedPolicy.packages?.[packageKey]?.targets?.[record.target_id], verifiedPolicy.targets?.[record.target_id]);
  }
  record.release_checks_passed = true;
  record.verification = verifiedRun;
  if (!existing && await writeRecord(env.RELEASES, key, record, null)) {
    return json({ id: record.id, state: record.state }, 201);
  }
  const next = await updateState(env.RELEASES, key, (latest) => {
    if (!immutableReleaseDataMatches(latest, record)) {
      throw requestError("release id already exists with different immutable release data", 409);
    }
    return {
      ...latest,
      ...(identity.type === "github-actions" ? { staging_run_ids: [...new Set([...(latest.staging_run_ids || []), ...(latest.staging_run_id ? [latest.staging_run_id] : []), identity.run_id])] } : {}),
    };
  });
  return json({ id: record.id, state: next.state, replay: true }, 200);
}

function releaseGithubRetry(error, operation) {
  if (error.githubRetryAfter !== undefined) {
    const message = error.githubRateLimited ? `GitHub rate limited the ${operation}` : `GitHub ${operation} is temporarily unavailable`;
    const response = json({ error: message }, error.githubRateLimited ? 429 : 503);
    response.headers.set("retry-after", String(error.githubRetryAfter));
    return response;
  }
  if (error.githubStatus === 408 || error.githubStatus >= 500 || error.githubNetworkFailure) {
    return json({ error: `GitHub ${operation} is temporarily unavailable` }, 503);
  }
  return null;
}

function releaseStorageError(error, operation, fallbackStatus) {
  const code = /\((100\d{2,3})\)$/.exec(error.message || "")?.[1];
  if (error.releaseStateContention || ["10001", "10043", "10054", "10058"].includes(code)) {
    return json({ error: `release ${operation} storage is temporarily unavailable` }, 503);
  }
  if (code === "10037") return json({ error: "staged asset checksum did not match the verified manifest" }, 422);
  if (error.status) return json({ error: String(error.message || error) }, error.status);
  return json({ error: `release ${operation} failed` }, fallbackStatus);
}

async function uploadReleaseAsset(request, env, id, name, kind = "binary") {
  const identity = await githubActionsIdentity(request, env);
  if (!identity || (identity.type !== "admin" && identity.workflow !== "private-staging")) {
    return json({ error: "unauthorized" }, 401);
  }
  let key;
  try { key = stateKey(id); } catch { return json({ error: "invalid release id" }, 400); }
  if (!/^[A-Za-z0-9][A-Za-z0-9._+~-]*$/.test(name)) return json({ error: "invalid asset name" }, 400);
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded) return json({ error: "release not found" }, 404);
  const record = loaded.record;
  if (!stagingRunAuthorized(record, identity)) return json({ error: "OIDC run identity does not match staged release" }, 403);
  if (record.release_checks_passed !== true) return json({ error: "release is not accepting staged assets" }, 409);
  const manifest = kind === "source" ? record.source_assets : record.required_assets;
  const asset = canonicalAssets(manifest || []).find((candidate) => candidate.name === name);
  if (!asset) return json({ error: "asset is not in the verified release manifest" }, 404);
  const lengthHeader = request.headers.get("content-length");
  const length = lengthHeader === null ? NaN : Number(lengthHeader);
  if (!Number.isSafeInteger(length) || length <= 0 || length > MAX_RELEASE_ASSET_BYTES) {
    return json({ error: "asset size must be declared and at most 64 MiB" }, 413);
  }
  if (!request.body) return json({ error: "asset body is required" }, 400);
  if (record.state !== "prepared") {
    const existing = await env.RELEASES.head(asset.r2_key);
    if (existing?.size === length && checksumHex(existing.checksums?.sha256) === asset.sha256 &&
        existing.customMetadata?.releaseId === id && existing.customMetadata?.assetName === name) {
      return json({ name, sha256: asset.sha256, bytes: length, stored: true, replay: true }, 200);
    }
    return json({ error: "release is not accepting staged assets" }, 409);
  }

  const options = {
    onlyIf: { etagDoesNotMatch: "*" },
    sha256: checksumBuffer(asset.sha256),
    httpMetadata: { contentType: "application/octet-stream" },
    customMetadata: { sha256: asset.sha256, releaseId: id, assetName: name, assetKind: kind },
  };
  const stored = await env.RELEASES.put(asset.r2_key, request.body, options);
  if (stored) {
    if (stored.size !== length || checksumHex(stored.checksums?.sha256) !== asset.sha256) {
      return json({ error: "R2 stored asset size or checksum did not match the verified manifest" }, 422);
    }
    return json({ name, sha256: asset.sha256, bytes: length, stored: true }, 201);
  }

  const existing = await env.RELEASES.head(asset.r2_key);
  // R2 validates the supplied SHA-256 on put and exposes its computed checksum
  // through checksums; user-supplied custom metadata alone is never sufficient.
  if (existing?.size === length && checksumHex(existing.checksums?.sha256) === asset.sha256 &&
      existing.customMetadata?.releaseId === id && existing.customMetadata?.assetName === name) {
    return json({ name, sha256: asset.sha256, bytes: length, stored: true, replay: true }, 200);
  }
  return json({ error: "staging key already exists with different content" }, 409);
}

function githubToken(env, purpose) {
  const token = purpose === "actions"
    ? env.GITHUB_ACTIONS_TOKEN || env.GITHUB_TOKEN
    : env.GITHUB_RELEASE_TOKEN || env.GITHUB_TOKEN;
  if (!token) throw new Error(`GitHub ${purpose} token is not configured`);
  return token;
}

function githubHeaders(env, purpose) {
  return {
    accept: "application/vnd.github+json",
    authorization: `Bearer ${githubToken(env, purpose)}`,
    "user-agent": "getpatched-release-gateway",
    "x-github-api-version": "2022-11-28",
  };
}

async function githubRequest(env, path, options = {}, purpose = "release") {
  const response = await githubFetch(`${env.GITHUB_API}${path}`, {
    ...options,
    headers: { ...githubHeaders(env, purpose), ...options.headers },
  });
  if (!response.ok) throw await githubHttpError(response, `GitHub API returned ${response.status} for ${path}`);
  return response;
}

async function githubFetch(url, options) {
  try { return await fetch(url, options); }
  catch {
    const error = new Error("GitHub request failed");
    error.githubNetworkFailure = true;
    throw error;
  }
}

async function githubJson(response) {
  try { return await response.json(); }
  catch { throw githubBodyError(); }
}

function githubBodyError() {
  const error = new Error("GitHub response body was unavailable or invalid");
  error.githubStatus = 503;
  return error;
}

async function githubHttpError(response, message, graphqlThrottled = false) {
  const error = new Error(message);
  error.githubStatus = response.status;
  const retryAfter = response.headers.get("retry-after") || "";
  const retryDate = retryAfter && !/^\d+$/.test(retryAfter) ? Date.parse(retryAfter) : NaN;
  const explicit = /^\d{1,9}$/.test(retryAfter) ? Number(retryAfter)
    : Number.isFinite(retryDate) ? Math.ceil((retryDate - Date.now()) / 1000) : 0;
  if ((response.status === 408 || response.status >= 500) && explicit > 0) {
    error.githubRetryAfter = explicit;
  }
  if (graphqlThrottled || response.status === 403 || response.status === 429) {
    const exhausted = response.headers.get("x-ratelimit-remaining") === "0";
    const obvious = graphqlThrottled || response.status === 429 || exhausted || retryAfter;
    const payload = obvious ? null : await response.json().catch(() => null);
    if (obvious || /rate limit/i.test(payload?.message ?? "") || githubRateLimitErrors(payload)) {
      const reset = exhausted ? Number(response.headers.get("x-ratelimit-reset")) : 0;
      const resetDelay = Number.isSafeInteger(reset) ? reset - Math.floor(Date.now() / 1000) : 0;
      error.githubRateLimited = true;
      error.githubRetryAfter = Math.max(explicit, resetDelay, 0) || 60;
    }
  }
  return error;
}

function githubRateLimitErrors(payload) {
  return Array.isArray(payload?.errors) && payload.errors.some(
    (error) => error?.type === "RATE_LIMITED" || /(?:secondary|primary|API) rate limit/i.test(error?.message ?? ""));
}

async function githubGraphqlRequest(env, body, purpose = "release") {
  const maxAttempts = 4;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    let response;
    try {
      response = await githubFetch(`${env.GITHUB_API}/graphql`, {
        method: "POST",
        headers: { ...githubHeaders(env, purpose), "content-type": "application/json" },
        body,
      });
    } catch (error) {
      if (attempt === maxAttempts - 1 || !error.githubNetworkFailure) throw error;
      await new Promise((resolve) => setTimeout(resolve, 200 * (attempt + 1)));
      continue;
    }
    const retryable = response.status === 408 || response.status === 429 || response.status >= 500;
    if (response.ok || !retryable || attempt === maxAttempts - 1) return response;
    const retryAfter = response.headers.get("retry-after");
    const retryAfterSeconds = retryAfter && /^\d+$/.test(retryAfter) ? Number(retryAfter) : null;
    const retryAfterDate = retryAfter && retryAfterSeconds === null ? Date.parse(retryAfter) : NaN;
    const retryAfterMs = retryAfterSeconds !== null
      ? retryAfterSeconds * 1000
      : Number.isFinite(retryAfterDate) ? Math.max(0, retryAfterDate - Date.now()) : 0;
    if (response.status === 429 && (retryAfterMs === 0 || response.headers.get("x-ratelimit-remaining") === "0")) return response;
    if (retryAfterMs > 2000) return response;
    const delayMs = Math.min(2000, Math.max(200 * (attempt + 1), retryAfterMs));
    await new Promise((resolve) => setTimeout(resolve, delayMs));
  }
  throw new Error("GitHub GraphQL request failed after transient retries");
}

async function githubUpload(url, env, options = {}) {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" || parsed.hostname !== "uploads.github.com") {
    throw new Error("GitHub returned an unexpected release upload host");
  }
  const response = await githubFetch(url, {
    ...options,
    headers: { ...githubHeaders(env, "release"), ...options.headers },
  });
  if (!response.ok) throw await githubHttpError(response, `GitHub release asset upload returned ${response.status}`);
  return response;
}

async function draftSearchState(env, record, tag, kind) {
  const key = `release-draft-search/${record.id}/${kind}.json`;
  const loaded = await readRecord(env.RELEASES, key);
  const state = loaded?.record || { repository: record.repository, tag, next_page: 1, candidate_id: null, complete: false };
  if (state.repository !== record.repository || state.tag !== tag) throw new Error("draft discovery does not match the release identity");
  return { key, loaded, state };
}

async function findDraftRelease(env, record, tag, kind) {
  const search = await draftSearchState(env, record, tag, kind);
  let state = search.state;
  if (!state.complete) {
    for (let scanned = 0; scanned < 5; scanned += 1) {
      const response = await githubRequest(env, `/repos/${record.repository}/releases?per_page=100&page=${state.next_page}`);
      const releases = await githubJson(response);
      if (!Array.isArray(releases)) throw new Error("GitHub draft search returned invalid results");
      const ids = releases.filter((release) => release.draft === true && release.tag_name === tag).map((release) => release.id);
      if (ids.some((id) => !Number.isSafeInteger(id) || id <= 0)) throw new Error("GitHub draft search returned an invalid release id");
      const candidates = [state.candidate_id, ...ids].filter((id) => id !== null);
      state = { ...state, candidate_id: candidates.length ? Math.min(...candidates) : null,
        next_page: state.next_page + 1, complete: releases.length < 100 };
      if (state.complete) break;
    }
    const finished = state.complete;
    if (finished && state.candidate_id === null) state = { ...state, next_page: 1, complete: false };
    const saved = await writeRecord(env.RELEASES, search.key, state, search.loaded?.etag);
    if (!saved) throw new Error("draft discovery changed concurrently");
    if (!finished) return undefined;
  }
  if (state.candidate_id === null) return null;
  const draft = await githubJson(await githubRequest(env, `/repos/${record.repository}/releases/${state.candidate_id}`));
  if (draft.id !== state.candidate_id || draft.draft !== true || draft.tag_name !== tag) {
    throw new Error("remembered release draft no longer matches the verified tag");
  }
  return draft;
}

async function rememberDraftRelease(env, record, tag, kind, release) {
  if (!Number.isSafeInteger(release.id) || release.id <= 0 || !release.draft || release.tag_name !== tag) {
    throw new Error("created release draft has an invalid identity");
  }
  const search = await draftSearchState(env, record, tag, kind);
  const saved = await writeRecord(env.RELEASES, search.key, {
    ...search.state, complete: true, candidate_id: release.id,
  }, search.loaded?.etag);
  if (!saved) throw new Error("draft discovery changed concurrently");
}

async function ensureGithubRelease(env, record) {
  const [owner, repo] = record.repository.split("/");
  const tag = encodeURIComponent(record.tag);
  const existing = await githubFetch(`${env.GITHUB_API}/repos/${owner}/${repo}/releases/tags/${tag}`, {
    headers: githubHeaders(env, "release"),
  });
  if (existing.ok) {
    const release = await githubJson(existing);
    if (release.tag_name !== record.tag) throw new Error("GitHub release tag does not match the registered tag");
    if (!release.draft && !release.assets?.length) throw new Error("published GitHub release is empty; refusing to mutate it");
    return release;
  }
  if (existing.status !== 404) throw await githubHttpError(existing, `GitHub release lookup returned ${existing.status}`);
  const draft = await findDraftRelease(env, record, record.tag, "binary");
  if (draft === undefined) return null;
  if (draft) return draft;
  const created = await githubRequest(env, `/repos/${owner}/${repo}/releases`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ tag_name: record.tag, name: record.tag, draft: true, prerelease: false, generate_release_notes: false }),
  });
  const release = await githubJson(created);
  await rememberDraftRelease(env, record, record.tag, "binary", release);
  return release;
}

async function requireSourceTagProtection(env, repository) {
  let page = 1;
  let rulesets;
  do {
    const response = await githubRequest(env, `/repos/${repository}/rulesets?targets=tag&per_page=100&page=${page}`);
    rulesets = await githubJson(response);
    const matching = rulesets.find((rule) => rule.name === "Protect GetPatched source release tags" && rule.enforcement === "active");
    if (matching) {
      const rule = await githubJson(await githubRequest(env, `/repos/${repository}/rulesets/${matching.id}`));
      const names = new Set((rule.rules || []).map((item) => item.type));
      const includes = rule.conditions?.ref_name?.include || [];
      if (rule.target === "tag" && rule.enforcement === "active" &&
          Array.isArray(rule.bypass_actors) && rule.bypass_actors.length === 0 &&
          includes.includes("refs/tags/getpatched-source/*") &&
          includes.includes("refs/tags/getpatched-source/**/*") &&
          (rule.conditions?.ref_name?.exclude || []).length === 0 &&
          names.has("update") && names.has("deletion")) return { creationRestricted: names.has("creation") };
      throw requestError("source release tag ruleset is incomplete or allows bypass", 412);
    }
    page += 1;
  } while (rulesets.length === 100);
  throw requestError("source release tag protection is not configured", 412);
}

async function verifySourceReleaseTag(env, record, required) {
  const tagName = sourceReleaseTag(record);
  const tagPath = tagName.split("/").map(encodeURIComponent).join("/");
  const response = await githubFetch(`${env.GITHUB_API}/repos/${record.repository}/git/ref/tags/${tagPath}`, {
    headers: githubHeaders(env, "release"),
  });
  if (response.status === 404 && !required) return false;
  if (!response.ok) throw await githubHttpError(response, `source release tag lookup returned ${response.status}`);
  const ref = await githubJson(response);
  let object = ref.object;
  for (let depth = 0; object?.type === "tag" && depth < 5; depth += 1) {
    const tag = await githubJson(await githubRequest(env, `/repos/${record.repository}/git/tags/${object.sha}`));
    object = tag.object;
  }
  if (ref.ref !== `refs/tags/${tagName}` || object?.type !== "commit" || object.sha !== record.source_commit) {
    throw requestError("source release tag does not point to the verified source commit", 412);
  }
  return true;
}

async function publishSourceAssets(env, record) {
  const [owner, repo] = record.repository.split("/");
  const tagName = sourceReleaseTag(record);
  await requireSourceTagProtection(env, record.repository);
  if (!await verifySourceReleaseTag(env, record, false)) {
    await githubRequest(env, `/repos/${record.repository}/git/refs`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ref: `refs/tags/${tagName}`, sha: record.source_commit }),
    });
    await verifySourceReleaseTag(env, record, true);
  }
  const lookup = await githubFetch(`${env.GITHUB_API}/repos/${owner}/${repo}/releases/tags/${tagName.split("/").map(encodeURIComponent).join("/")}`, {
    headers: githubHeaders(env, "release"),
  });
  let release;
  if (lookup.ok) {
    release = await githubJson(lookup);
    if (release.tag_name !== tagName || (!release.draft && !release.assets?.length)) throw new Error("source release tag mismatch or published release is empty");
  } else if (lookup.status === 404) {
    release = await findDraftRelease(env, record, tagName, "source");
    if (release === undefined) return null;
    if (!release) {
      release = await githubJson(await githubRequest(env, `/repos/${record.repository}/releases`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ tag_name: tagName, target_commitish: record.source_commit, name: `Debian source ${record.tag.slice("getpatched/".length)}`, draft: true, prerelease: false, generate_release_notes: false }),
      }));
      await rememberDraftRelease(env, record, tagName, "source", release);
    }
  } else throw await githubHttpError(lookup, `GitHub source release lookup returned ${lookup.status}`);
  const assets = canonicalAssets(record.source_assets || []);
  if (!await syncReleaseAssets(env, record, release, assets, "source")) return null;
  if (release.draft) {
    await requireImmutableReleasesEnabled(env, record.repository);
    const finalized = await githubJson(await githubRequest(env, `/repos/${record.repository}/releases/${release.id}`, {
      method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ draft: false }),
    }));
    if (finalized.immutable !== true) throw new Error("GitHub did not mark the source release immutable");
    await verifySourceReleaseTag(env, record, true);
    return finalized;
  }
  if (release.immutable !== true) throw new Error("published source release is not immutable");
  await verifySourceReleaseTag(env, record, true);
  return release;
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function syncReleaseAssets(env, record, release, expectedAssets, kind) {
  const [owner, repo] = record.repository.split("/");
  if (!Number.isSafeInteger(release.id) || release.id <= 0) throw new Error("release id is invalid");
  const progressKey = `release-publication-progress/${record.id}/${kind}-${release.id}.json`;
  const manifestHash = await sha256Hex(new TextEncoder().encode(JSON.stringify(expectedAssets)));
  let saved = await readRecord(env.RELEASES, progressKey);
  let progress = saved?.record || { release_id: release.id, manifest_sha256: manifestHash, verified: {} };
  if (progress.release_id !== release.id || progress.manifest_sha256 !== manifestHash ||
      !progress.verified || typeof progress.verified !== "object" || Array.isArray(progress.verified)) {
    throw new Error("release publication progress does not match the immutable manifest");
  }
  const names = new Set(expectedAssets.map((asset) => asset.name));
  const remoteAssets = [];
  let page = 1;
  let batch;
  do {
    const response = await githubRequest(env, `/repos/${owner}/${repo}/releases/${release.id}/assets?per_page=100&page=${page}`);
    batch = await githubJson(response);
    if (!Array.isArray(batch) || batch.some((asset) => !names.has(asset.name))) {
      throw new Error("GitHub release contains assets outside the verified manifest");
    }
    remoteAssets.push(...batch);
    page += 1;
  } while (batch.length === 100);
  if (new Set(remoteAssets.map((asset) => asset.name)).size !== remoteAssets.length) throw new Error("GitHub release contains duplicate asset names");
  let verifiedCount = 0;
  for (const asset of expectedAssets) {
    let remote = remoteAssets.find((candidate) => candidate.name === asset.name);
    const checkpoint = progress.verified[asset.name];
    if (checkpoint !== undefined) {
      if (!remote || remote.id !== checkpoint || remote.state !== "uploaded" || !Number.isSafeInteger(checkpoint)) {
        throw new Error(`verified release asset ${asset.name} changed`);
      }
      continue;
    }
    if (verifiedCount >= 4) return false;
    if (remote?.state === "starter") {
      const created = Date.parse(remote.created_at);
      if (!release.draft || remote.size !== 0 || !Number.isSafeInteger(remote.id) || remote.id <= 0 || !Number.isFinite(created)) {
        throw new Error(`starter asset metadata is invalid for ${asset.name}`);
      }
      if (Date.now() - created < 16 * 60 * 1000) return false;
      const current = await githubJson(await githubRequest(env, `/repos/${owner}/${repo}/releases/assets/${remote.id}`));
      if (current.id !== remote.id || current.name !== asset.name || current.state !== "starter" || current.size !== 0 || current.created_at !== remote.created_at) {
        throw new Error(`starter asset changed before recovery: ${asset.name}`);
      }
      await githubRequest(env, `/repos/${owner}/${repo}/releases/assets/${remote.id}`, { method: "DELETE" });
      remote = null;
    }
    if (!remote) {
      if (!release.draft) throw new Error(`published release is missing ${asset.name}; refusing to mutate it`);
      const staged = await env.RELEASES.get(asset.r2_key);
      if (!staged) throw new Error(`staged asset ${asset.name} is missing`);
      const bytes = await staged.arrayBuffer();
      if (await sha256Hex(bytes) !== asset.sha256) throw new Error(`staged asset ${asset.name} failed SHA-256 verification`);
      const uploadUrl = new URL(release.upload_url.replace("{?name,label}", ""));
      uploadUrl.searchParams.set("name", asset.name);
      remote = await githubJson(await githubUpload(uploadUrl, env, {
        method: "POST",
        headers: { "content-type": staged.httpMetadata?.contentType || "application/octet-stream", "content-length": String(bytes.byteLength) },
        body: bytes,
      }));
      if (remote.name !== asset.name || !remote.url) throw new Error(`GitHub upload response is invalid for ${asset.name}`);
      remoteAssets.push(remote);
    }
    if (!Number.isSafeInteger(remote.id) || remote.id <= 0 || !remote.url || remote.state !== "uploaded") {
      throw new Error(`GitHub asset metadata is invalid for ${asset.name}`);
    }
    const digest = await assetReadback(env, { ...release, assets: [remote], owner: { login: owner }, name: repo }, asset.name);
    if (digest !== asset.sha256) throw new Error(`GitHub readback hash mismatch for ${asset.name}`);
    progress = { ...progress, verified: { ...progress.verified, [asset.name]: remote.id } };
    const written = await writeRecord(env.RELEASES, progressKey, progress, saved?.etag);
    if (!written) throw new Error("release publication progress changed concurrently");
    saved = { record: progress, etag: written.etag };
    verifiedCount += 1;
  }
  return true;
}

async function assetReadback(env, release, name) {
  let asset = release.assets?.find((candidate) => candidate.name === name && candidate.url);
  if (!asset) {
    let page = 1;
    let assets;
    do {
      const response = await githubRequest(env, `/repos/${release.owner?.login || release.owner}/${release.name}/releases/${release.id}/assets?per_page=100&page=${page}`);
      assets = await githubJson(response);
      asset = assets.find((candidate) => candidate.name === name);
      page += 1;
    } while (!asset && assets.length === 100);
  }
  if (!asset) return null;
  const download = await githubFetch(asset.url, {
    headers: { ...githubHeaders(env, "release"), accept: "application/octet-stream" },
    redirect: "follow",
  });
  if (!download.ok) throw await githubHttpError(download, `GitHub asset readback returned ${download.status}`);
  const bytes = await download.arrayBuffer().catch(() => { throw githubBodyError(); });
  return sha256Hex(bytes);
}

async function requireImmutableReleasesEnabled(env, repository) {
  const response = await githubRequest(env, `/repos/${repository}/immutable-releases`);
  const policy = await githubJson(response);
  if (policy.enabled !== true) throw requestError("GitHub immutable releases must be enabled before publishing", 412);
}

async function auditPublicRelease(env, record) {
  if (!Number.isSafeInteger(record.public_release_id) || !Array.isArray(record.verified_assets)) {
    throw new Error("public release is missing its immutable release id or verified asset manifest");
  }
  const response = await githubRequest(env, `/repos/${record.repository}/releases/${record.public_release_id}`);
  const release = await githubJson(response);
  if (release.draft || release.immutable !== true || release.tag_name !== record.tag) {
    throw new Error("public GitHub release is not immutable or no longer matches its release tag");
  }
  await verifyRecordedSourceTag(env, record);
  const expected = canonicalAssets(record.verified_assets);
  return syncReleaseAssets(env, record, release, expected, "audit-binary");
}

async function auditPublicSourceRelease(env, record) {
  if (!Number.isSafeInteger(record.source_release_id) || !Array.isArray(record.source_assets) || !record.source_release_tag) {
    throw new Error("public source release is missing its immutable release id or verified source manifest");
  }
  const response = await githubRequest(env, `/repos/${record.repository}/releases/${record.source_release_id}`);
  const release = await githubJson(response);
  if (release.draft || release.immutable !== true || release.tag_name !== sourceReleaseTag(record) || release.tag_name !== record.source_release_tag) {
    throw new Error("public source release is not immutable or no longer matches its source tag");
  }
  await verifySourceReleaseTag(env, record, true);
  const expected = canonicalAssets(record.source_assets);
  return syncReleaseAssets(env, record, release, expected, "audit-source");
}

async function cleanupPublishedReleaseStaging(env, record, now) {
  if (!record.public_published_at) return 0;
  let publishedAt;
  try { publishedAt = parseUtc(record.public_published_at).getTime(); }
  catch { throw new Error("public release staging recovery timestamp is invalid"); }
  const expectedCleanupAt = new Date(publishedAt + PUBLIC_RELEASE_STAGING_RECOVERY_MS).toISOString();
  if (record.staging_cleanup_after && record.staging_cleanup_after !== expectedCleanupAt) {
    throw new Error("public release staging cleanup deadline differs from the documented recovery interval");
  }
  if (now.getTime() < Date.parse(expectedCleanupAt)) return 0;
  if (!await auditPublicSourceRelease(env, record)) return false;
  const assets = [
    ...canonicalAssets(record.required_assets).map((asset) => ({ ...asset, expected: `staging/${record.id}/${asset.sha256}` })),
    ...canonicalAssets(record.source_assets).map((asset) => ({ ...asset, expected: `staging/${record.id}/source/${asset.sha256}` })),
  ];
  const keys = assets.map((asset) => {
    if (asset.r2_key !== asset.expected) throw new Error("release staging key differs from its immutable release identity");
    return asset.expected;
  });
  for (let offset = 0; offset < keys.length; offset += 1000) await env.RELEASES.delete(keys.slice(offset, offset + 1000));
  return keys.length;
}

async function publishAssets(env, record) {
  const [owner, repo] = record.repository.split("/");
  const release = await ensureGithubRelease(env, record);
  if (!release) return null;
  const expectedAssets = canonicalAssets(record.required_assets);
  if (!await syncReleaseAssets(env, record, release, expectedAssets, "binary")) return null;
  if (!release.draft) {
    if (release.immutable !== true) throw new Error("published GitHub release is not immutable");
    return release;
  }
  await requireImmutableReleasesEnabled(env, record.repository);
  const published = await githubRequest(env, `/repos/${owner}/${repo}/releases/${release.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ draft: false }),
  });
  const finalized = await githubJson(published);
  if (finalized.immutable !== true) throw new Error("GitHub did not mark the published release immutable");
  return finalized;
}

function verifiedReleaseAssets(record) {
  return canonicalAssets(record.required_assets).map(({ name, sha256, r2_key }) => ({ name, sha256, r2_key }));
}

async function withReleaseLease(env, lockKey, operation) {
  const previous = await readRecord(env.RELEASES, lockKey);
  const started = Date.now();
  if (previous && previous.record.expires_at > started) throw leaseBusyError();
  const owner = crypto.randomUUID();
  const duration = 16 * 60 * 1000;
  const lease = { owner, expires_at: started + duration };
  const acquired = await writeRecord(env.RELEASES, lockKey, lease, previous?.etag);
  if (!acquired) throw leaseBusyError();
  try {
    return await operation(async () => {
      const current = await readRecord(env.RELEASES, lockKey);
      if (current?.record.owner !== owner || current.record.expires_at <= Date.now()) {
        throw requestError("storage operation lost its reconciliation lease", 409);
      }
      if (current.record.expires_at - Date.now() < duration / 2 &&
          !await writeRecord(env.RELEASES, lockKey, { owner, expires_at: Date.now() + duration }, current.etag)) {
        throw requestError("storage operation lost its reconciliation lease", 409);
      }
    });
  } finally {
    const current = await readRecord(env.RELEASES, lockKey);
    if (current?.record.owner === owner) {
      await writeRecord(env.RELEASES, lockKey, { owner, expires_at: 0 }, current.etag);
    }
  }
}

function leaseBusyError() {
  const error = requestError("release reconciliation is already running", 409);
  error.snapshotLeaseBusy = true;
  return error;
}

function finishSnapshotRequest(context, result) {
  // Keep the storage operation and its lease cleanup alive when the runner disconnects.
  context?.waitUntil?.(result.then(() => {}, () => {}));
  return result;
}

async function publishOne(env, key, now) {
  return withReleaseLease(env, `release-reconciliation-lock/${key.slice(STATE_PREFIX.length)}`,
    () => publishOneUnlocked(env, key, now));
}

async function resetAuditProgress(env, record, kind, releaseId) {
  if (!Number.isSafeInteger(releaseId)) return;
  const key = `release-publication-progress/${record.id}/${kind}-${releaseId}.json`;
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded) return;
  const saved = await writeRecord(env.RELEASES, key, { ...loaded.record, verified: {} }, loaded.etag);
  if (!saved) throw new Error("audit progress changed concurrently");
}

async function publishOneUnlocked(env, key, now) {
  const loaded = await readRecord(env.RELEASES, key);
  if (!loaded) return;
  const record = loaded.record;
  assertRelease(record);
  if (record.state === "public") {
    if (!await auditPublicRelease(env, record)) return false;
    if ((await cleanupPublishedReleaseStaging(env, record, now)) === false) return false;
    await resetAuditProgress(env, record, "audit-binary", record.public_release_id);
    await resetAuditProgress(env, record, "audit-source", record.source_release_id);
    return;
  }
  if (!record.release_checks_passed) return;
  const sponsorDeadline = record.state === "sponsor-period" && !record.sponsor_clock_pending
    ? parseSponsorDeadline(record.public_after) : null;
  if (!Number.isSafeInteger(record.source_release_id)) {
    await publishSourcesForRecord(env, key, record.id, now);
    return false;
  }
  if ((record.state === "prepared" && record.sponsor_delay_hours === 168) ||
      (record.state === "sponsor-period" && record.sponsor_clock_pending)) {
    const result = await startSponsorPublication(env, key, record.id);
    return result.record.sponsor_clock_pending ? false : undefined;
  }
  if (!validChannelClock(record)) throw new Error("invalid sponsor publication clock");
  await verifyRecordedSourceTag(env, record);
  if (sponsorDeadline && now < sponsorDeadline) return;
  const release = await publishAssets(env, record);
  if (!release) return false;
  const channels = record.state === "sponsor-period" ? ["public"] : ["public", "early"];
  await updateSnapshotInventory(env, targetFromRelease(record), channels, key, "public", (current) => {
    if (current.state === "public") return current;
    if (current.channel_terms_sha256 !== record.channel_terms_sha256 || !validChannelClock(current)) {
      throw new Error("sponsor terms or clock changed during promotion");
    }
    if (current.state === "sponsor-period" && now < parseSponsorDeadline(current.public_after)) throw new Error("promotion deadline has not arrived");
    if (current.state === "sponsor-period" && JSON.stringify(verifiedReleaseAssets(current)) !== JSON.stringify(verifiedReleaseAssets(record))) {
      throw new Error("asset manifest changed during promotion");
    }
    return {
      ...current,
      state: "public",
      public_release_id: release.id,
      public_published_at: now.toISOString(),
      staging_cleanup_after: new Date(now.getTime() + PUBLIC_RELEASE_STAGING_RECOVERY_MS).toISOString(),
      verified_assets: verifiedReleaseAssets(current),
    };
  });
}

async function reconcile(env, now = new Date()) {
  let cursor;
  const failures = [];
  do {
    const page = await env.RELEASES.list({ prefix: STATE_PREFIX, cursor, limit: 1000 });
    for (const item of page.objects) {
      try { await publishOne(env, item.key, now); }
      catch (error) { failures.push({ key: item.key, error: String(error.message || error) }); }
    }
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  return failures;
}


async function reconcileScheduledRelease(env, now = new Date()) {
  return withReleaseLease(env, "release-reconciliation-lock/scheduler.json",
    () => reconcileScheduledReleaseUnlocked(env, now));
}

function dueForReconciliation(record, now) {
  if (!record.release_checks_passed) return false;
  if (record.state === "prepared") return true;
  if (record.state !== "sponsor-period") return false;
  if (record.sponsor_clock_pending) return true;
  try {
    return now >= parseSponsorDeadline(record.public_after);
  } catch {
    // Let publishOne fail closed inside the per-release retry path so the cursor can advance.
    return true;
  }
}

async function reconcileScheduledReleaseUnlocked(env, now) {
  const cursorKey = "release-reconciliation/cursor.json";
  const previous = await readRecord(env.RELEASES, cursorKey);
  const state = previous?.record || {};
  const kind = state.kind === "due" ? "audit" : "due";
  const position = state[kind] || {};
  const retries = Array.isArray(state.retries) ? [...state.retries] : [];
  const readyRetry = retries.findIndex((entry) => entry.kind === kind && entry.after <= now.getTime());
  let selected = null;
  let nextPosition = position;
  const retryTurnKey = `${kind}_retry_turn`;
  if (state[retryTurnKey] && readyRetry >= 0) {
    selected = retries.splice(readyRetry, 1)[0].key;
  } else {
    const options = { prefix: STATE_PREFIX, limit: 25 };
    if (position.cursor) options.cursor = position.cursor;
    const page = await env.RELEASES.list(options);
    for (const item of page.objects) {
      if ((position.last && item.key <= position.last) || retries.some((entry) => entry.key === item.key && entry.kind === kind)) continue;
      let loaded;
      try {
        loaded = await readRecord(env.RELEASES, item.key);
      } catch {
        // Retry an unreadable release individually. Page and cursor reads still fail the scan.
        selected = item.key;
        break;
      }
      const record = loaded?.record;
      if (!record) continue;
      if (kind === "audit" ? record.state === "public" : dueForReconciliation(record, now)) {
        selected = item.key;
        break;
      }
    }
    nextPosition = selected
      ? { cursor: position.cursor || null, last: selected }
      : { cursor: page.truncated ? page.cursor : null, last: null };
    if (!selected && readyRetry >= 0) selected = retries.splice(readyRetry, 1)[0].key;
  }
  let incomplete = false;
  let retryAt = now.getTime() + 60_000;
  try {
    if (selected) incomplete = (await publishOne(env, selected, now)) === false;
  } catch (error) {
    incomplete = true;
    if (Number.isSafeInteger(error.githubRetryAfter) && error.githubRetryAfter > 0) {
      retryAt = Math.max(retryAt, Date.now() + error.githubRetryAfter * 1000);
    }
    throw error;
  } finally {
    if (selected && incomplete && !retries.some((entry) => entry.key === selected && entry.kind === kind)) {
      retries.push({ key: selected, kind, after: retryAt });
    }
    await writeRecord(env.RELEASES, cursorKey, {
      ...state, kind, [kind]: nextPosition, retries, [retryTurnKey]: !state[retryTurnKey],
    }, previous?.etag);
  }
}

const DIRECTORY_KEY = "website/recipe-directory-v1.json";

async function directoryCompatible(env, { rows, checks, policy }, catalogue, previous) {
  const asset = async name => {
    const response = await env.ASSETS.fetch(new Request("https://getpatched.dev/" + name));
    if (!response.ok) throw new Error("Missing directory asset");
    return response;
  };
  const bytes = new Uint8Array(await (await asset("packages.json")).arrayBuffer());
  if (policy !== await sha256Hex(bytes)) return false;
  const config = JSON.parse(new TextDecoder().decode(bytes));
  const expected = new Map();
  for (const [source, pkg] of Object.entries(config.packages)) {
    for (const [id, target] of Object.entries(pkg.targets)) {
      if (config.targets[id].repository.enabled) expected.set(source + "/" + id, target.packageVersion);
    }
  }
  const snapshots = new Map();
  for (const check of checks) {
    const key = check.source + "/" + check.target;
    if (expected.get(key) !== check.version ||
        (snapshots.has(check.target) && snapshots.get(check.target) !== check.inRelease)) return false;
    snapshots.set(check.target, check.inRelease);
    expected.delete(key);
  }
  if (expected.size) return false;
  for (const [id, digest] of snapshots) {
    if (digest !== null) continue;
    // Unknown is only valid before the first public snapshot. Recheck on
    // reads too, so activation cannot leave a stale empty inventory visible.
    const { codename, architecture } = config.targets[id];
    const target = repositoryTarget(codename, architecture);
    if (target.targetId !== id || previous?.checks.some(c => c.target === id && c.inRelease !== null) ||
        await readRecord(env.RELEASES, repositoryCurrentKey("public", target)) ||
        await readRecord(env.RELEASES, snapshotHistoryKey("public", codename, architecture))) return false;
  }
  catalogue ??= await (await asset("catalogue.json")).json();
  const key = r => r.source + "/" + r.target;
  const keys = new Set(rows.map(key));
  if (keys.size !== rows.length || rows.some(r => r.state !== "unselected" && !Object.hasOwn(catalogue.targets, r.target))) return false;
  const bundled = await (await asset("recipes.json")).json();
  const current = new Map(rows.map(r => [key(r), r]));
  const missing = [...bundled, ...(previous?.rows ?? [])].filter(r => {
    if (!r.target) return false;
    const preferred = config.targets[r.target]?.sourceBranch;
    return !keys.has(key(r)) || (preferred && r.branch === preferred && current.get(key(r)).branch !== preferred);
  });
  if (!missing.length) return true;
  const removed = await (await asset("recipe-removals.json")).json();
  return Array.isArray(removed) && missing.every(r => removed.includes(key(r)));
}

function directoryVersion(value) {
  try {
    compareDebianVersions(value, "0");
    return !value.includes(":") || Number(value.split(":")[0]) <= 2147483647;
  } catch { return false; }
}

function validPatchScope(entry, allowRange) {
  if (typeof entry?.target !== "string" || !entry.target) return false;
  if ("sourceVersion" in entry) {
    return directoryVersion(entry.sourceVersion) && !("sourceVersionRange" in entry);
  }
  const range = entry.sourceVersionRange;
  if (!allowRange || !range || !(range.minimum || range.maximum)) return false;
  return ["minimum", "maximum"].every(bound => !(bound in range) ||
    (directoryVersion(range[bound]) && typeof range[bound + "Inclusive"] === "boolean")) &&
    (!(range.minimum && range.maximum) || compareDebianVersions(range.minimum, range.maximum) < 0 ||
      (compareDebianVersions(range.minimum, range.maximum) === 0 && range.minimumInclusive && range.maximumInclusive));
}

function validDirectory({ rows, checks, policy }) {
  return !(!/^[a-f0-9]{64}$/.test(policy) || !Array.isArray(rows) || !rows.length || !Array.isArray(checks) || !checks.length ||
      rows.some(row => !row || typeof row.source !== "string" ||
        (row.state === "unselected" ? row.target !== null : !/^[a-f0-9]{40}$/.test(row.commit)) ||
        (row.state !== "unselected" && (
        ![row.baseVersion, row.version, row.commit, row.target, row.branch].every(value => typeof value === "string" && value) ||
        !directoryVersion(row.baseVersion) || !directoryVersion(row.version) ||
        !row.version.startsWith(row.baseVersion) || !/^\+getpatched[1-9][0-9]*$/.test(row.version.slice(row.baseVersion.length)))) ||
        !/^[a-z0-9][a-z0-9.+-]+$/.test(row.source) || !Array.isArray(row.patches) ||
        row.patches.some(p => !p || typeof p.title !== "string" || typeof p.id !== "string" ||
          typeof p.file !== "string" || !/^[a-f0-9]{64}$/.test(p.sha256) ||
          !["security", "build-compatibility"].includes(p.kind) || !Array.isArray(p.cves) ||
          (p.kind === "security") !== !!p.cves.length ||
          p.cves.some(c => typeof c !== "string" || !/^CVE-[0-9]{4}-[0-9]{4,}$/.test(c)) ||
          (row.state === "unselected" && (!/^[a-f0-9]{40}$/.test(p.commit) ||
            ![p.appliesTo, p.investigated].every((list, i) => Array.isArray(list) && list.every(entry =>
              validPatchScope(entry, i === 0)))))) ||
         (row.state === "baseline") !== !row.patches.length ||
        !["recipe", "baseline", "retired", "unselected"].includes(row.state)) ||
      checks.some(check => !check || ![check.source, check.target, check.version].every(v => typeof v === "string" && v) ||
        (check.listed === null
          ? check.inRelease !== null || !["debian-bookworm-amd64", "debian-trixie-amd64"].includes(check.target)
          : typeof check.listed !== "boolean" || typeof check.inRelease !== "string" || !/^[a-f0-9]{64}$/.test(check.inRelease))));
}

async function directoryChecksum({ run, attempt, updated, rows, checks, policy }) {
  return sha256Hex(new TextEncoder().encode(JSON.stringify([run, attempt, updated, rows, checks, policy])));
}

async function validStoredDirectory(data) {
  return data && Number.isSafeInteger(data.run) && data.run > 0 &&
    Number.isSafeInteger(data.attempt) && data.attempt > 0 &&
    typeof data.updated === "string" && Number.isFinite(Date.parse(data.updated)) &&
    validDirectory(data) && data.checksum === await directoryChecksum(data);
}

async function refreshDirectory(request, env) {
  const identity = await githubActionsIdentity(request, env, true);
  if (identity?.workflow !== "recipe-directory") return json({ error: "directory workflow required" }, 401);
  const { rows, checks, policy } = await readBoundedJson(request, 8 * 1024 * 1024);
  if (!validDirectory({ rows, checks, policy })) return json({ error: "invalid directory" }, 400);
  let last;
  try {
    last = await readRecord(env.RELEASES, DIRECTORY_KEY);
    if (last && (!last.etag || !await validStoredDirectory(last.record))) {
      return json({ error: "directory history needs recovery" }, 409);
    }
  } catch (error) {
    if (error instanceof SyntaxError) return json({ error: "unreadable directory history" }, 409);
    throw error;
  }
  if (!await directoryCompatible(env, { rows, checks, policy }, null, last?.record)) {
    return json({ error: "directory deployment mismatch" }, 409);
  }
  if (last && (identity.run_id < last.record.run ||
      (identity.run_id === last.record.run && identity.run_attempt <= last.record.attempt))) {
    return json({ error: "stale or incomplete refresh" }, 409);
  }
  const data = { run: identity.run_id, attempt: identity.run_attempt, updated: new Date().toISOString(), rows, checks, policy };
  data.checksum = await directoryChecksum(data);
  if (!await writeRecord(env.RELEASES, DIRECTORY_KEY, data, last?.etag)) return json({ error: "concurrent refresh" }, 409);
  return json({ rows: rows.length, listed: checks.filter(check => check.listed).length, run: data.run });
}

async function directoryData(env, catalogue) {
  try {
    const data = (await readRecord(env.RELEASES, DIRECTORY_KEY))?.record;
    return await validStoredDirectory(data) && await directoryCompatible(env, data, catalogue) ? data : null;
  }
  catch { return null; } // The bundled directory stays available during storage outages.
}

async function applyAvailability(catalogue, env) {
  const data = await directoryData(env, catalogue);
  if (!data) return catalogue;
  const checks = new Map(data.checks.map(c => [c.source + "/" + c.target, c]));
  for (const pkg of catalogue.packages) {
    for (const [id, target] of Object.entries(pkg.targets)) {
      const check = checks.get(pkg.source + "/" + id);
      if (!check || check.listed === null || check.version !== target.version) continue;
      target.publicIndex = { listed: check.listed, sha256: check.inRelease, checked: data.updated, run: data.run, attempt: data.attempt };
    }
  }
  return catalogue;
}

// Read-only compatibility for December 2026 verification runs before #186.
// These pins are SHA-256 of packages.json at the exact recorded Platform revision.
// Neither release registration nor publication uses this lookup.
const historicalCommunityPolicies = new Map([
  ["16d2562cdd2dfdb56ed46100a8af1b5a4d960e67", "3af2b25f972965fddfe2b0f91d2a6f925a314f9a36a6428a553a8cd6b11a0f5b"],
  ["ce77b9c4ed29c68fcc9432e3474ae6e68177bcd2", "7efbfd3c0a082f3d42846f59e555da90981aed72925ef280a80a141dee92917f"],
  ["a43a03b61f481feee5bb9acd3e67ba087439a058", "7efbfd3c0a082f3d42846f59e555da90981aed72925ef280a80a141dee92917f"],
  ["476d6d16a6ec58b457661ad1732113b72a38fb71", "7efbfd3c0a082f3d42846f59e555da90981aed72925ef280a80a141dee92917f"],
  ["ba25ab4026d6c68763be808245ea24418305e562", "7efbfd3c0a082f3d42846f59e555da90981aed72925ef280a80a141dee92917f"],
]);

function communityPolicyDigest(record) {
  const { head_sha, platform_policy_sha256: verified } = record.verification;
  const stored = record.platform_policy_sha256;
  const pin = historicalCommunityPolicies.get(head_sha);
  if (verified === undefined && stored === undefined) return pin;
  if (typeof verified !== "string" || !/^[a-f0-9]{64}$/.test(verified) ||
      verified !== stored || (pin && pin !== verified)) return;
  return verified;
}

async function communityAssetsReady(env, record, channel, now) {
  let binaries;
  try {
    assertRelease(record);
    if (!Number.isSafeInteger(record.source_release_id) || record.source_release_id <= 0 ||
        record.source_release_tag !== sourceReleaseTag(record)) return false;
    canonicalAssets(record.source_assets);
    binaries = verifiedReleaseAssets(record);
    if (channel === "public") {
      if (record.sponsor_delay_hours && (record.sponsor_clock_pending ||
          parseUtc(record.public_after).getTime() > now ||
          parseUtc(record.public_after).getTime() - parseUtc(record.sponsor_published_at).getTime() < 168 * 3600000)) return false;
      return Number.isSafeInteger(record.public_release_id) && record.public_release_id > 0 &&
        JSON.stringify(canonicalAssets(record.verified_assets)) === JSON.stringify(binaries);
    }
  } catch { return false; }
  for (const asset of binaries) {
    const object = await env.RELEASES.head(asset.r2_key);
    if (!Number.isSafeInteger(object?.size) || object.size <= 0 ||
        checksumHex(object.checksums?.sha256) !== asset.sha256) return false;
  }
  return true;
}

// Expose only the public verification identity for an exact, active catalogue version.
// Community issues never reach this handler. No credentials or private asset paths leave it.
async function communityEvidence(env, view = "community") {
  const publicOnly = view !== "community";
  const inventory = view === "releases";
  const catalogue = await (await env.ASSETS.fetch(new Request("https://getpatched.dev/catalogue.json"))).json();
  const data = await directoryData(env, catalogue);
  if (!data) return json({ error: "directory unavailable" }, 503);
  const policy = await loadPlatformPolicy(env);
  const releases = [];
  let sponsorComplete = true;
  const now = Date.now();
  for (const [id, profile] of Object.entries(catalogue.targets)) {
    const target = repositoryTarget(profile.codename, profile.architecture);
    if (target.targetId !== id) continue;
    const observations = data.checks.filter(c => c.target === id && c.listed !== null);
    if (!observations.length) continue;
    for (const channel of publicOnly ? ["public"] : ["public", "early"]) {
      const checks = observations.filter(c => c.listed === (channel === "public"));
      const sponsor = channel === "early" && checks.some(c =>
        policy.packages[c.source].targets[id].releaseAccess.policy === "sponsor-first");
      // An all-negative observation can predate the first public build on this target.
      if (!checks.length && !inventory) continue;
      const key = repositoryCurrentKey(channel, target);
      const pointer = await readRecord(env.RELEASES, key);
      if (!pointer && !checks.length) continue;
      if (!pointer?.etag || pointer.record.inventory_pending) {
        if (inventory) throw Error("Public inventory is changing");
        if (sponsor) sponsorComplete = false;
        continue;
      }
      const snapshot = (await readRecord(env.RELEASES, snapshotKey(channel, pointer.record.id)))?.record;
      if (!snapshot || snapshot.id !== pointer.record.id || snapshot.channel !== channel ||
          (snapshot.suite || "focal") !== target.suite || (snapshot.architecture || "amd64") !== target.architecture) {
        if (inventory) throw Error("Public snapshot unavailable");
        if (sponsor) sponsorComplete = false;
        continue;
      }
      const inRelease = snapshot.files.find(f => f.path === "dists/" + target.suite + "/InRelease");
      if (channel === "public" && inRelease?.sha256 !== observations[0].inRelease) {
        if (inventory) throw Error("Directory refresh pending");
        continue;
      }
      if (channel === "early" && !(await activeSnapshotHealth(env, channel, snapshot.id, target.suite, target.architecture))?.healthy) {
        if (sponsor) sponsorComplete = false;
        continue;
      }
      const matches = [];
      let mirroredPublic = 0;
      for (const releaseId of snapshot.release_ids) {
        const record = (await readRecord(env.RELEASES, stateKey(releaseId)))?.record;
        // Early indexes also mirror public builds. Only exclusive builds need early evidence.
        if (sponsor && record?.id === releaseId && record.state === "public" && record.target_id === id) mirroredPublic++;
        if (!record || record.id !== releaseId || record.release_checks_passed !== true ||
            record.state !== (channel === "public" ? "public" : "sponsor-period") ||
            record.target_id !== id || !/^[0-9a-f]{40}$/.test(record.source_commit) ||
            !Number.isSafeInteger(record.verification?.run_id) || record.verification.run_id <= 0) continue;
        if (!await communityAssetsReady(env, record, channel, now)) continue;
        const policySha256 = communityPolicyDigest(record);
        if (!policySha256 || !/^[a-f0-9]{40}$/.test(record.verification.head_sha)) continue;
        const check = checks.find(c => record.repository === "getpatched/packaging-" + c.source &&
          record.tag === "getpatched/" + id + "/" + c.version);
        // Signed snapshots can retain multiple versions. Only the exact policy
        // version has current advisory evidence. Never transfer it to another tag.
        if (inventory && !check) {
          const source = packageName(record.repository);
          const prefix = "getpatched/" + id + "/";
          const version = record.tag.slice(prefix.length);
          if (!record.tag.startsWith(prefix) || !directoryVersion(version) ||
              observations.some(c => c.source === source && c.version === version) ||
              !record.required_assets.some(asset => asset.name.endsWith("_" + version + "_" + target.architecture + ".deb") ||
                asset.name.endsWith("_" + version + "_all.deb"))) continue;
          matches.push({ source, target: id, version, checked: data.updated,
            publishedAt: record.public_published_at, advisoryPackages: null });
          continue;
        }
        if (!check) continue;
        const candidate = catalogue.packages.find(pkg => pkg.source === check.source)?.targets[id];
        const configured = policy.packages[check.source]?.targets[id];
        if (!candidate || candidate.version !== check.version || !Array.isArray(candidate.cves) ||
            configured?.packageVersion !== check.version || !Array.isArray(configured.binaryPackages) ||
            !configured.binaryPackages.length || !configured.binaryPackages.every(name =>
              record.required_assets.some(asset => asset.name === name + "_" + check.version + "_" + target.architecture + ".deb" ||
                asset.name === name + "_" + check.version + "_all.deb"))) continue;
        const cves = publicOnly ? configured.targetCves : candidate.cves.filter(cve => configured.targetCves.includes(cve));
        const advisoryPackages = Object.fromEntries(cves.map(cve => [cve, configured.advisoryPackagesByCve
          ? configured.advisoryPackagesByCve[cve] : configured.advisoryPackages ?? configured.binaryPackages]));
        const proof = { source: check.source, target: id, version: check.version, advisoryPackages, binaries: configured.binaryPackages,
          policySha256, platformCommit: record.verification.head_sha,
          channel, commit: record.source_commit, run: record.verification.run_id, checked: data.updated };
        if (inventory) proof.publishedAt = record.public_published_at;
        if (channel === "early") {
          if (!record.sponsor_publication_complete || record.sponsor_clock_pending ||
              record.sponsor_delay_hours !== 168 || !record.sponsor_published_at || !record.public_after) continue;
          const start = parseUtc(record.sponsor_published_at).getTime();
          const until = parseUtc(record.public_after).getTime();
          if (start > now || until <= now || until - start !== 168 * 3600000) continue;
          proof.until = new Date(until).toISOString();
        }
        matches.push(proof);
      }
      const unchanged = (await readRecord(env.RELEASES, key))?.etag === pointer.etag;
      if (inventory && (!unchanged || matches.length !== snapshot.release_ids.length)) throw Error("Incomplete snapshot");
      if (sponsor && (!unchanged || matches.length + mirroredPublic !== snapshot.release_ids.length)) sponsorComplete = false;
      if (unchanged) releases.push(...matches);
    }
  }
  if (publicOnly) {
    const identity = r => r.source + "/" + r.target + "/" + r.version;
    const verified = new Set(releases.map(identity));
    const missing = data.checks.filter(c => c.listed && !verified.has(identity(c)))
      .map(c => ({ ...c, cves: policy.packages[c.source].targets[c.target].targetCves }));
    return { catalogue, releases, missing };
  }
  return json({ releases, sponsorComplete });
}

// Use the same signed-index and active-snapshot join as the public media pages.
// Only expose public display fields. A directory refresh is not a publication.
async function publicReleases(env) {
  const { catalogue, releases, missing } = await communityEvidence(env, "releases");
  if (!catalogue || missing.length) throw Error("Incomplete public inventory");
  const seen = new Set();
  const builds = releases.map(({ source, target, version, advisoryPackages, publishedAt, checked }) => {
    const key = source + "/" + target + "/" + version;
    const published = parseUtc(publishedAt);
    if (seen.has(key) || published > parseUtc(checked) || published.getTime() > Date.now()) {
      throw Error("Ambiguous public inventory");
    }
    seen.add(key);
    const { distribution, releaseVersion, architecture } = catalogue.targets[target];
    const build = { source, target, version, publishedAt: published.toISOString(), distribution, releaseVersion, architecture };
    if (advisoryPackages === null) return { ...build, cves: null };
    const entry = catalogue.packages.find(pkg => pkg.source === source).targets[target];
    const cves = Object.keys(advisoryPackages);
    if (!cves.length || cves.length !== entry.cves.length || cves.some(id => !entry.cves.includes(id) ||
        !entry.vulnerabilities.some(v => v.id === id && v.patched === true))) {
      throw Error("Unconfirmed patch scope");
    }
    return { ...build, cves };
  });
  return json({ releases: builds.sort((a, b) => b.publishedAt.localeCompare(a.publishedAt)) });
}

async function currentMedia(env, rejected) {
  const { catalogue, releases, missing } = await communityEvidence(env, "media");
  if (!catalogue) throw Error("No verified public inventory");
  return plan(catalogue, releases, rejected, missing);
}

function normalizedMediaPath(path) {
  return path.replace(/^\/vulnerabilities\/CVE-(?=\d)/, "/vulnerabilities/cve-");
}

async function serveMedia(request, url, env) {
  const write = url.pathname.match(/^\/internal\/media\/([a-f0-9]{64})\/(light|dark)$/);
  if (write && request.method === "PUT") {
    const identity = await githubActionsIdentity(request, env, "media");
    if (identity?.workflow !== "media") return json({ error: "media workflow required" }, 401);
    const item = (await currentMedia(env)).find(i => i.key === write[1]);
    if (!item) return json({ error: "stale media input" }, 409);
    const body = await readBoundedJson(request, 10 * 1024 * 1024);
    return uploadKit(env.RELEASES, item, write[2], body);
  }
  if (!["GET", "HEAD"].includes(request.method)) return null;
  const head = request.method === "HEAD";
  const path = normalizedMediaPath(url.pathname);
  if (path === "/api/media") {
    const rejected = [];
    const items = await available(env.RELEASES, await currentMedia(env, rejected));
    if (url.searchParams.get("render") === "1") {
      const candidates = items.map(({ key, path, scope, builds, patches, record, art, themes }) =>
        ({ key, path, scope, builds, patches, record, art, themes }));
      return json({ renderer, candidates, rejected });
    }
    return json({ renderer, items: items.filter(item => item.themes.length) });
  }
  const route = path.match(/^(.+)\/social\/(light|dark)\/((?:facebook|x|instagram|square|tiktok)\.png|kit\.zip)$/);
  const items = await currentMedia(env);
  const item = items.find(i => i.path === (route ? route[1] : path));
  if (!item) return notFoundJson(request);
  if (route) {
    const versions = url.searchParams.getAll("v");
    if (versions.length && (versions.length !== 1 || versions[0] !== item.key)) return notFoundJson(request);
    return download(env.RELEASES, item, route[2], route[3], head);
  }
  const theme = url.searchParams.get("theme") === "dark" ? "dark" : "light";
  const ready = (await available(env.RELEASES, items)).filter(i => i.themes.length);
  const page = ready.find(i => i.path === path);
  if (!page) return notFoundJson(request);
  return mediaPage(page, theme, request.method, new Set(ready.map(i => i.path)));
}

async function previewFor(env, path, theme) {
  if (!env.RELEASES || !env.ASSETS) return null;
  try {
    const items = await currentMedia(env);
    const matches = items.filter(item => item.path === path ||
      (path.startsWith("/patches/") && item.scope === "patch" && item.path.endsWith(path)));
    if (matches.length !== 1) return null;
    const [item] = matches;
    const ready = await hasTheme(env.RELEASES, item, theme);
    const verified = ready || await hasTheme(env.RELEASES, item, theme === "dark" ? "light" : "dark");
    return { item, theme, ready, verified };
  } catch { return null; }
}

export default {
  async fetch(request, env, context) {
    const url = new URL(request.url);
    if (url.hostname === "getpatched.dev" && (url.pathname === "/api/media" ||
        url.pathname.startsWith("/internal/media/") || url.pathname.startsWith("/packages/") ||
        url.pathname.startsWith("/vulnerabilities/") && url.pathname.includes("/social/"))) {
      try {
        const response = await serveMedia(request, url, env);
        if (!response) return new Response(null, { status: 405 });
        return request.method === "HEAD" ? new Response(null, response) : response;
      } catch (error) { return json({ error: "media unavailable" }, error.status || 503); }
    }
    if (request.method === "GET" && url.pathname === "/account") {
      if (!env.ASSETS) return new Response("account page is not configured", { status: 503 });
      return env.ASSETS.fetch(request);
    }
    if (url.hostname === "getpatched.dev" && url.pathname === "/internal/recipe-directory" && request.method === "POST") {
      try { return await refreshDirectory(request, env); }
      catch (error) { return json({ error: "directory refresh failed" }, error.status || 503); }
    }
    if (url.hostname === "getpatched.dev" && ["GET", "HEAD"].includes(request.method)) {
      const respond = response => request.method === "HEAD" ? new Response(null, response) : response;
      if (url.pathname === "/packages") {
        return Response.redirect("https://getpatched.dev/releases" + url.search + "#catalogue", 302);
      }
      if (url.pathname === "/api/public-releases") {
        try { return respond(await publicReleases(env)); }
        catch { return respond(json({ error: "public releases unavailable" }, 503)); }
      }
      if (url.pathname === "/api/community-evidence") {
        try { return respond(await communityEvidence(env)); }
        catch { return respond(json({ error: "community evidence unavailable" }, 503)); }
      }
      if (url.pathname === "/recipes.json") {
        const data = await directoryData(env);
        if (data) {
          const response = json(data.rows);
          response.headers.set("x-getpatched-directory-run", String(data.run));
          response.headers.set("x-getpatched-directory-attempt", String(data.attempt));
          return respond(response);
        }
      }
      if (url.pathname === "/catalogue.json" && env.ASSETS) {
        try {
          const response = await env.ASSETS.fetch(new Request(url));
          if (response.status === 404 || response.headers.get("content-type")?.includes("text/html")) return notFoundJson(request);
          if (!response.ok) throw new Error("Missing catalogue asset");
          const catalogue = await response.json();
          if (catalogue?.schemaVersion !== 3 || !Array.isArray(catalogue.packages) || !catalogue.targets) throw new Error("Invalid catalogue");
          return respond(json(await applyAvailability(catalogue, env)));
        } catch { return respond(json({ error: "catalogue_unavailable" }, 503)); }
      }
    }
    const recordPath = normalizedMediaPath(url.pathname);
    // Prefer live themed previews, with a static fallback for recipe-only HTML.
    const themed = url.searchParams.has("theme");
    const renderRecord = () => handleSecurityPage(request, env, async path => {
      if (url.hostname !== "getpatched.dev") return null;
      const theme = url.searchParams.get("theme") === "dark" ? "dark" : "light";
      return previewFor(env, path, theme);
    });
    const preview = themed ? await renderRecord() : null;
    if (preview && preview.status !== 404) return preview;
    if (url.hostname === "getpatched.dev" && env.ASSETS && ["GET", "HEAD"].includes(request.method) &&
        /^\/(patches|vulnerabilities)\/[a-z0-9-]+$/.test(recordPath)) {
      try {
        const asset = recordPath === url.pathname ? request : new Request(new URL(recordPath, url), request);
        const page = await env.ASSETS.fetch(asset);
        if (page.status === 304) return page;
        if (page.ok && page.headers.get("content-type")?.includes("text/html")) return page;
      } catch {
        // Fall through to the catalogue renderer when static assets are unavailable.
      }
    }
    const securityPage = preview || await renderRecord();
    if (securityPage) return securityPage;
    if (request.method === "GET" && url.pathname === "/api/me") {
      try { return await accountStatus(request, env); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    if (request.method === "POST" && url.pathname === "/internal/r2-self-test") {
      try { return await verifyR2Binding(request, env); }
      catch { return json({ error: "R2 storage self-test failed", stage: "unexpected" }, 502); }
    }
    if (request.method === "GET" && url.pathname === "/auth/github") return beginGithubLogin(request, env);
    if (request.method === "GET" && url.pathname === "/auth/github/callback") {
      try { return await githubLoginCallback(request, env); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 502); }
    }
    if (request.method === "POST" && url.pathname === "/api/logout") {
      try { return await logout(request, env); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    if (request.method === "GET" && url.pathname === "/api/device-tokens") {
      try { return await listDeviceTokens(request, env); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    if (request.method === "POST" && url.pathname === "/api/device-tokens") {
      try { return await issueDeviceToken(request, env); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    const sponsorPublishRoute = url.pathname.match(/^\/internal\/releases\/([^/]+)\/publish-sponsor$/);
    if (request.method === "POST" && sponsorPublishRoute) {
      let id;
      try { id = decodeURIComponent(sponsorPublishRoute[1]); }
      catch { return json({ error: "invalid path encoding" }, 400); }
      try { return await beginSponsorPublication(request, env, id); }
      catch (error) { return releaseStorageError(error, "sponsor publication", 500); }
    }
    const publishNowRoute = url.pathname.match(/^\/internal\/releases\/([^/]+)\/publish-now$/);
    if (request.method === "POST" && publishNowRoute) {
      let id;
      try { id = decodeURIComponent(publishNowRoute[1]); }
      catch { return json({ error: "invalid path encoding" }, 400); }
      try { return await publishImmediateRelease(request, env, id); }
      catch (error) { return releaseGithubRetry(error, "binary publication check") || releaseStorageError(error, "binary publication", 502); }
    }
    const publishSourcesRoute = url.pathname.match(/^\/internal\/releases\/([^/]+)\/publish-sources$/);
    if (request.method === "POST" && publishSourcesRoute) {
      let id;
      try { id = decodeURIComponent(publishSourcesRoute[1]); }
      catch { return json({ error: "invalid path encoding" }, 400); }
      try { return await publishPublicSources(request, env, id); }
      catch (error) { return releaseGithubRetry(error, "source publication check") || releaseStorageError(error, "source publication", 502); }
    }
    const sourceAssetRoute = url.pathname.match(/^\/internal\/releases\/([^/]+)\/source-assets\/([^/]+)$/);
    if (request.method === "PUT" && sourceAssetRoute) {
      let id;
      try { id = decodeURIComponent(sourceAssetRoute[1]); }
      catch { return json({ error: "invalid path encoding" }, 400); }
      let name;
      try { name = decodeURIComponent(sourceAssetRoute[2]); }
      catch { return json({ error: "invalid asset name encoding" }, 400); }
      try { return await uploadReleaseAsset(request, env, id, name, "source"); }
      catch (error) { return releaseStorageError(error, "asset upload", 500); }
    }
    const snapshotUploadRoute = url.pathname.match(/^\/internal\/repository-snapshots\/(public|early)\/([^/]+)\/files\/(.+)$/);
    if (request.method === "PUT" && snapshotUploadRoute) {
      try { return await finishSnapshotRequest(context, uploadRepositorySnapshotFile(request, env, snapshotUploadRoute[1], snapshotUploadRoute[2], snapshotUploadRoute[3])); }
      catch (error) { return snapshotJsonError(error, 500); }
    }
    const snapshotBuildFileRoute = url.pathname.match(/^\/internal\/repository-snapshot-builds\/(public|early)\/([^/]+)\/files\/(.+)$/);
    if (["GET", "HEAD", "PUT"].includes(request.method) && snapshotBuildFileRoute) {
      const [, channel, id, encodedPath] = snapshotBuildFileRoute;
      try {
        if (request.method === "PUT") return await finishSnapshotRequest(context, uploadRepositorySnapshotBuildFile(request, env, channel, id, encodedPath));
        return await readRepositorySnapshotBuild(request, env, channel, id, encodedPath);
      } catch (error) { return snapshotJsonError(error, 500); }
    }
    const snapshotBuildManifestRoute = url.pathname.match(/^\/internal\/repository-snapshot-builds\/(public|early)\/([^/]+)$/);
    if (request.method === "GET" && snapshotBuildManifestRoute) {
      const [, channel, id] = snapshotBuildManifestRoute;
      try {
        return await readRepositorySnapshotBuild(request, env, channel, id, "manifest.json");
      } catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    const snapshotBuildRegistrationRoute = url.pathname.match(/^\/internal\/repository-snapshot-builds\/(public|early)$/);
    if (request.method === "POST" && snapshotBuildRegistrationRoute) {
      try { return await finishSnapshotRequest(context, registerRepositorySnapshotBuild(request, env, snapshotBuildRegistrationRoute[1])); }
      catch (error) { return snapshotJsonError(error, 500); }
    }
    const snapshotActivationRoute = url.pathname.match(/^\/internal\/repository-snapshots\/(public|early)\/([^/]+)\/(activate|rollback)$/);
    if (request.method === "POST" && snapshotActivationRoute) {
      const [, channel, id, operation] = snapshotActivationRoute;
      try { return await finishSnapshotRequest(context, activateRepositorySnapshot(request, env, channel, id, operation === "rollback")); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    const snapshotSigningStateRoute = url.pathname.match(/^\/internal\/repository-snapshots\/(public|early)\/([^/]+)\/signing-state$/);
    if (request.method === "GET" && snapshotSigningStateRoute) {
      try { return await readSnapshotSigningState(request, env, snapshotSigningStateRoute[1], snapshotSigningStateRoute[2]); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    const snapshotRegistrationRoute = url.pathname.match(/^\/internal\/repository-snapshots\/(public|early)$/);
    if (request.method === "POST" && snapshotRegistrationRoute) {
      try { return await finishSnapshotRequest(context, registerRepositorySnapshot(request, env, snapshotRegistrationRoute[1])); }
      catch (error) { return snapshotJsonError(error, 500); }
    }
    if (request.method === "POST" && ["/internal/repository-snapshots/retention", "/internal/repository-snapshots/target/retention"].includes(url.pathname)) {
      try { return await finishSnapshotRequest(context, pruneRepositorySnapshots(request, env, url.pathname.endsWith("/target/retention"))); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    const snapshotInventoryRoute = url.pathname.match(/^\/internal\/repository-snapshots\/(public|early)\/releases$/);
    if (request.method === "GET" && snapshotInventoryRoute) {
      try { return await listSnapshotReleases(request, env, snapshotInventoryRoute[1]); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    const snapshotAssetRoute = url.pathname.match(/^\/internal\/repository-snapshots\/(public|early)\/releases\/([^/]+)\/assets\/([^/]+)$/);
    if (["GET", "HEAD"].includes(request.method) && snapshotAssetRoute) {
      let id;
      let name;
      try { id = decodeURIComponent(snapshotAssetRoute[2]); name = decodeURIComponent(snapshotAssetRoute[3]); }
      catch { return json({ error: "invalid path encoding" }, 400); }
      try { return await readSnapshotReleaseAsset(request, env, snapshotAssetRoute[1], id, name); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    const revokeRoute = url.pathname.match(/^\/api\/device-tokens\/([a-f0-9]{64})\/revoke$/);
    if (request.method === "POST" && revokeRoute) {
      try { return await revokeDeviceToken(request, env, revokeRoute[1]); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    const earlyAssetRoute = url.pathname.match(/^\/early\/releases\/([^/]+)\/assets\/([^/]+)$/);
    if (["GET", "HEAD"].includes(request.method) && earlyAssetRoute) {
      let id;
      let name;
      try {
        id = decodeURIComponent(earlyAssetRoute[1]);
        name = decodeURIComponent(earlyAssetRoute[2]);
      } catch { return json({ error: "invalid path encoding" }, 400); }
      try { return await serveEarlyAsset(request, env, id, name); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    const poolRoute = url.pathname.match(/^\/pool\/(.+)$/);
    if (["GET", "HEAD"].includes(request.method) && poolRoute) {
      let path;
      try { path = decodeURIComponent(poolRoute[1]); }
      catch { return json({ error: "invalid repository path encoding" }, 400); }
      const channel = url.hostname === "early.getpatched.dev" ? "early" : "public";
      try { return await servePoolAsset(request, env, `pool/${path}`, channel); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    const repositoryFileRoute = url.pathname.match(/^\/dists\/(.+)$/);
    if (["GET", "HEAD"].includes(request.method) && repositoryFileRoute) {
      let path;
      try { path = `dists/${decodeURIComponent(repositoryFileRoute[1])}`; }
      catch { return json({ error: "invalid repository metadata path encoding" }, 400); }
      const channel = new URL(request.url).hostname === "early.getpatched.dev" ? "early" : "public";
      try { return await serveRepositoryFile(request, env, channel, path); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    if (["GET", "HEAD"].includes(request.method) && url.pathname === "/getpatched-archive-keyring.gpg") {
      try { return await serveRepositoryFile(request, env, "public", "getpatched-archive-keyring.gpg"); }
      catch (error) { return json({ error: String(error.message || error) }, error.status || 500); }
    }
    if (request.method === "POST" && url.pathname === "/webhooks/github/sponsorship") {
      return acceptSponsorWebhook(request, env, context);
    }
    const assetRoute = url.pathname.match(/^\/internal\/releases\/([^/]+)\/assets\/([^/]+)$/);
    if (request.method === "PUT" && assetRoute) {
      let id;
      let name;
      try {
        id = decodeURIComponent(assetRoute[1]);
        name = decodeURIComponent(assetRoute[2]);
      } catch {
        return json({ error: "invalid path encoding" }, 400);
      }
      try { return await uploadReleaseAsset(request, env, id, name); }
      catch (error) { return releaseStorageError(error, "asset upload", 422); }
    }
    if (request.method === "POST" && ["/internal/releases", "/internal/releases/replay"].includes(url.pathname)) {
      try { return await registerRelease(request, env, { replayOnly: url.pathname.endsWith("/replay") }); }
      catch (error) {
        return releaseGithubRetry(error, "release provenance check") || releaseStorageError(error, "registration", 400);
      }
    }
    if (url.pathname.startsWith("/api/")) {
      if (url.pathname.endsWith(".json")) return notFoundJson(request);
      return json({ error: "not found" }, 404);
    }
    if (env.ASSETS) {
      const asset = await env.ASSETS.fetch(request);
      if (url.pathname.endsWith(".json") && (asset.status === 404 || asset.headers.get("content-type")?.includes("text/html"))) {
        return notFoundJson(request);
      }
      return asset;
    }
    if (url.pathname.endsWith(".json")) return notFoundJson(request);
    return json({ error: "not found" }, 404);
  },
  async scheduled(event, env) {
    const now = new Date();
    if (event.cron === "*/15 * * * *") {
      await reconcileSponsors(env, now);
    } else {
      await reconcileScheduledRelease(env, now);
    }
  },
};

export { assertRelease, beginSponsorPublication, canonicalAssets, findDraftRelease, fetchSponsorSnapshot, githubActionsIdentity, hasActiveSponsorship, immutableReleaseDataMatches, parseUtc, publishAssets, publishSourceAssets, publishImmediateRelease, publishOne, publishPublicSources, readFreshSponsorSnapshot, reconcile, reconcileScheduledRelease, reconcileSponsors, recordSponsorRevocation, releaseAssets, requireImmutableReleasesEnabled, requireSourceTagProtection, updateState, verifyGithubSignature, verifyPackageRun, verifySignedSourceTag, verifySourceReleaseTag };
