const channel = {
  "policy": "sponsor-first",
  "sponsorDelayHours": 168,
  "sponsorEligibility": "any-active-individual-github-sponsorship-tier",
  "restrictionScope": "official-binary-channel-only",
  "credentialSharingAllowed": false,
  "binaryRights": "applicable-component-licenses",
  "sourceAndNotices": "public-throughout",
  "termsFile": "LICENSES/GETPATCHED-CHANNEL-1.md",
  "termsSha256": "b1ae5a6d5114850bc45070b3b0013e3703680979b2bc3dbdd996e8b10989f5a5"
};

function useChannel(config) {
  delete config.licenses.earlyBinary;
  config.licenses.channel = channel;
  for (const pkg of Object.values(config.packages)) {
    for (const target of Object.values(pkg.targets)) target.releaseAccess = channel;
  }
}

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, createHmac, generateKeyPairSync, sign as signJwt, verify as verifyJwt } from "node:crypto";
import gateway, { assertRelease, beginSponsorPublication, canonicalAssets, findDraftRelease, fetchSponsorSnapshot, githubActionsIdentity, hasActiveSponsorship, immutableReleaseDataMatches, parseUtc, publishAssets, publishSourceAssets, publishOne, readFreshSponsorSnapshot, reconcile, reconcileScheduledRelease, reconcileSponsors, releaseAssets, requireImmutableReleasesEnabled, requireSourceTagProtection, updateState, verifyGithubSignature, verifyPackageRun, verifySignedSourceTag, verifySourceReleaseTag } from "../src/index.js";

const TEST_RELEASE_TAG_SIGNER = "getpatched-release-maintainer";
const fakeAssetId = (name) => Number.parseInt(createHash("sha256").update(name).digest("hex").slice(0, 12), 16);
const recentSnapshotStamp = (minutes) => new Date(Date.now() - minutes * 60_000).toISOString().slice(0, 19).replace(/[-:]/g, "");


class MemoryBucket {
  constructor(entries = {}) {
    this.entries = new Map(Object.entries(entries).map(([key, value]) => [key, { value, etag: `seed-${key}` }]));
  }
  async get(key) {
    const entry = this.entries.get(key);
    if (!entry) return null;
    return { etag: entry.etag, json: async () => structuredClone(entry.value) };
  }
  async put(key, body, options) {
    const current = this.entries.get(key);
    if (options.onlyIf.etagMatches && current?.etag !== options.onlyIf.etagMatches) return null;
    if (options.onlyIf.etagDoesNotMatch === "*" && current) return null;
    const value = JSON.parse(body);
    const next = { value, etag: `etag-${Math.random()}` };
    this.entries.set(key, next);
    return next;
  }
  async list({ prefix, cursor, limit = 1000 }) {
    const objects = [...this.entries.entries()].filter(([key]) => key.startsWith(prefix))
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, entry]) => ({ key, etag: entry.etag }));
    const start = cursor ? Number(cursor) : 0;
    const page = objects.slice(start, start + limit);
    const truncated = start + limit < objects.length;
    return { objects: page, truncated, ...(truncated ? { cursor: String(start + limit) } : {}) };
  }
}

class MemoryR2SelfTestBucket {
  constructor({ tamperRead = false, collide = false } = {}) {
    this.objects = new Map();
    this.tamperRead = tamperRead;
    this.collide = collide;
  }
  async put(key, body, options) {
    if (this.collide) {
      this.objects.set(key, {
        size: 8,
        checksums: { sha256: new Uint8Array(32).buffer },
        customMetadata: { purpose: "unrelated-object", nonce: "another-writer" },
        bytes: new TextEncoder().encode("occupied"),
      });
      return null;
    }
    if (options.onlyIf.etagDoesNotMatch === "*" && this.objects.has(key)) return null;
    const bytes = Uint8Array.from(body);
    const metadata = {
      size: bytes.byteLength,
      checksums: { sha256: options.sha256 },
      customMetadata: options.customMetadata,
      httpMetadata: options.httpMetadata,
    };
    this.objects.set(key, { ...metadata, bytes });
    return metadata;
  }
  async head(key) {
    const object = this.objects.get(key);
    if (!object) return null;
    const { bytes, ...metadata } = object;
    return metadata;
  }
  async get(key) {
    const object = this.objects.get(key);
    if (!object) return null;
    let bytes = object.bytes;
    if (this.tamperRead) bytes = Uint8Array.from([...bytes].map((byte, index) => index === 0 ? byte ^ 1 : byte));
    return { ...object, arrayBuffer: async () => bytes.slice().buffer };
  }
  async delete(key) { this.objects.delete(key); }
}

function signedOidcToken(privateKey, overrides = {}, signatureKey = privateKey, keyId = "test-key") {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", kid: keyId })).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const claims = Buffer.from(JSON.stringify({
    iss: "https://token.actions.githubusercontent.com", aud: "getpatched-release-gateway",
    exp: now + 120, iat: now, nbf: now - 1, jti: "test-jti-12345678",
    repository: "getpatched/platform", repository_id: "1433070541", repository_owner: "getpatched",
    repository_visibility: "public", event_name: "workflow_run", ref: "refs/heads/main",
    workflow_ref: "getpatched/platform/.github/workflows/private-staging.yml@refs/heads/main",
    runner_environment: "github-hosted", environment: "getpatched-signing", run_id: "40210000000", run_attempt: 1,
    ...overrides,
  })).toString("base64url");
  const input = `${header}.${claims}`;
  return `${input}.${signJwt("RSA-SHA256", Buffer.from(input), signatureKey).toString("base64url")}`;
}

test("GitHub Actions OIDC accepts only signed tokens from the protected staging workflow", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "test-key", use: "sig", alg: "RS256" };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => String(url).includes("/.well-known/jwks") ? Response.json({ keys: [jwk] }) : Response.json({});
  try {
    const identity = await githubActionsIdentity(new Request("https://worker.test", {
      headers: { authorization: `Bearer ${signedOidcToken(privateKey, { run_attempt: "1" })}` },
    }), {});
    assert.deepEqual(identity, { type: "github-actions", run_id: 40210000000, run_attempt: 1, environment: "getpatched-signing", workflow: "private-staging" });
    const r2Identity = await githubActionsIdentity(new Request("https://worker.test", {
      headers: { authorization: `Bearer ${signedOidcToken(privateKey, {
        workflow_ref: "getpatched/platform/.github/workflows/r2-storage-self-test.yml@refs/heads/main",
        event_name: "workflow_dispatch", environment: "getpatched-index-build",
      })}` },
    }), {});
    assert.deepEqual(r2Identity, { type: "github-actions", run_id: 40210000000, run_attempt: 1, environment: "getpatched-index-build", workflow: "r2-storage-self-test" });
    const r2WrongEnvironment = signedOidcToken(privateKey, {
      workflow_ref: "getpatched/platform/.github/workflows/r2-storage-self-test.yml@refs/heads/main",
      event_name: "workflow_dispatch", environment: "getpatched-signing",
    });
    assert.equal(await githubActionsIdentity(new Request("https://worker.test", { headers: { authorization: `Bearer ${r2WrongEnvironment}` } }), {}), null);
    const r2WrongEvent = signedOidcToken(privateKey, {
      workflow_ref: "getpatched/platform/.github/workflows/r2-storage-self-test.yml@refs/heads/main",
      event_name: "schedule", environment: "getpatched-index-build",
    });
    assert.equal(await githubActionsIdentity(new Request("https://worker.test", { headers: { authorization: `Bearer ${r2WrongEvent}` } }), {}), null);
    const wrongEnvironment = signedOidcToken(privateKey, { environment: "unprotected" });
    assert.equal(await githubActionsIdentity(new Request("https://worker.test", { headers: { authorization: `Bearer ${wrongEnvironment}` } }), {}), null);
    const missingEnvironment = signedOidcToken(privateKey, { environment: undefined });
    assert.equal(await githubActionsIdentity(new Request("https://worker.test", { headers: { authorization: `Bearer ${missingEnvironment}` } }), {}), null);
    const wrongWorkflow = signedOidcToken(privateKey, { workflow_ref: "getpatched/platform/.github/workflows/package-verification.yml@refs/heads/main" });
    assert.equal(await githubActionsIdentity(new Request("https://worker.test", { headers: { authorization: `Bearer ${wrongWorkflow}` } }), {}), null);
    const wrongAudience = signedOidcToken(privateKey, { aud: "other-service" });
    assert.equal(await githubActionsIdentity(new Request("https://worker.test", { headers: { authorization: `Bearer ${wrongAudience}` } }), {}), null);
    const { privateKey: attackerKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const forged = signedOidcToken(privateKey, {}, attackerKey);
    assert.equal(await githubActionsIdentity(new Request("https://worker.test", { headers: { authorization: `Bearer ${forged}` } }), {}), null);
  } finally { globalThis.fetch = originalFetch; }
});

test("protected R2 self-test writes, verifies and removes its uniquely scoped diagnostic object", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const keyId = "r2-self-test-oidc";
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: keyId, use: "sig", alg: "RS256" };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => String(url).includes("/.well-known/jwks") ? Response.json({ keys: [jwk] }) : Response.json({});
  const workflowClaims = {
    workflow_ref: "getpatched/platform/.github/workflows/r2-storage-self-test.yml@refs/heads/main",
    event_name: "workflow_dispatch", environment: "getpatched-index-build",
  };
  const authorization = `Bearer ${signedOidcToken(privateKey, workflowClaims, privateKey, keyId)}`;
  try {
    const bucket = new MemoryR2SelfTestBucket();
    const result = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/r2-self-test", {
      method: "POST", headers: { authorization },
    }), { RELEASES: bucket });
    assert.equal(result.status, 200);
    const report = await result.json();
    assert.equal(report.ok, true);
    assert.equal(report.operation, "write-read-delete");
    assert.equal(report.run_id, 40210000000);
    assert.equal(report.cleaned, true);
    assert.match(report.sha256, /^[a-f0-9]{64}$/);
    assert.equal(bucket.objects.size, 0, "the temporary diagnostic object is deleted after readback");

    const tamperedBucket = new MemoryR2SelfTestBucket({ tamperRead: true });
    const tampered = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/r2-self-test", {
      method: "POST", headers: { authorization },
    }), { RELEASES: tamperedBucket });
    assert.equal(tampered.status, 502);
    assert.equal((await tampered.json()).cleaned, true);
    assert.equal(tamperedBucket.objects.size, 0, "failed readback is still cleaned up");

    const collisionBucket = new MemoryR2SelfTestBucket({ collide: true });
    const collision = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/r2-self-test", {
      method: "POST", headers: { authorization },
    }), { RELEASES: collisionBucket });
    assert.equal(collision.status, 502);
    const collisionReport = await collision.json();
    assert.equal(collisionReport.stage, "unique-write");
    assert.equal(collisionReport.cleaned, true, "a create-only collision means this self-test wrote nothing");
    assert.equal(collisionReport.object_key, null);
    assert.equal(collisionBucket.objects.size, 1, "the test never deletes an object it did not create");

    const wrongWorkflow = `Bearer ${signedOidcToken(privateKey, {
      ...workflowClaims,
      workflow_ref: "getpatched/platform/.github/workflows/package-verification.yml@refs/heads/main",
    }, privateKey, keyId)}`;
    const denied = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/r2-self-test", {
      method: "POST", headers: { authorization: wrongWorkflow },
    }), { RELEASES: bucket });
    assert.equal(denied.status, 401);
    assert.equal(bucket.objects.size, 0);
    const unavailable = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/r2-self-test", {
      method: "POST", headers: { authorization },
    }), {});
    assert.equal(unavailable.status, 503);
  } finally { globalThis.fetch = originalFetch; }
});

test("APT snapshot inventory and gated package export require the dedicated signing workflow and verify R2 bytes", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const keyId = "snapshot-export-test";
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: keyId, use: "sig", alg: "RS256" };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => String(url).includes("/.well-known/jwks") ? Response.json({ keys: [jwk] }) : Response.json({});
  const bytes = Buffer.from("private gated package bytes");
  const digest = createHash("sha256").update(bytes).digest("hex");
  const id = "libxml2-2-9-10-getpatched1";
  const objectKey = `staging/${id}/${digest}`;
  const gated = {
    id, state: "sponsor-period", repository: "getpatched/packaging-libxml2", tag: "getpatched/2.9.10-getpatched1",
    source_commit: "c".repeat(40), release_checks_passed: true, sponsor_delay_hours: 168,
    sponsor_publication_complete: true, public_after: new Date(Date.now() + 86400000).toISOString(),
    required_assets: [{ name: "libxml2_amd64.deb", sha256: digest, r2_key: objectKey }],
    source_assets: [{ name: "libxml2_2.9.10.dsc", sha256: "d".repeat(64), r2_key: `staging/${id}/source/${"d".repeat(64)}` }],
  };
  const debianId = "tiff-4-5-0-getpatched1";
  const debianRelease = {
    ...gated, id: debianId, target_id: "debian-bookworm-amd64", state: "public",
    repository: "getpatched/packaging-tiff", tag: "getpatched/4.5.0-getpatched1", sponsor_delay_hours: 0,
    sponsor_publication_complete: undefined, public_after: undefined,
    required_assets: [{ name: "libtiff-tools_amd64.deb", sha256: digest, r2_key: `staging/${debianId}/${digest}` }],
    source_assets: [{ name: "tiff_4.5.0.dsc", sha256: "e".repeat(64), r2_key: `staging/${debianId}/source/${"e".repeat(64)}` }],
  };
  const jammyId = "libgit2-jammy-public";
  const jammyRelease = {
    ...debianRelease, id: jammyId, target_id: "ubuntu-jammy-amd64",
    repository: "getpatched/packaging-libgit2", tag: "getpatched/jammy-1.1.0+getpatched1",
    required_assets: [{ name: "libgit2_amd64.deb", sha256: digest, r2_key: `staging/${jammyId}/${digest}` }],
    source_assets: [{ name: "libgit2_1.1.0.dsc", sha256: "f".repeat(64), r2_key: `staging/${jammyId}/source/${"f".repeat(64)}` }],
  };
  const bucket = new MemorySnapshotBucket({
    [`release-state/${id}.json`]: gated,
    [`release-state/${debianId}.json`]: debianRelease,
    [`release-state/${jammyId}.json`]: jammyRelease,
    "repository-current/public.json": { id: "focal-20261025T120000-r1-public" },
  });
  bucket.blobs.set(objectKey, {
    size: bytes.length,
    checksums: { sha256: createHash("sha256").update(bytes).digest() },
    customMetadata: { releaseId: id, assetName: "libxml2_amd64.deb" },
    bytes,
  });
  const env = { RELEASES: bucket };
  const workflowClaims = {
    workflow_ref: "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main",
    event_name: "workflow_dispatch",
    environment: "getpatched-index-build",
  };
  const authorization = `Bearer ${signedOidcToken(privateKey, workflowClaims, privateKey, keyId)}`;
  const signerToken = `Bearer ${signedOidcToken(privateKey, { ...workflowClaims, environment: "getpatched-signing" }, privateKey, keyId)}`;
  try {
    const inventory = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/early/releases", { headers: { authorization } }), env);
    assert.equal(inventory.status, 200);
    const focalInventory = await inventory.json();
    assert.deepEqual(focalInventory.releases.map((entry) => entry.id), [id]);
    assert.equal(focalInventory.suite, "focal");
    const bookwormInventoryResponse = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/public/releases?suite=bookworm&architecture=amd64", { headers: { authorization } }), env);
    assert.equal(bookwormInventoryResponse.status, 200);
    const bookwormInventory = await bookwormInventoryResponse.json();
    assert.equal(bookwormInventory.suite, "bookworm");
    assert.equal(bookwormInventory.architecture, "amd64");
    assert.deepEqual(bookwormInventory.releases.map((entry) => entry.id), [debianId]);
    assert.equal(bookwormInventory.active_snapshot, null, "a Focal active pointer cannot be reported as Bookworm state");
    const jammyInventoryResponse = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/public/releases?suite=jammy&architecture=amd64", { headers: { authorization } }), env);
    assert.equal(jammyInventoryResponse.status, 200);
    const jammyInventory = await jammyInventoryResponse.json();
    assert.equal(jammyInventory.suite, "jammy");
    assert.equal(jammyInventory.architecture, "amd64");
    assert.deepEqual(jammyInventory.releases.map((entry) => entry.id), [jammyId]);
    const unsupportedTarget = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/public/releases?suite=bookworm&architecture=arm64", { headers: { authorization } }), env);
    assert.equal(unsupportedTarget.status, 400);
    const downloaded = await gateway.fetch(new Request(`https://repo.getpatched.dev/internal/repository-snapshots/early/releases/${id}/assets/libxml2_amd64.deb`, { headers: { authorization } }), env);
    assert.equal(downloaded.status, 200);
    assert.deepEqual(Buffer.from(await downloaded.arrayBuffer()), bytes);
    assert.equal(downloaded.headers.get("cache-control"), "private, no-store");
    const stagingToken = `Bearer ${signedOidcToken(privateKey, {}, privateKey, keyId)}`;
    const denied = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/early/releases", { headers: { authorization: stagingToken } }), env);
    assert.equal(denied.status, 401);
    const signerDenied = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/early/releases", { headers: { authorization: signerToken } }), env);
    assert.equal(signerDenied.status, 401, "the signing environment cannot access sponsor package bytes");

    bucket.blobs.get(objectKey).customMetadata.assetName = "unexpected.deb";
    const tampered = await gateway.fetch(new Request(`https://repo.getpatched.dev/internal/repository-snapshots/early/releases/${id}/assets/libxml2_amd64.deb`, { headers: { authorization } }), env);
    assert.equal(tampered.status, 502);
  } finally { globalThis.fetch = originalFetch; }
});

test("unsigned snapshot build storage separates index-builder writes from signer reads", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const keyId = "snapshot-build-storage-test";
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: keyId, use: "sig", alg: "RS256" };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => String(url).includes("/.well-known/jwks") ? Response.json({ keys: [jwk] }) : Response.json({});
  const release = {
    id: "pilot", state: "public", repository: "getpatched/packaging-libarchive", tag: "getpatched/3.4.0-2ubuntu1.5+getpatched1",
    source_commit: "b".repeat(40), release_checks_passed: true, sponsor_delay_hours: 0,
    required_assets: [{ name: "libarchive_amd64.deb", sha256: "a".repeat(64), r2_key: `staging/pilot/${"a".repeat(64)}` }],
  };
  const bucket = new MemorySnapshotBucket({ "release-state/pilot.json": release });
  const env = { RELEASES: bucket };
  const workflowRef = "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main";
  const builderToken = `Bearer ${signedOidcToken(privateKey, { workflow_ref: workflowRef, event_name: "workflow_dispatch", environment: "getpatched-index-build" }, privateKey, keyId)}`;
  const signerToken = `Bearer ${signedOidcToken(privateKey, { workflow_ref: workflowRef, event_name: "workflow_dispatch", environment: "getpatched-signing" }, privateKey, keyId)}`;
  const contents = new Map([
    ["dists/focal/Release", "Origin: GetPatched\nSuite: focal\n"],
    ["dists/focal/main/binary-amd64/Packages", "Package: libarchive\n"],
    ["dists/focal/main/binary-amd64/Packages.gz", "gzip"],
    ["dists/focal/main/binary-amd64/Packages.xz", "xz"],
    ["dists/focal/main/source/Sources", "Package: libarchive\n"],
    ["dists/focal/main/source/Sources.gz", "gzip source"],
    ["dists/focal/main/source/Sources.xz", "xz source"],
  ]);
  const files = [...contents].map(([path, value]) => ({ path, size: Buffer.byteLength(value), sha256: createHash("sha256").update(value).digest("hex") }));
  const buildId = `focal-${recentSnapshotStamp(60)}-r40210000000-public`;
  const request = (authorization, url, method, body) => new Request(url, {
    method, headers: { authorization, ...(body === undefined ? {} : { "content-length": String(Buffer.byteLength(body)) }) }, body,
  });
  try {
    const register = await gateway.fetch(request(builderToken, "https://repo.getpatched.dev/internal/repository-snapshot-builds/public", "POST", JSON.stringify({ id: buildId, release_ids: ["pilot"], files })), env);
    assert.equal(register.status, 201);
    for (const [path, value] of contents) {
      const upload = await gateway.fetch(request(builderToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}/files/${path}`, "PUT", value), env);
      assert.equal(upload.status, 201, path);
    }
    const manifest = await gateway.fetch(request(signerToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}`, "GET"), env);
    assert.equal(manifest.status, 200);
    assert.equal((await manifest.json()).files.length, files.length);
    const read = await gateway.fetch(request(signerToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}/files/dists/focal/Release`, "GET"), env);
    assert.equal(read.status, 200);
    assert.equal(await read.text(), contents.get("dists/focal/Release"));
    const signerWrite = await gateway.fetch(request(signerToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}/files/dists/focal/Release`, "PUT", contents.get("dists/focal/Release")), env);
    assert.equal(signerWrite.status, 401);
    const builderRead = await gateway.fetch(request(builderToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}`, "GET"), env);
    assert.equal(builderRead.status, 401);
    const builderActivation = await gateway.fetch(request(builderToken, `https://repo.getpatched.dev/internal/repository-snapshots/public/${buildId}/activate`, "POST", "{}"), env);
    assert.equal(builderActivation.status, 401);
    const builderRegistration = await gateway.fetch(request(builderToken, "https://repo.getpatched.dev/internal/repository-snapshots/public", "POST", JSON.stringify({ id: buildId, release_ids: ["pilot"], files })), env);
    assert.equal(builderRegistration.status, 401);
  } finally { globalThis.fetch = originalFetch; }
});

test("Bookworm snapshot builds require Bookworm indexes and retain target identity for the signer", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const keyId = "bookworm-snapshot-build-test";
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: keyId, use: "sig", alg: "RS256" };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => String(url).includes("/.well-known/jwks") ? Response.json({ keys: [jwk] }) : Response.json({});
  const release = {
    id: "debian-tiff", target_id: "debian-bookworm-amd64", state: "public",
    repository: "getpatched/packaging-tiff", tag: "getpatched/4.5.0-6+deb12u4+getpatched1",
    source_commit: "d".repeat(40), release_checks_passed: true, sponsor_delay_hours: 0,
    required_assets: [{ name: "libtiff-tools_amd64.deb", sha256: "a".repeat(64), r2_key: `staging/debian-tiff/${"a".repeat(64)}` }],
  };
  const bucket = new MemorySnapshotBucket({ "release-state/debian-tiff.json": release });
  const env = { RELEASES: bucket };
  const workflowRef = "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main";
  const builderToken = `Bearer ${signedOidcToken(privateKey, { workflow_ref: workflowRef, event_name: "workflow_dispatch", environment: "getpatched-index-build" }, privateKey, keyId)}`;
  const signerToken = `Bearer ${signedOidcToken(privateKey, { workflow_ref: workflowRef, event_name: "workflow_dispatch", environment: "getpatched-signing" }, privateKey, keyId)}`;
  const contents = new Map([
    ["dists/bookworm/Release", "Origin: GetPatched\nSuite: bookworm\n"],
    ["dists/bookworm/main/binary-amd64/Packages", "Package: libtiff-tools\n"],
    ["dists/bookworm/main/binary-amd64/Packages.gz", "gzip"],
    ["dists/bookworm/main/binary-amd64/Packages.xz", "xz"],
    ["dists/bookworm/main/source/Sources", "Package: tiff\n"],
    ["dists/bookworm/main/source/Sources.gz", "gzip source"],
    ["dists/bookworm/main/source/Sources.xz", "xz source"],
  ]);
  const files = [...contents].map(([path, value]) => ({ path, size: Buffer.byteLength(value), sha256: createHash("sha256").update(value).digest("hex") }));
  const buildId = `bookworm-amd64-${recentSnapshotStamp(60)}-r502-public`;
  const request = (authorization, url, method, body) => new Request(url, {
    method, headers: { authorization, ...(body === undefined ? {} : { "content-length": String(Buffer.byteLength(body)) }) }, body,
  });
  try {
    const register = await gateway.fetch(request(builderToken, "https://repo.getpatched.dev/internal/repository-snapshot-builds/public", "POST",
      JSON.stringify({ id: buildId, suite: "bookworm", architecture: "amd64", release_ids: ["debian-tiff"], files })), env);
    assert.equal(register.status, 201);
    for (const [path, value] of contents) {
      const upload = await gateway.fetch(request(builderToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}/files/${path}`, "PUT", value), env);
      assert.equal(upload.status, 201, path);
    }
    const wrongSuite = await gateway.fetch(request(builderToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}/files/dists/focal/Release`, "PUT", "focal"), env);
    assert.equal(wrongSuite.status, 400);
    const manifestResponse = await gateway.fetch(request(signerToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}`, "GET"), env);
    assert.equal(manifestResponse.status, 200);
    const manifest = await manifestResponse.json();
    assert.equal(manifest.suite, "bookworm");
    assert.equal(manifest.architecture, "amd64");
    const read = await gateway.fetch(request(signerToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}/files/dists/bookworm/Release`, "GET"), env);
    assert.equal(read.status, 200);
    assert.equal(await read.text(), contents.get("dists/bookworm/Release"));
  } finally { globalThis.fetch = originalFetch; }
});

test("Jammy snapshot builds require Jammy indexes and retain target identity for the signer", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const keyId = "jammy-snapshot-build-test";
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: keyId, use: "sig", alg: "RS256" };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => String(url).includes("/.well-known/jwks") ? Response.json({ keys: [jwk] }) : Response.json({});
  const release = {
    id: "ubuntu-libgit2-jammy", target_id: "ubuntu-jammy-amd64", state: "public",
    repository: "getpatched/packaging-libgit2", tag: "getpatched/jammy-1.1.0+getpatched1",
    source_commit: "f".repeat(40), release_checks_passed: true, sponsor_delay_hours: 0,
    required_assets: [{ name: "libgit2_amd64.deb", sha256: "a".repeat(64), r2_key: `staging/ubuntu-libgit2-jammy/${"a".repeat(64)}` }],
  };
  const bucket = new MemorySnapshotBucket({ "release-state/ubuntu-libgit2-jammy.json": release });
  const env = { RELEASES: bucket };
  const workflowRef = "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main";
  const builderToken = `Bearer ${signedOidcToken(privateKey, { workflow_ref: workflowRef, event_name: "workflow_dispatch", environment: "getpatched-index-build" }, privateKey, keyId)}`;
  const signerToken = `Bearer ${signedOidcToken(privateKey, { workflow_ref: workflowRef, event_name: "workflow_dispatch", environment: "getpatched-signing" }, privateKey, keyId)}`;
  const contents = new Map([
    ["dists/jammy/Release", "Origin: GetPatched\nSuite: jammy\n"],
    ["dists/jammy/main/binary-amd64/Packages", "Package: libgit2-1.1\n"],
    ["dists/jammy/main/binary-amd64/Packages.gz", "gzip"],
    ["dists/jammy/main/binary-amd64/Packages.xz", "xz"],
    ["dists/jammy/main/source/Sources", "Package: libgit2\n"],
    ["dists/jammy/main/source/Sources.gz", "gzip source"],
    ["dists/jammy/main/source/Sources.xz", "xz source"],
  ]);
  const files = [...contents].map(([path, value]) => ({ path, size: Buffer.byteLength(value), sha256: createHash("sha256").update(value).digest("hex") }));
  const buildId = `jammy-amd64-${recentSnapshotStamp(60)}-r503-public`;
  const request = (authorization, url, method, body) => new Request(url, {
    method, headers: { authorization, ...(body === undefined ? {} : { "content-length": String(Buffer.byteLength(body)) }) }, body,
  });
  try {
    const register = await gateway.fetch(request(builderToken, "https://repo.getpatched.dev/internal/repository-snapshot-builds/public", "POST",
      JSON.stringify({ id: buildId, suite: "jammy", architecture: "amd64", release_ids: [release.id], files })), env);
    assert.equal(register.status, 201);
    for (const [path, value] of contents) {
      const upload = await gateway.fetch(request(builderToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}/files/${path}`, "PUT", value), env);
      assert.equal(upload.status, 201, path);
    }
    const wrongSuite = await gateway.fetch(request(builderToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}/files/dists/focal/Release`, "PUT", "focal"), env);
    assert.equal(wrongSuite.status, 400);
    const manifestResponse = await gateway.fetch(request(signerToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}`, "GET"), env);
    assert.equal(manifestResponse.status, 200);
    const manifest = await manifestResponse.json();
    assert.equal(manifest.suite, "jammy");
    assert.equal(manifest.architecture, "amd64");
    const read = await gateway.fetch(request(signerToken, `https://repo.getpatched.dev/internal/repository-snapshot-builds/public/${buildId}/files/dists/jammy/Release`, "GET"), env);
    assert.equal(read.status, 200);
    assert.equal(await read.text(), contents.get("dists/jammy/Release"));
  } finally { globalThis.fetch = originalFetch; }
});

test("public Bookworm APT paths use the Bookworm pointer and never fall back to Focal", async () => {
  const releaseId = "debian-tiff-public";
  const snapshotId = "bookworm-amd64-20261025T120000-r502-public";
  const contents = new Map([
    ["dists/bookworm/Release", "Origin: GetPatched\nSuite: bookworm\n"],
    ["dists/bookworm/InRelease", "signed bookworm metadata"],
    ["dists/bookworm/Release.gpg", "signature"],
    ["dists/bookworm/main/binary-amd64/Packages", "Package: libtiff-tools\n"],
    ["dists/bookworm/main/binary-amd64/Packages.gz", "gzip"],
    ["dists/bookworm/main/binary-amd64/Packages.xz", "xz"],
    ["dists/bookworm/main/source/Sources", "Package: tiff\n"],
    ["dists/bookworm/main/source/Sources.gz", "source gzip"],
    ["dists/bookworm/main/source/Sources.xz", "source xz"],
    ["getpatched-archive-keyring.gpg", "public key"],
  ]);
  const release = {
    id: releaseId, state: "public", target_id: "debian-bookworm-amd64", sponsor_delay_hours: 0,
    repository: "getpatched/packaging-tiff", tag: "getpatched/4.5.0-6+deb12u4+getpatched1",
    release_checks_passed: true,
    required_assets: [{ name: "libtiff-tools_amd64.deb", sha256: "a".repeat(64), r2_key: `staging/${releaseId}/${"a".repeat(64)}` }],
  };
  const files = [...contents].map(([path, value]) => ({
    path, size: Buffer.byteLength(value), sha256: createHash("sha256").update(value).digest("hex"),
  }));
  const bucket = new MemorySnapshotBucket({
    [`release-state/${releaseId}.json`]: release,
    "repository-current/public.json": { id: "focal-20261025T120000-r40210000000-public" },
    "repository-current/public/bookworm/amd64.json": { id: snapshotId },
    [`repository-snapshots/public/${snapshotId}.json`]: {
      id: snapshotId, channel: "public", suite: "bookworm", architecture: "amd64", release_ids: [releaseId], files,
    },
  });
  for (const file of files) {
    const bytes = Buffer.from(contents.get(file.path));
    const digest = createHash("sha256").update(bytes).digest();
    bucket.blobs.set(`repository-snapshots/public/${snapshotId}/${file.path}`, {
      size: bytes.length,
      checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
      customMetadata: { snapshotId, channel: "public", path: file.path },
      bytes,
    });
  }
  const env = { RELEASES: bucket };
  const served = await gateway.fetch(new Request("https://repo.getpatched.dev/dists/bookworm/Release"), env);
  assert.equal(served.status, 200, `response=${JSON.stringify(await served.clone().text())}`);
  assert.equal(await served.text(), contents.get("dists/bookworm/Release"));
  await bucket.delete("repository-current/public/bookworm/amd64.json");
  const noFallback = await gateway.fetch(new Request("https://repo.getpatched.dev/dists/bookworm/Release"), env);
  assert.equal(noFallback.status, 503, "a missing Debian pointer must not serve the active Focal snapshot");
});

test("public Jammy APT paths use the Jammy snapshot and never fall back to Focal", async () => {
  const releaseId = "ubuntu-libgit2-jammy-public";
  const snapshotId = "jammy-amd64-20261031T120000-r1-public";
  const contents = new Map([
    ["dists/jammy/Release", "Origin: GetPatched\nSuite: jammy\n"],
    ["dists/jammy/InRelease", "signed jammy metadata"],
    ["dists/jammy/Release.gpg", "signature"],
    ["dists/jammy/main/binary-amd64/Packages", "Package: libgit2-1.1\n"],
    ["dists/jammy/main/binary-amd64/Packages.gz", "gzip"],
    ["dists/jammy/main/binary-amd64/Packages.xz", "xz"],
    ["dists/jammy/main/source/Sources", "Package: libgit2\n"],
    ["dists/jammy/main/source/Sources.gz", "source gzip"],
    ["dists/jammy/main/source/Sources.xz", "source xz"],
    ["getpatched-archive-keyring.gpg", "public key"],
  ]);
  const release = {
    id: releaseId, state: "public", target_id: "ubuntu-jammy-amd64", sponsor_delay_hours: 0,
    repository: "getpatched/packaging-libgit2", tag: "getpatched/jammy-1.1.0+getpatched1",
    release_checks_passed: true,
    required_assets: [{ name: "libgit2_amd64.deb", sha256: "a".repeat(64), r2_key: `staging/${releaseId}/${"a".repeat(64)}` }],
  };
  const files = [...contents].map(([path, value]) => ({
    path, size: Buffer.byteLength(value), sha256: createHash("sha256").update(value).digest("hex"),
  }));
  const bucket = new MemorySnapshotBucket({
    [`release-state/${releaseId}.json`]: release,
    "repository-current/public.json": { id: "focal-20261025T120000-r40210000000-public" },
    "repository-current/public/jammy/amd64.json": { id: snapshotId },
    [`repository-snapshots/public/${snapshotId}.json`]: {
      id: snapshotId, channel: "public", suite: "jammy", architecture: "amd64", release_ids: [releaseId], files,
    },
  });
  for (const file of files) {
    const bytes = Buffer.from(contents.get(file.path));
    const digest = createHash("sha256").update(bytes).digest();
    bucket.blobs.set(`repository-snapshots/public/${snapshotId}/${file.path}`, {
      size: bytes.length,
      checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
      customMetadata: { snapshotId, channel: "public", path: file.path },
      bytes,
    });
  }
  const env = { RELEASES: bucket };
  const served = await gateway.fetch(new Request("https://repo.getpatched.dev/dists/jammy/Release"), env);
  assert.equal(served.status, 200, `response=${JSON.stringify(await served.clone().text())}`);
  assert.equal(await served.text(), contents.get("dists/jammy/Release"));
  await bucket.delete("repository-current/public/jammy/amd64.json");
  const noFallback = await gateway.fetch(new Request("https://repo.getpatched.dev/dists/jammy/Release"), env);
  assert.equal(noFallback.status, 503, "a missing Jammy pointer must not serve the active Focal snapshot");
});

class MemoryAssetBucket extends MemoryBucket {
  constructor(record) {
    super({ "release-state/pilot.json": record });
    this.assets = new Map();
  }
  async put(key, body, options) {
    if (!options.sha256) return super.put(key, body, options);
    if (options.onlyIf.etagDoesNotMatch === "*" && this.assets.has(key)) return null;
    const bytes = Buffer.from(await new Response(body).arrayBuffer());
    const digest = createHash("sha256").update(bytes).digest();
    if (!digest.equals(Buffer.from(options.sha256))) throw new Error("R2 checksum validation failed");
    const object = {
      size: bytes.length,
      checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
      customMetadata: structuredClone(options.customMetadata),
      bytes,
    };
    this.assets.set(key, object);
    return object;
  }
  async head(key) { return this.assets.get(key) || null; }
  async list({ prefix, cursor, limit = 1000 }) { return super.list({ prefix, cursor, limit }); }
  async get(key) {
    const asset = this.assets.get(key);
    if (asset) return {
      ...asset,
      body: new Response(asset.bytes).body,
      arrayBuffer: async () => asset.bytes.buffer.slice(asset.bytes.byteOffset, asset.bytes.byteOffset + asset.bytes.byteLength),
    };
    return super.get(key);
  }
  async delete(keys) {
    for (const key of Array.isArray(keys) ? keys : [keys]) {
      this.assets.delete(key);
      this.entries.delete(key);
    }
  }
}

class MemorySponsorBucket extends MemoryBucket {
  constructor(entries, assetKey, assetBytes) {
    super(entries);
    const digest = createHash("sha256").update(assetBytes).digest();
    this.staged = {
      size: assetBytes.length,
      checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
      httpMetadata: { contentType: "application/vnd.debian.binary-package" },
      bytes: Buffer.from(assetBytes),
      body: new Response(assetBytes).body,
    };
    this.assetKey = assetKey;
  }
  async head(key) { return key === this.assetKey ? this.staged : null; }
  async get(key, options = {}) {
    if (key === this.assetKey) {
      const { offset, length } = options.range || { offset: 0, length: this.staged.size };
      return { ...this.staged, body: new Response(this.staged.bytes.subarray(offset, offset + length)).body };
    }
    return super.get(key);
  }
}

class MemorySnapshotBucket extends MemoryBucket {
  constructor(entries = {}) {
    super(entries);
    this.blobs = new Map();
  }
  async put(key, body, options) {
    if (!options.sha256) return super.put(key, body, options);
    if (this.blobs.has(key)) return null;
    const bytes = Buffer.from(await new Response(body).arrayBuffer());
    const digest = createHash("sha256").update(bytes).digest();
    if (!digest.equals(Buffer.from(options.sha256))) throw new Error("R2 snapshot checksum validation failed");
    const object = {
      size: bytes.length,
      checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
      customMetadata: structuredClone(options.customMetadata),
      httpMetadata: structuredClone(options.httpMetadata),
      bytes,
    };
    this.blobs.set(key, object);
    return object;
  }
  async head(key) { return this.blobs.get(key) || this.entries.get(key) || null; }
  async list({ prefix = "", cursor, limit = 1000, delimiter } = {}) {
    const objectKeys = new Set([...this.entries.keys(), ...this.blobs.keys()]);
    const groups = new Set();
    for (const key of objectKeys) {
      if (!key.startsWith(prefix)) continue;
      const separator = delimiter ? key.indexOf(delimiter, prefix.length) : -1;
      groups.add(separator < 0 ? key : key.slice(0, separator + delimiter.length));
    }
    let keys = [...groups].filter((key) => !cursor || key > cursor).sort();
    const pageSize = Math.min(limit, this.listPageSize || limit);
    const truncated = keys.length > pageSize;
    keys = keys.slice(0, pageSize);
    const delimitedPrefixes = delimiter ? keys.filter((key) => key.endsWith(delimiter)) : [];
    return { objects: keys.filter((key) => !delimitedPrefixes.includes(key)).map((key) => ({
      key, customMetadata: this.entries.get(key)?.customMetadata,
    })), delimitedPrefixes: delimitedPrefixes.map((key) => this.groupWithoutDelimiter ? key.slice(0, -delimiter.length) : key),
    truncated, ...(truncated ? { cursor: keys.at(-1) } : {}) };
  }
  async get(key) {
    const object = this.blobs.get(key);
    if (!object) return super.get(key);
    return {
      ...object,
      body: new Response(object.bytes).body,
      arrayBuffer: async () => object.bytes.buffer.slice(object.bytes.byteOffset, object.bytes.byteOffset + object.bytes.byteLength),
    };
  }
  async delete(keys) {
    for (const key of Array.isArray(keys) ? keys : [keys]) {
      this.blobs.delete(key);
      this.entries.delete(key);
    }
  }
}

test("R2 state update uses conditional writes and retries a concurrent conflict", async () => {
  const bucket = new MemoryBucket({ "release-state/pilot.json": { state: "prepared", attempts: 0 } });
  const originalPut = bucket.put.bind(bucket);
  let conflictOnce = true;
  bucket.put = async (key, body, options) => {
    if (conflictOnce) {
      conflictOnce = false;
      bucket.entries.set(key, { value: { state: "prepared", attempts: 1 }, etag: "changed" });
      return null;
    }
    return originalPut(key, body, options);
  };
  const updated = await updateState(bucket, "release-state/pilot.json", (current) => ({ ...current, attempts: current.attempts + 1 }));
  assert.equal(updated.attempts, 2);
});

test("release records cannot be overwritten on creation", async () => {
  const bucket = new MemoryBucket({ "release-state/pilot.json": { state: "prepared" } });
  const result = await bucket.put("release-state/pilot.json", JSON.stringify({ state: "public" }), {
    onlyIf: { etagDoesNotMatch: "*" },
  });
  assert.equal(result, null);
});

test("asset manifest rejects traversal and duplicate basenames", () => {
  const valid = { name: "libxml2_1.2.3_amd64.deb", sha256: "a".repeat(64), r2_key: "staging/sha256/a" };
  assert.equal(canonicalAssets([valid]).length, 1);
  assert.throws(() => canonicalAssets([{ ...valid, name: "../escape.deb" }]), /safe basenames/);
  assert.throws(() => canonicalAssets([valid, valid]), /unique/);
});

test("release staging keys are derived from the release id and manifest digest", () => {
  const assets = releaseAssets([{ name: "libarchive.deb", sha256: "a".repeat(64) }], "pilot");
  assert.deepEqual(assets, [{ name: "libarchive.deb", sha256: "a".repeat(64), r2_key: `staging/pilot/${"a".repeat(64)}` }]);
  assert.throws(() => releaseAssets([{ name: "../bad", sha256: "a".repeat(64) }], "pilot"), /safe basenames/);
});

test("asset intake requires admin auth and an exact declared manifest entry", async () => {
  const digest = createHash("sha256").update("hello").digest("hex");
  const bucket = new MemoryAssetBucket({
    id: "pilot", state: "prepared", release_checks_passed: true,
    required_assets: [{ name: "libarchive.deb", sha256: digest, r2_key: `staging/pilot/${digest}` }],
  });
  const env = { RELEASES: bucket, RELEASE_ADMIN_TOKEN: "secret-test" };
  const makeRequest = (name, token) => new Request(`https://worker.test/internal/releases/pilot/assets/${name}`, {
    method: "PUT", headers: { "content-length": "5", ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: "hello",
  });

  const unauthorized = await gateway.fetch(makeRequest("libarchive.deb"), env);
  assert.equal(unauthorized.status, 401);
  const undeclared = await gateway.fetch(makeRequest("other.deb", "secret-test"), env);
  assert.equal(undeclared.status, 404);
  assert.equal(bucket.assets.size, 0);
});

test("asset intake streams checksum-verified bytes to a create-only R2 key and allows safe retries", async () => {
  const digest = createHash("sha256").update("hello").digest("hex");
  const key = `staging/pilot/${digest}`;
  const bucket = new MemoryAssetBucket({
    id: "pilot", state: "prepared", release_checks_passed: true,
    required_assets: [{ name: "libarchive.deb", sha256: digest, r2_key: key }],
  });
  const env = { RELEASES: bucket, RELEASE_ADMIN_TOKEN: "secret-test" };
  const request = () => new Request("https://worker.test/internal/releases/pilot/assets/libarchive.deb", {
    method: "PUT", headers: { authorization: "Bearer secret-test", "content-length": "5" }, body: "hello",
  });
  const first = await gateway.fetch(request(), env);
  assert.equal(first.status, 201);
  assert.deepEqual(bucket.assets.get(key).bytes, Buffer.from("hello"));
  const retry = await gateway.fetch(request(), env);
  assert.equal(retry.status, 200);
  assert.equal((await retry.json()).replay, true);
  const record = (await (await bucket.get("release-state/pilot.json")).json());
  record.state = "sponsor-period";
  bucket.entries.set("release-state/pilot.json", { value: record, etag: "changed" });
  const afterTransition = await gateway.fetch(request(), env);
  assert.equal(afterTransition.status, 200);
  assert.equal((await afterTransition.json()).replay, true);
});

test("asset intake rejects tampered, oversized, and non-prepared payloads", async () => {
  const digest = createHash("sha256").update("hello").digest("hex");
  const key = `staging/pilot/${digest}`;
  const bucket = new MemoryAssetBucket({
    id: "pilot", state: "prepared", release_checks_passed: true,
    required_assets: [{ name: "libarchive.deb", sha256: digest, r2_key: key }],
  });
  const env = { RELEASES: bucket, RELEASE_ADMIN_TOKEN: "secret-test" };
  const makeRequest = (body, length) => new Request("https://worker.test/internal/releases/pilot/assets/libarchive.deb", {
    method: "PUT", headers: { authorization: "Bearer secret-test", "content-length": String(length) }, body,
  });
  assert.equal((await gateway.fetch(makeRequest("jello", 5), env)).status, 422);
  assert.equal(bucket.assets.size, 0);
  assert.equal((await gateway.fetch(makeRequest("hello", 67108865), env)).status, 413);
  const record = (await (await bucket.get("release-state/pilot.json")).json());
  record.state = "public";
  bucket.entries.set("release-state/pilot.json", { value: record, etag: "changed" });
  assert.equal((await gateway.fetch(makeRequest("hello", 5), env)).status, 409);
});

test("asset replay rejects a pre-existing object with matching metadata but a different stored checksum", async () => {
  const digest = createHash("sha256").update("hello").digest("hex");
  const key = `staging/pilot/${digest}`;
  const bucket = new MemoryAssetBucket({
    id: "pilot", state: "prepared", release_checks_passed: true,
    required_assets: [{ name: "libarchive.deb", sha256: digest, r2_key: key }],
  });
  bucket.assets.set(key, {
    size: 5,
    checksums: { sha256: createHash("sha256").update("jello").digest().buffer },
    customMetadata: { sha256: digest, releaseId: "pilot", assetName: "libarchive.deb" },
  });
  const response = await gateway.fetch(new Request("https://worker.test/internal/releases/pilot/assets/libarchive.deb", {
    method: "PUT", headers: { authorization: "Bearer secret-test", "content-length": "5" }, body: "hello",
  }), { RELEASES: bucket, RELEASE_ADMIN_TOKEN: "secret-test" });
  assert.equal(response.status, 409);
});

test("release registration JSON has a bounded streaming body", async () => {
  const env = { RELEASES: new MemoryBucket(), RELEASE_ADMIN_TOKEN: "secret-test" };
  const oversized = await gateway.fetch(new Request("https://worker.test/internal/releases", {
    method: "POST", headers: { authorization: "Bearer secret-test" }, body: JSON.stringify({ padding: "x".repeat(65536) }),
  }), env);
  assert.equal(oversized.status, 413);
  const malformed = await gateway.fetch(new Request("https://worker.test/internal/releases", {
    method: "POST", headers: { authorization: "Bearer secret-test" }, body: "{not-json",
  }), env);
  assert.equal(malformed.status, 400);
});

test("release registration fails closed on missing, unverified, or invalid package policy", async () => {
  const policyResponse = (releaseAccess, candidateStatus = "development-verified-production-release-pending", packageName = "libxml2", targetId = "ubuntu-focal-amd64") => ({
    targets: { [targetId]: { sourceBranch: "getpatched/focal" } },
    packages: { [packageName]: { targets: { [targetId]: { releaseAccess, candidateStatus } } } },
  });
  const makeEnv = (releaseAccess, candidateStatus, packageName, targetId) => ({
    RELEASES: new MemoryBucket(),
    RELEASE_ADMIN_TOKEN: "secret-test",
    ASSETS: { fetch: async () => Response.json(policyResponse(releaseAccess, candidateStatus, packageName, targetId)) },
  });
  const registration = {
    id: "libxml2-policy-test", repository: "getpatched/packaging-libxml2",
    tag: "getpatched/ubuntu-focal-amd64/1.2.3", target_id: "ubuntu-focal-amd64",
    source_commit: "a".repeat(40), sponsor_delay_hours: 168,
    early_binary_license_id: "LicenseRef-GetPatched-Early-Binary-1.2",
    public_contribution_spdx: "MIT", verification_run_id: 1,
    required_assets: [{ name: "libxml2.deb", sha256: "a".repeat(64) }],
    source_assets: [{ name: "libxml2.dsc", sha256: "b".repeat(64) }],
  };
  const valid = {
    policy: "sponsor-first", sponsorDelayHours: 168,
    sponsorEligibility: "any-active-individual-github-sponsorship-tier",
    earlyBinaryLicenseId: "LicenseRef-GetPatched-Early-Binary-1.2",
    publicContributionSpdx: "MIT", earlyUse: ["private", "commercial"],
    earlyRedistributionAllowed: false, publicLicenseScope: "getpatched-authored-contributions-only",
  };
  const request = () => new Request("https://worker.test/internal/releases", {
    method: "POST", headers: { authorization: "Bearer secret-test" }, body: JSON.stringify(registration),
  });
  const badConfig = await gateway.fetch(request(), makeEnv({ ...valid, earlyRedistributionAllowed: true }));
  assert.equal(badConfig.status, 503);

  const unverifiedCandidate = await gateway.fetch(request(), makeEnv(valid, "unverified-development-candidate"));
  assert.equal(unverifiedCandidate.status, 422);

  const sponsorFlowPending = await gateway.fetch(request(), makeEnv(valid, "development-verified-sponsor-flow-pending"));
  assert.equal(sponsorFlowPending.status, 422);
  assert.match((await sponsorFlowPending.json()).error, /has not passed its verification gates/);

  const missingCandidateStatus = await gateway.fetch(request(), makeEnv(valid, null));
  assert.equal(missingCandidateStatus.status, 422);

  const malformedVerifiedPrefix = await gateway.fetch(request(), makeEnv(valid, "development-verified-but-not-approved"));
  assert.equal(malformedVerifiedPrefix.status, 422);

  const badSubmittedLicense = { ...registration, early_binary_license_id: "LicenseRef-Other" };
  const badLicenseResponse = await gateway.fetch(new Request("https://worker.test/internal/releases", {
    method: "POST", headers: { authorization: "Bearer secret-test" }, body: JSON.stringify(badSubmittedLicense),
  }), makeEnv(valid));
  assert.equal(badLicenseResponse.status, 422);

  for (const packageName of ["c-ares", "brotli"]) {
    const targetId = "ubuntu-focal-amd64";
    const candidate = {
      ...registration, id: `${packageName}-${targetId}-unverified`,
      repository: `getpatched/packaging-${packageName}`, target_id: targetId,
    };
    const response = await gateway.fetch(new Request("https://worker.test/internal/releases", {
      method: "POST", headers: { authorization: "Bearer secret-test" }, body: JSON.stringify(candidate),
    }), makeEnv(valid, "unverified-development-candidate", packageName, targetId));
    assert.equal(response.status, 422, `${packageName} ${targetId} remains closed before verification`);
    assert.match((await response.json()).error, /has not passed its verification gates/);
  }
});

test("release repository allowlist matches the Platform package targets and sponsor delays", () => {
  const config = JSON.parse(readFileSync(new URL("../../packages.json", import.meta.url), "utf8"));
  for (const [packageName, packageRecord] of Object.entries(config.packages)) {
    for (const targetId of Object.keys(config.targets)) {
      const targetPolicy = packageRecord.targets[targetId];
      const delay = targetPolicy?.releaseAccess.sponsorDelayHours ?? 0;
      const record = {
        id: `${packageName}-policy-test`, state: "prepared",
        repository: `getpatched/packaging-${packageName}`,
        tag: `getpatched/${targetId}/1.2.3+getpatched1`,
        source_commit: "a".repeat(40), target_id: targetId,
        sponsor_delay_hours: delay,
        required_assets: [{ name: `${packageName}.deb`, sha256: "b".repeat(64), r2_key: "staging/release/b" }],
      };
      if (!targetPolicy) {
        assert.throws(() => assertRelease(record), /release target is not configured for this package repository/, `${packageName} ${targetId}`);
        continue;
      }
      assert.doesNotThrow(() => assertRelease(record), `${packageName} ${targetId}`);
      assert.throws(() => assertRelease({
        ...record, sponsor_delay_hours: delay === 168 ? 0 : 168,
      }), /release policy does not match the configured package/, `${packageName} ${targetId}`);
    }
  }
  assert.throws(() => assertRelease({
    id: "unknown-package", state: "prepared", repository: "attacker/packaging-brotli",
    tag: "getpatched/ubuntu-focal-amd64/1.2.3", source_commit: "a".repeat(40),
    sponsor_delay_hours: 168, required_assets: [{ name: "x.deb", sha256: "b".repeat(64), r2_key: "staging/x" }],
  }), /repository is not an approved package repository/);
});

test("immutable release replay remains compatible with legacy records without policy digests", () => {
  const legacy = {
    repository: "getpatched/packaging-libarchive", tag: "getpatched/ubuntu-focal-amd64/1.2.3",
    source_commit: "a".repeat(40), sponsor_delay_hours: 0,
    required_assets: [{ name: "libarchive.deb", sha256: "b".repeat(64), r2_key: "staging/release/b" }],
    source_assets: [{ name: "libarchive.dsc", sha256: "c".repeat(64), r2_key: "staging/release/source/c" }],
  };
  const candidate = { ...legacy, platform_policy_sha256: "d".repeat(64) };
  assert.equal(immutableReleaseDataMatches(legacy, candidate), true);
  assert.equal(immutableReleaseDataMatches({ ...legacy, platform_policy_sha256: "e".repeat(64) }, candidate), false);
  assert.equal(immutableReleaseDataMatches({ ...legacy, source_commit: "f".repeat(40) }, candidate), false);
  assert.equal(immutableReleaseDataMatches(legacy, { ...candidate, target_id: "ubuntu-focal-amd64" }), true);
  assert.equal(immutableReleaseDataMatches(legacy, { ...candidate, target_id: "debian-trixie-amd64" }), false);
});

test("GitHub webhook signature uses the documented HMAC SHA-256 scheme", async () => {
  const body = new TextEncoder().encode("Hello, World!");
  assert.equal(await gateway.fetch(new Request("https://worker.test/webhooks/github/sponsorship", {
    method: "POST",
    headers: {
      "x-github-event": "sponsorship",
      "x-github-delivery": "12345678-1234-1234-1234-123456789abc",
      "x-hub-signature-256": "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
    },
    body,
  }), { SPONSOR_WEBHOOK_SECRET: "It's a Secret to Everybody", RELEASES: new MemoryBucket() }).then((response) => response.status), 400);
  assert.equal(await verifyGithubSignature("It's a Secret to Everybody", body, "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"), true);
  assert.equal(await verifyGithubSignature("wrong", body, "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"), false);
});

test("sponsor snapshot paginates all active sponsorship tiers, including one-time sponsorships only while active", async () => {
  const originalFetch = globalThis.fetch;
  const requests = [];
  globalThis.fetch = async (_url, options) => {
    const body = JSON.parse(options.body);
    requests.push(body.variables.after);
    assert.match(body.query, /sponsorshipsAsMaintainer\(activeOnly: true/);
    const firstPage = body.variables.after === null;
    return Response.json({ data: { organization: {
      login: "getpatched", hasSponsorsListing: true,
      sponsorshipsAsMaintainer: {
        nodes: firstPage ? [
          { isActive: true, isOneTimePayment: false, sponsorEntity: { __typename: "User", databaseId: 17, login: "alice" }, tier: { id: "tier-early", name: "Early access", isOneTime: false } },
          { isActive: true, isOneTimePayment: false, sponsorEntity: { __typename: "Organization", databaseId: 89, login: "sponsor-org" }, tier: { id: "tier-early", name: "Early access", isOneTime: false } },
          { isActive: true, isOneTimePayment: false, sponsorEntity: { __typename: "User", databaseId: 18, login: "bob" }, tier: { id: "tier-other", name: "Other", isOneTime: false } },
          { isActive: false, isOneTimePayment: false, sponsorEntity: { __typename: "User", databaseId: 19, login: "former" }, tier: { id: "tier-early", name: "Early access", isOneTime: false } },
          { isActive: false, isOneTimePayment: true, sponsorEntity: { __typename: "User", databaseId: 21, login: "expired-one-time" }, tier: { id: "tier-early", name: "Early access", isOneTime: true } },
        ] : [
          { isActive: true, isOneTimePayment: true, sponsorEntity: { __typename: "User", databaseId: 20, login: "carol" }, tier: { id: "tier-early", name: "Early access", isOneTime: true } },
        ],
        pageInfo: firstPage ? { hasNextPage: true, endCursor: "cursor-1" } : { hasNextPage: false, endCursor: null },
      },
    } } });
  };
  try {
    const snapshot = await fetchSponsorSnapshot({ SPONSOR_GRAPHQL_TOKEN: "test-token" }, new Date("2026-10-25T16:00:00Z"));
    assert.deepEqual(requests, [null, "cursor-1"]);
    assert.deepEqual(snapshot.sponsors.map((sponsor) => sponsor.github_user_id), [17, 18, 20]);
    assert.equal(snapshot.sponsors[2].has_one_time_sponsorship, true);
    assert.equal(snapshot.tier_policy, "any-active-individual-github-sponsorship-tier");
  } finally { globalThis.fetch = originalFetch; }
});

test("sponsor snapshot prefers an installed GitHub App over a configured static compatibility token", async () => {
  const originalFetch = globalThis.fetch;
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const privateKeyPem = privateKey.export({ type: "pkcs1", format: "pem" }).toString();
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
  const requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push(String(url));
    assert.equal(options.headers["user-agent"], "getpatched-release-gateway");
    if (String(url).includes("/app/installations/12345/access_tokens")) {
      const appJwt = options.headers.authorization.replace("Bearer ", "");
      const [header, payload, signature] = appJwt.split(".");
      assert.deepEqual(JSON.parse(Buffer.from(header, "base64url").toString()), { alg: "RS256", typ: "JWT" });
      assert.equal(JSON.parse(Buffer.from(payload, "base64url").toString()).iss, "67890");
      assert.equal(verifyJwt("RSA-SHA256", Buffer.from(`${header}.${payload}`), publicKeyPem, Buffer.from(signature, "base64url")), true);
      return Response.json({ token: "installation-token" }, { status: 201 });
    }
    assert.equal(options.headers.authorization, "Bearer installation-token");
    return Response.json({ data: { organization: {
      login: "getpatched", hasSponsorsListing: true,
      sponsorshipsAsMaintainer: { nodes: [], pageInfo: { hasNextPage: false, endCursor: null } },
    } } });
  };
  try {
    const snapshot = await fetchSponsorSnapshot({
      SPONSOR_GITHUB_APP_ID: "67890",
      SPONSOR_GITHUB_INSTALLATION_ID: "12345",
      SPONSOR_GITHUB_PRIVATE_KEY: privateKeyPem,
      SPONSOR_GRAPHQL_TOKEN: "must-not-be-used",
    }, new Date("2026-10-25T16:00:00Z"));
    assert.deepEqual(requests, [
      "https://api.github.com/app/installations/12345/access_tokens",
      "https://api.github.com/graphql",
    ]);
    assert.deepEqual(snapshot.sponsors, []);
  } finally { globalThis.fetch = originalFetch; }
});

test("GitHub App token errors report a safe category without exposing response text", async () => {
  const originalFetch = globalThis.fetch;
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const env = { SPONSOR_GITHUB_APP_ID: "67890", SPONSOR_GITHUB_INSTALLATION_ID: "12345", SPONSOR_GITHUB_PRIVATE_KEY: privateKey.export({ type: "pkcs1", format: "pem" }).toString() };
  try {
    globalThis.fetch = async () => Response.json({ message: "API rate limit exceeded for secret-value" }, { status: 403 });
    await assert.rejects(fetchSponsorSnapshot(env, new Date()), /returned 403: rate limit$/);
    globalThis.fetch = async () => Response.json({ message: "secret-value" }, { status: 403 });
    await assert.rejects(fetchSponsorSnapshot(env, new Date()), /returned 403: unrecognized GitHub response$/);
  } finally { globalThis.fetch = originalFetch; }
});

test("scheduled sponsor reconciliation persists an authoritative snapshot and consumes webhook markers", async () => {
  const bucket = new MemoryBucket({
    "sponsor-deliveries/delivery-12345678.json": {
      delivery_id: "delivery-12345678", action: "cancelled", sponsor_id: 17,
      received_at: "2026-10-25T15:00:00Z", effect: "reconciliation-required",
    },
  });
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ data: { organization: {
    login: "getpatched", hasSponsorsListing: true,
    sponsorshipsAsMaintainer: {
      nodes: [{ isActive: true, isOneTimePayment: false, sponsorEntity: { __typename: "User", databaseId: 17, login: "alice" }, tier: { id: "tier-early", name: "Early access", isOneTime: false } }],
      pageInfo: { hasNextPage: false, endCursor: null },
    },
  } } });
  try {
    const snapshot = await reconcileSponsors({
      RELEASES: bucket, SPONSOR_GRAPHQL_TOKEN: "test-token",
    }, new Date("2026-10-25T16:00:00Z"));
    assert.deepEqual(snapshot.sponsors.map((sponsor) => sponsor.github_user_id), [17]);
    const event = await bucket.get("sponsor-deliveries/delivery-12345678.json");
    const record = await event.json();
    assert.equal(record.reconciled_at, snapshot.reconciled_at);
    assert.equal(record.sponsor_active, true);
    assert.equal(record.entitlement_source, "authoritative-snapshot");
    assert.deepEqual((await readFreshSponsorSnapshot(bucket, new Date("2026-10-25T16:29:59.999Z"))).sponsors.map((sponsor) => sponsor.github_user_id), [17]);
    assert.equal(await readFreshSponsorSnapshot(bucket, new Date("2026-10-25T16:30:00Z")), null);
  } finally { globalThis.fetch = originalFetch; }
});

test("failed sponsor refresh leaves the previous snapshot unchanged and unavailable listings fail closed", async () => {
  const oldSnapshot = {
    organization: "getpatched",
    sponsors: [{ github_user_id: 17, github_login: "alice", has_one_time_sponsorship: false }],
    reconciled_at: "2026-10-25T15:00:00.000Z", valid_until: "2026-10-25T15:30:00.000Z",
    authority: "github-sponsors-graphql-active-only",
    tier_policy: "any-active-individual-github-sponsorship-tier",
  };
  const bucket = new MemoryBucket({ "sponsor-entitlements/current.json": oldSnapshot });
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () => new Response("unavailable", { status: 503 });
    await assert.rejects(reconcileSponsors({
      RELEASES: bucket, SPONSOR_GRAPHQL_TOKEN: "test-token",
    }, new Date("2026-10-25T16:00:00Z")), /returned 503/);
    assert.deepEqual(await (await bucket.get("sponsor-entitlements/current.json")).json(), oldSnapshot);

    globalThis.fetch = async () => Response.json({ data: { organization: {
      login: "getpatched", hasSponsorsListing: false,
      sponsorshipsAsMaintainer: { nodes: [], pageInfo: { hasNextPage: false, endCursor: null } },
    } } });
    await assert.rejects(fetchSponsorSnapshot({
      SPONSOR_GRAPHQL_TOKEN: "test-token",
    }, new Date("2026-10-25T16:00:00Z")), /listing is unavailable/);
  } finally { globalThis.fetch = originalFetch; }
});

test("authoritative inactive sponsor snapshot removes early-access eligibility", async () => {
  const now = new Date("2026-10-25T16:00:00Z");
  const bucket = new MemoryBucket({ "sponsor-entitlements/current.json": {
    organization: "getpatched", tier_ids: ["tier-early"],
    sponsors: [{ github_user_id: 17, github_login: "alice", tier_ids: ["tier-early"], has_one_time_sponsorship: false }],
    reconciled_at: "2026-10-25T15:45:00.000Z", valid_until: "2026-10-25T16:15:00.000Z",
    authority: "github-sponsors-graphql-active-only",
  } });
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ data: { organization: {
    login: "getpatched", hasSponsorsListing: true,
    sponsorshipsAsMaintainer: { nodes: [], pageInfo: { hasNextPage: false, endCursor: null } },
  } } });
  try {
    const snapshot = await reconcileSponsors({
      RELEASES: bucket, SPONSOR_GRAPHQL_TOKEN: "test-token",
    }, now);
    assert.deepEqual(snapshot.sponsors, []);
    assert.deepEqual((await readFreshSponsorSnapshot(bucket, now)).sponsors, []);
  } finally { globalThis.fetch = originalFetch; }
});

function installHealthyEarlySnapshot(bucket, releaseId = "pilot") {
  const id = "focal-20261025T120000-r1-early";
  const paths = ["dists/focal/Release", "dists/focal/InRelease", "dists/focal/Release.gpg",
    "dists/focal/main/binary-amd64/Packages", "dists/focal/main/binary-amd64/Packages.gz", "dists/focal/main/binary-amd64/Packages.xz",
    "dists/focal/main/source/Sources", "dists/focal/main/source/Sources.gz", "dists/focal/main/source/Sources.xz", "getpatched-archive-keyring.gpg"];
  const files = paths.map((path) => {
    const digest = createHash("sha256").update(path).digest();
    bucket.assets.set(`repository-snapshots/early/${id}/${path}`, {
      size: Buffer.byteLength(path), checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
      customMetadata: { snapshotId: id, channel: "early", path },
    });
    return { path, size: Buffer.byteLength(path), sha256: digest.toString("hex") };
  });
  bucket.entries.set(`repository-snapshots/early/${id}.json`, { value: { id, channel: "early", release_ids: [releaseId], files }, etag: "snapshot" });
  bucket.entries.set("repository-current/early.json", { value: { id, channel: "early" }, etag: "pointer" });
  return id;
}

test("early snapshot replacement cannot race the clock or remove an in-window release", async () => {
  const bytes = Buffer.from("private-package");
  const digest = createHash("sha256").update(bytes).digest();
  const sha256 = digest.toString("hex");
  const record = { id: "pilot", state: "prepared", repository: "getpatched/packaging-libxml2", tag: "getpatched/1.2.3",
    source_commit: "b".repeat(40), sponsor_delay_hours: 168, release_checks_passed: true, source_release_id: 902,
    required_assets: [{ name: "libxml2.deb", sha256, r2_key: `staging/pilot/${sha256}` }] };
  const bucket = new MemoryAssetBucket(record);
  bucket.assets.set(record.required_assets[0].r2_key, { size: bytes.length,
    checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
    customMetadata: { releaseId: "pilot", assetName: "libxml2.deb" } });
  const env = { RELEASES: bucket, RELEASE_ADMIN_TOKEN: "admin-secret" };
  const sponsorRequest = () => new Request("https://worker.test/internal/releases/pilot/publish-sponsor", {
    method: "POST", headers: { authorization: "Bearer admin-secret" },
  });
  const put = bucket.put.bind(bucket);
  bucket.put = async (storageKey, ...args) => {
    if (storageKey === "release-reconciliation-lock/pilot.json") throw new Error("private upstream storage details (10058)");
    return put(storageKey, ...args);
  };
  const throttle = await gateway.fetch(sponsorRequest(), env);
  assert.equal(throttle.status, 503);
  assert.deepEqual(await throttle.json(), { error: "release sponsor publication storage is temporarily unavailable" });
  assert.equal((await (await bucket.get("release-state/pilot.json")).json()).state, "prepared");
  bucket.put = put;
  assert.equal((await beginSponsorPublication(sponsorRequest(), env, "pilot")).status, 200);
  const currentId = installHealthyEarlySnapshot(bucket);
  const nextId = "focal-20261025T130000-r40210000000-early";
  const current = bucket.entries.get(`repository-snapshots/early/${currentId}.json`).value;
  bucket.entries.set("release-state/another.json", { value: { ...record, id: "another", state: "public" }, etag: "another" });
  bucket.entries.set(`repository-snapshots/early/${nextId}.json`, { value: { ...current, id: nextId, release_ids: ["another"] }, etag: "next" });
  for (const file of current.files) {
    const old = bucket.assets.get(`repository-snapshots/early/${currentId}/${file.path}`);
    bucket.assets.set(`repository-snapshots/early/${nextId}/${file.path}`, { ...old, customMetadata: { ...old.customMetadata, snapshotId: nextId } });
  }
  const lockKey = "release-reconciliation-lock/early-focal-amd64.json";
  bucket.entries.set(lockKey, { value: { owner: "other", expires_at: Date.now() + 60000 }, etag: "busy" });
  assert.equal((await beginSponsorPublication(sponsorRequest(), env, "pilot")).status, 202);
  assert.equal((await (await bucket.get("release-state/pilot.json")).json()).sponsor_clock_pending, true);

  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const keyId = "snapshot-clock-race-test";
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: keyId, use: "sig", alg: "RS256" };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => String(url).includes("/.well-known/jwks") ? Response.json({ keys: [jwk] }) : Response.json({});
  try {
    const token = signedOidcToken(privateKey, { workflow_ref: "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main", event_name: "workflow_dispatch" }, privateKey, keyId);
    const request = () => new Request(`https://worker.test/internal/repository-snapshots/early/${nextId}/activate`, { method: "POST", headers: { authorization: `Bearer ${token}` } });
    assert.equal((await gateway.fetch(request(), env)).status, 409);
    bucket.entries.delete(lockKey);
    assert.equal((await beginSponsorPublication(sponsorRequest(), env, "pilot")).status, 201);
    const blocked = await gateway.fetch(request(), env);
    assert.equal(blocked.status, 409);
    assert.match((await blocked.json()).error, /would remove private sponsor release/);
    assert.equal((await (await bucket.get("repository-current/early.json")).json()).id, currentId);
  } finally { globalThis.fetch = originalFetch; }
});

test("sponsor publication starts an exact 168-hour clock only after every private asset passes readback", async () => {
  const digest = createHash("sha256").update("private-package").digest();
  const release = {
    public_contribution_spdx: "MIT", channel_terms_sha256: channel.termsSha256,
    id: "pilot", state: "prepared", repository: "getpatched/packaging-libxml2", tag: "getpatched/1.2.3",
    source_commit: "b".repeat(40), sponsor_delay_hours: 168, release_checks_passed: true, source_release_id: 902,
    required_assets: [{ name: "libxml2.deb", sha256: digest.toString("hex"), r2_key: `staging/pilot/${digest.toString("hex")}` }],
    source_assets: [{ name: "libxml2_1.2.3.dsc", sha256: "a".repeat(64), r2_key: `staging/pilot/source/${"a".repeat(64)}` }],
  };
  const bucket = new MemoryAssetBucket(release);
  const key = release.required_assets[0].r2_key;
  bucket.assets.set(key, {
    size: Buffer.byteLength("private-package"),
    checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
    customMetadata: { releaseId: "pilot", assetName: "libxml2.deb" },
  });
  const sourceDigest = Buffer.from("a".repeat(64), "hex");
  bucket.assets.set(release.source_assets[0].r2_key, { size: 1, checksums: { sha256: sourceDigest.buffer.slice(sourceDigest.byteOffset, sourceDigest.byteOffset + sourceDigest.byteLength) }, customMetadata: { releaseId: "pilot", assetName: "libxml2_1.2.3.dsc", assetKind: "source" } });
  const started = new Date("2026-10-25T16:00:00.000Z");
  const legacyEnv = { RELEASES: bucket, RELEASE_ADMIN_TOKEN: "admin-secret" };
  const channelEnv = { ...legacyEnv, SPONSOR_CHANNEL_SHA256: channel.termsSha256 };
  const disabled = () => beginSponsorPublication(new Request("https://worker.test/internal/releases/pilot/publish-sponsor", {
    method: "POST", headers: { authorization: "Bearer admin-secret" },
  }), legacyEnv, "pilot", started);
  assert.equal((await disabled()).status, 409);
  assert.equal((await (await bucket.get("release-state/pilot.json")).json()).state, "prepared");
  const result = await beginSponsorPublication(new Request("https://worker.test/internal/releases/pilot/publish-sponsor", {
    method: "POST", headers: { authorization: "Bearer admin-secret" },
  }), channelEnv, "pilot", started);
  assert.equal(result.status, 200);
  let state = await (await bucket.get("release-state/pilot.json")).json();
  assert.equal(state.sponsor_clock_pending, true);
  assert.equal(state.public_after, "9999-12-31T23:59:59.999Z");
  const snapshotId = installHealthyEarlySnapshot(bucket);
  const metadataKey = `repository-snapshots/early/${snapshotId}/dists/focal/InRelease`;
  const metadata = bucket.assets.get(metadataKey);
  bucket.assets.delete(metadataKey);
  const unhealthy = await beginSponsorPublication(new Request("https://worker.test/internal/releases/pilot/publish-sponsor", {
    method: "POST", headers: { authorization: "Bearer admin-secret" },
  }), channelEnv, "pilot", started);
  assert.equal((await unhealthy.json()).sponsor_clock_pending, true);
  bucket.assets.set(metadataKey, metadata);
  assert.equal((await disabled()).status, 409);
  assert.equal((await (await bucket.get("release-state/pilot.json")).json()).sponsor_clock_pending, true);
  const activated = await beginSponsorPublication(new Request("https://worker.test/internal/releases/pilot/publish-sponsor", {
    method: "POST", headers: { authorization: "Bearer admin-secret" },
  }), channelEnv, "pilot", started);
  assert.equal(activated.status, 201);
  state = await (await bucket.get("release-state/pilot.json")).json();
  assert.equal(state.sponsor_published_at, started.toISOString());
  assert.equal(state.public_after, new Date(started.getTime() + 168 * 60 * 60 * 1000).toISOString());
  assert.equal(state.sponsor_publication_complete, true);
  const retry = await beginSponsorPublication(new Request("https://worker.test/internal/releases/pilot/publish-sponsor", {
    method: "POST", headers: { authorization: "Bearer admin-secret" },
  }), channelEnv, "pilot", new Date(started.getTime() + 1000));
  assert.equal(retry.status, 200);
  assert.equal((await retry.json()).public_after, state.public_after);
});

test("private early asset route requires a fresh sponsor entitlement and serves bytes without shared caching", async () => {
  const token = `aptto_${"a".repeat(64)}`;
  const tokenHash = createHash("sha256").update(token).digest("hex");
  const bytes = Buffer.from("private-package");
  const digest = createHash("sha256").update(bytes).digest("hex");
  const assetKey = `staging/pilot/${digest}`;
  const now = new Date();
  const bucket = new MemorySponsorBucket({
    [`apt-device-tokens/${tokenHash}.json`]: {
      channel_terms_sha256: channel.termsSha256, channel_terms_accepted_at: now.toISOString(),
      github_user_id: 17, device_label: "workstation", created_at: now.toISOString(),
      expires_at: new Date(now.getTime() + 86400000).toISOString(),
    },
    "sponsor-entitlements/current.json": {
      organization: "getpatched", authority: "github-sponsors-graphql-active-only",
      sponsors: [{ github_user_id: 17, tier_ids: ["tier-early"] }],
      reconciled_at: now.toISOString(), valid_until: new Date(now.getTime() + 1800000).toISOString(),
    },
    "release-state/pilot.json": {
      id: "pilot", state: "sponsor-period", sponsor_delay_hours: 168, sponsor_publication_complete: true,
      public_after: new Date(now.getTime() + 86400000).toISOString(),
      required_assets: [{ name: "libxml2.deb", sha256: digest, r2_key: assetKey }],
    },
  }, assetKey, bytes);
  const url = "https://worker.test/early/releases/pilot/assets/libxml2.deb";
  const channelEnv = { RELEASES: bucket, SPONSOR_CHANNEL_SHA256: channel.termsSha256 };
  const credential = bucket.entries.get(`apt-device-tokens/${tokenHash}.json`).value;
  delete credential.channel_terms_sha256;
  credential.early_binary_license_id = "LicenseRef-GetPatched-Early-Binary-1.2";
  assert.equal((await gateway.fetch(new Request(url, {
    headers: { authorization: `Basic ${btoa(`apt:${token}`)}` },
  }), channelEnv)).status, 401);
  assert.equal((await gateway.fetch(new Request(url, {
    headers: { authorization: `Basic ${btoa(`apt:${token}`)}` },
  }), { RELEASES: bucket })).status, 200, "legacy access survives before rollout");
  credential.early_binary_terms_accepted_at = now.toISOString();
  credential.next_channel_terms_sha256 = channel.termsSha256;
  credential.next_channel_terms_accepted_at = now.toISOString();
  assert.equal((await gateway.fetch(new Request(url, {
    headers: { authorization: `Basic ${btoa(`apt:${token}`)}` },
  }), { RELEASES: bucket })).status, 200, "dual acceptance works before rollout");
  const download = () => gateway.fetch(new Request(url, {
    headers: { authorization: `Basic ${btoa(`apt:${token}`)}` },
  }), channelEnv);
  assert.equal((await download()).status, 404, "channel acceptance cannot cover a legacy release");
  const release = bucket.entries.get("release-state/pilot.json").value;
  release.channel_terms_sha256 = channel.termsSha256;
  release.sponsor_clock_pending = true;
  release.public_after = "9999-12-31T23:59:59.999Z";
  assert.equal((await download()).status, 404, "pending APT availability must not expose bytes");
  release.sponsor_clock_pending = false;
  release.sponsor_published_at = now.toISOString();
  assert.equal((await download()).status, 404, "reject a mismatched deadline");
  release.public_after = new Date(now.getTime() + 168 * 3600000).toISOString();
  assert.equal((await download()).status, 200, "same dual credential works after activation");
  delete credential.early_binary_license_id;
  delete credential.next_channel_terms_sha256;
  delete credential.next_channel_terms_accepted_at;
  credential.channel_terms_sha256 = channel.termsSha256;
  assert.equal((await gateway.fetch(new Request(url), channelEnv)).status, 401);
  const response = await gateway.fetch(new Request(url, {
    headers: { authorization: `Basic ${btoa(`apt:${token}`)}` },
  }), channelEnv);
  assert.equal(response.status, 200);
  assert.equal(await response.text(), "private-package");
  assert.equal(response.headers.get("cache-control"), "private, no-store");
  assert.equal(response.headers.get("vary"), "Authorization");
  assert.equal(response.headers.get("accept-ranges"), "bytes");
  const saved = bucket.entries.get("release-state/pilot.json");
  saved.value.sponsor_published_at = new Date(now.getTime() - 1000 - 168 * 3600000).toISOString();
  saved.value.public_after = new Date(now.getTime() - 1000).toISOString();
  bucket.entries.set("release-state/pilot.json", saved);
  assert.equal((await gateway.fetch(new Request(url, {
    headers: { authorization: `Basic ${btoa(`apt:${token}`)}` },
  }), channelEnv)).status, 200, "sponsors retain access while promotion is pending");
  assert.equal((await gateway.fetch(new Request(url), channelEnv)).status, 401);
  const anonymousRange = await gateway.fetch(new Request(url, { headers: { range: "bytes=0-1" } }), channelEnv);
  assert.equal(anonymousRange.status, 401);
  const ranged = await gateway.fetch(new Request(url, {
    headers: { authorization: `Basic ${btoa(`apt:${token}`)}`, range: "bytes=2-6" },
  }), channelEnv);
  assert.equal(ranged.status, 206);
  assert.equal(ranged.headers.get("content-range"), "bytes 2-6/15");
  assert.equal(ranged.headers.get("content-length"), "5");
  assert.equal(await ranged.text(), "ivate");
  const ifRangeMismatch = await gateway.fetch(new Request(url, {
    headers: { authorization: `Basic ${btoa(`apt:${token}`)}`, range: "bytes=2-6", "if-range": '"stale-etag"' },
  }), channelEnv);
  assert.equal(ifRangeMismatch.status, 200);
  assert.equal(await ifRangeMismatch.text(), "private-package");
  const suffix = await gateway.fetch(new Request(url, {
    headers: { authorization: `Basic ${btoa(`apt:${token}`)}`, range: "bytes=-4" },
  }), channelEnv);
  assert.equal(suffix.status, 206);
  assert.equal(suffix.headers.get("content-range"), "bytes 11-14/15");
  assert.equal(await suffix.text(), "kage");
  const unsatisfiable = await gateway.fetch(new Request(url, {
    headers: { authorization: `Basic ${btoa(`apt:${token}`)}`, range: "bytes=15-" },
  }), channelEnv);
  assert.equal(unsatisfiable.status, 416);
  assert.equal(unsatisfiable.headers.get("content-range"), "bytes */15");
  const head = await gateway.fetch(new Request(url, {
    method: "HEAD", headers: { authorization: `Basic ${btoa(`apt:${token}`)}` },
  }), channelEnv);
  assert.equal(head.status, 200);
  assert.equal(head.headers.get("content-length"), "15");
  assert.equal(await head.text(), "");
  const stale = await bucket.get("sponsor-entitlements/current.json");
  const staleRecord = await stale.json();
  bucket.entries.set("sponsor-entitlements/current.json", {
    value: { ...staleRecord, valid_until: new Date(now.getTime() - 1).toISOString() }, etag: "stale",
  });
  assert.equal((await gateway.fetch(new Request(url, {
    headers: { authorization: `Basic ${btoa(`apt:${token}`)}` },
  }), channelEnv)).status, 401);
});

test("early package URLs continue anonymously through the immutable public release after promotion", async () => {
  const record = {
    id: "libxml2-1-2-3", state: "public", repository: "getpatched/packaging-libxml2", tag: "getpatched/1.2.3",
    public_release_id: 901, sponsor_delay_hours: 168,
    required_assets: [{ name: "libxml2_1.2.3_amd64.deb", sha256: "a".repeat(64), r2_key: `staging/release/${"a".repeat(64)}` }],
  };
  const bucket = new MemoryBucket({ "release-state/libxml2-1-2-3.json": record });
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error("asset routing must not call the GitHub API"); };
  try {
    const response = await gateway.fetch(new Request("https://early.getpatched.dev/early/releases/libxml2-1-2-3/assets/libxml2_1.2.3_amd64.deb"), {
      RELEASES: bucket,
    });
    assert.equal(response.status, 302);
    assert.equal(response.headers.get("location"), "https://github.com/getpatched/packaging-libxml2/releases/download/getpatched/1.2.3/libxml2_1.2.3_amd64.deb");
    assert.equal(response.headers.get("cache-control"), "public, max-age=300");
  } finally { globalThis.fetch = originalFetch; }
});

test("repository pool paths resolve only manifest assets and preserve gated access", async () => {
  const binaryName = "libxml2_1.2.3_amd64.deb";
  const sourceName = "libxml2_1.2.3.dsc";
  const record = {
    id: "libxml2-1-2-3", state: "public", repository: "getpatched/packaging-libxml2", tag: "getpatched/1.2.3",
    public_release_id: 901, source_release_id: 902, sponsor_delay_hours: 168,
    required_assets: [{ name: binaryName, sha256: "a".repeat(64), r2_key: `staging/libxml2-1-2-3/${"a".repeat(64)}` }],
    source_assets: [{ name: sourceName, sha256: "b".repeat(64), r2_key: `staging/libxml2-1-2-3/source/${"b".repeat(64)}` }],
  };
  const bucket = new MemoryBucket({
    "release-state/previous.json": { ...record, id: "previous", state: "prepared",
      repository: "getpatched/packaging-expat", target_id: "debian-bookworm-amd64", sponsor_delay_hours: 0 },
    "release-state/libxml2-1-2-3.json": record,
  });
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error("asset routing must not call the GitHub API"); };
  try {
    const env = { RELEASES: bucket };
    const binary = await gateway.fetch(new Request(`https://repo.getpatched.dev/pool/main/l/libxml2/${binaryName}`), env);
    assert.equal(binary.status, 302);
    assert.equal(binary.headers.get("location"), `https://github.com/getpatched/packaging-libxml2/releases/download/getpatched/1.2.3/${binaryName}`);
    const source = await gateway.fetch(new Request(`https://repo.getpatched.dev/pool/main/l/libxml2/${sourceName}`), env);
    assert.equal(source.status, 302);
    assert.equal(source.headers.get("location"), `https://github.com/getpatched/packaging-libxml2/releases/download/getpatched-source/1.2.3/${sourceName}`);
    const traversal = await gateway.fetch(new Request(`https://repo.getpatched.dev/pool/main/l/libxml2/%2e%2e%2F${binaryName}`), env);
    assert.equal(traversal.status, 400);

    const gated = new MemoryBucket({ "release-state/libxml2-1-2-3.json": {
      ...record, state: "sponsor-period", public_release_id: undefined,
      sponsor_publication_complete: true, public_after: new Date(Date.now() + 86400000).toISOString(),
    } });
    const denied = await gateway.fetch(new Request(`https://early.getpatched.dev/pool/main/l/libxml2/${binaryName}`), { RELEASES: gated });
    assert.equal(denied.status, 401);
    assert.equal(denied.headers.get("cache-control"), "private, no-store");

    const gatedBytes = Buffer.from("sponsor-only package bytes");
    const gatedDigest = createHash("sha256").update(gatedBytes).digest("hex");
    const gatedKey = `staging/libxml2-1-2-3/${gatedDigest}`;
    const now = new Date();
    const sponsorToken = `getpatched_${"c".repeat(64)}`;
    const sponsorTokenHash = createHash("sha256").update(sponsorToken).digest("hex");
    const sponsorBucket = new MemorySponsorBucket({
      "release-state/libxml2-1-2-3.json": {
        ...record,
        state: "sponsor-period",
        public_release_id: undefined,
        sponsor_publication_complete: true,
        public_contribution_spdx: "MIT", channel_terms_sha256: channel.termsSha256, sponsor_clock_pending: false,
        sponsor_published_at: now.toISOString(),
        public_after: new Date(now.getTime() + 168 * 3600000).toISOString(),
        required_assets: [{ name: binaryName, sha256: gatedDigest, r2_key: gatedKey }],
      },
      [`apt-device-tokens/${sponsorTokenHash}.json`]: {
        channel_terms_sha256: channel.termsSha256, channel_terms_accepted_at: now.toISOString(),
        github_user_id: 17, expires_at: new Date(now.getTime() + 86400000).toISOString(),
      },
      "sponsor-entitlements/current.json": {
        organization: "getpatched", authority: "github-sponsors-graphql-active-only",
        sponsors: [{ github_user_id: 17, tier_ids: ["tier-early"] }],
        reconciled_at: now.toISOString(), valid_until: new Date(now.getTime() + 1800000).toISOString(),
      },
    }, gatedKey, gatedBytes);
    const sponsorAuthorization = `Basic ${btoa(`apt:${sponsorToken}`)}`;
    const publicChannelEarlyBinary = await gateway.fetch(new Request(
      `https://repo.getpatched.dev/pool/main/l/libxml2/${binaryName}`,
      { headers: { authorization: sponsorAuthorization } },
    ), { SPONSOR_CHANNEL_SHA256: channel.termsSha256, RELEASES: sponsorBucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" });
    assert.equal(publicChannelEarlyBinary.status, 404, "a valid sponsor credential must not expose a gated package from the public channel");
    const earlyChannelBinary = await gateway.fetch(new Request(
      `https://early.getpatched.dev/pool/main/l/libxml2/${binaryName}`,
      { headers: { authorization: sponsorAuthorization } },
    ), { SPONSOR_CHANNEL_SHA256: channel.termsSha256, RELEASES: sponsorBucket });
    assert.equal(earlyChannelBinary.status, 200, "the same gated package remains available from the authenticated early channel");
    assert.equal(await earlyChannelBinary.text(), "sponsor-only package bytes");

    const promoted = new MemoryBucket({ "release-state/libxml2-1-2-3.json": {
      ...record, state: "public", public_release_id: 901,
    } });
    const afterPromotion = await gateway.fetch(new Request(`https://repo.getpatched.dev/pool/main/l/libxml2/${binaryName}`), {
      RELEASES: promoted,
    });
    assert.equal(afterPromotion.status, 302);
    assert.equal(afterPromotion.headers.get("location"), `https://github.com/getpatched/packaging-libxml2/releases/download/getpatched/1.2.3/${binaryName}`);
    assert.equal(afterPromotion.headers.get("cache-control"), "public, max-age=300");
  } finally { globalThis.fetch = originalFetch; }
});

test("public pool URLs need no GitHub credentials and preserve release tag and filename encoding", async () => {
  const version = "2.9.10+dfsg-5ubuntu0.20.04.10+getpatched1";
  const binaryName = `libxml2_${version}_amd64.deb`;
  const sourceName = `libxml2_${version}.dsc`;
  const record = {
    id: "libxml2-focal", state: "public", repository: "getpatched/packaging-libxml2",
    tag: `getpatched/ubuntu-focal-amd64/${version}`, sponsor_delay_hours: 168,
    public_release_id: 901, source_release_id: 902,
    source_release_tag: `getpatched-source/ubuntu-focal-amd64/${version}`,
    required_assets: [{ name: binaryName, sha256: "a".repeat(64), r2_key: "staging/libxml2/binary" }],
    source_assets: [{ name: sourceName, sha256: "b".repeat(64), r2_key: "staging/libxml2/source" }],
  };
  const stateKey = "release-state/libxml2-focal.json";
  const bucket = new MemoryBucket({ [stateKey]: record });
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error("asset routing must not call the GitHub API"); };
  try {
    const base = "https://repo.getpatched.dev/pool/main/l/libxml2/";
    for (const [name, tag] of [[binaryName, "getpatched"], [sourceName, "getpatched-source"]]) {
      const response = await gateway.fetch(new Request(base + encodeURIComponent(name), { method: "HEAD" }), { RELEASES: bucket });
      assert.equal(response.status, 302);
      assert.equal(response.headers.get("location"),
        `https://github.com/getpatched/packaging-libxml2/releases/download/${tag}/ubuntu-focal-amd64/${encodeURIComponent(version)}/${encodeURIComponent(name)}`);
      assert.equal(response.headers.get("referrer-policy"), "no-referrer");
    }
    const mismatched = new MemoryBucket({ [stateKey]: { ...record, source_release_tag: "getpatched-source/other" } });
    const response = await gateway.fetch(new Request(base + encodeURIComponent(sourceName)), { RELEASES: mismatched });
    assert.equal(response.status, 502);
    assert.equal(response.headers.get("location"), null);
  } finally { globalThis.fetch = originalFetch; }
});

test("an earlier prepared release cannot shadow an identical published source tarball", async () => {
  const name = "libarchive_3.4.0.orig.tar.gz";
  const digest = "b".repeat(64);
  const records = [1, 2].map((revision) => ({
    id: `libarchive-getpatched${revision}`, state: revision === 1 ? "prepared" : "public",
    repository: "getpatched/packaging-libarchive",
    tag: `getpatched/3.4.0-2ubuntu1.5+getpatched${revision}`,
    source_release_id: revision === 1 ? undefined : 902, sponsor_delay_hours: 0,
    required_assets: [{ name: `libarchive13_getpatched${revision}_amd64.deb`, sha256: "a".repeat(64), r2_key: `staging/libarchive-getpatched${revision}/binary` }],
    source_assets: [{ name, sha256: digest, r2_key: `staging/libarchive-getpatched${revision}/source` }],
  }));
  const bucket = new MemoryBucket(Object.fromEntries(records.map((record) => [`release-state/${record.id}.json`, record])));
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error("asset routing must not call the GitHub API"); };
  try {
    const response = await gateway.fetch(new Request(`https://repo.getpatched.dev/pool/main/l/libarchive/${name}`), {
      RELEASES: bucket,
    });
    assert.equal(response.status, 302);
    assert.equal(response.headers.get("location"),
      `https://github.com/getpatched/packaging-libarchive/releases/download/getpatched-source/3.4.0-2ubuntu1.5%2Bgetpatched2/${name}`);
  } finally { globalThis.fetch = originalFetch; }
});

test("old by-hash indexes remain served from a retained eligible snapshot after activation", async () => {
  const incompleteId = "focal-20261025T170000-r3-public";
  const oldId = "focal-20261025T180000-r1-public";
  const newId = "focal-20261025T190000-r2-public";
  const bytes = Buffer.from("old index bytes");
  const digest = createHash("sha256").update(bytes).digest("hex");
  const path = `dists/focal/main/binary-amd64/Packages/by-hash/SHA256/${digest}`;
  const files = [{ path, size: bytes.length, sha256: digest, content_type: "text/plain; charset=utf-8" }];
  const entries = {
    "repository-current/public.json": { id: newId },
    [`repository-snapshots/public/${newId}.json`]: { id: newId, channel: "public", release_ids: [], files: [] },
    [`repository-snapshots/public/${incompleteId}.json`]: { id: incompleteId, channel: "public", release_ids: [], files },
    [`repository-snapshots/public/${oldId}.json`]: { id: oldId, channel: "public", release_ids: [], files },
  };
  const bucket = new MemoryAssetBucket(null);
  bucket.entries = new Map(Object.entries(entries).map(([key, value]) => [key, { value, etag: `etag-${key}` }]));
  const objectKey = `repository-snapshots/public/${oldId}/${path}`;
  bucket.assets.set(objectKey, { size: bytes.length, checksums: { sha256: Buffer.from(digest, "hex") }, body: bytes });
  const originalGet = bucket.get.bind(bucket);
  bucket.get = async (key) => {
    const asset = bucket.assets.get(key);
    if (asset) return { ...asset, body: new Response(asset.body).body };
    return originalGet(key);
  };
  const response = await gateway.fetch(new Request(`https://repo.getpatched.dev/${path}`), { RELEASES: bucket });
  assert.equal(response.status, 200);
  assert.equal(await response.text(), bytes.toString());
});

test("APT snapshot manifests activate atomically after R2 readback and serve stable dists paths", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const keyId = "snapshot-environment-test";
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: keyId, use: "sig", alg: "RS256" };
  const release = {
    id: "pilot", state: "public", repository: "getpatched/packaging-libarchive", tag: "getpatched/3.4.0-2ubuntu1.5+getpatched1",
    source_commit: "b".repeat(40), release_checks_passed: true, sponsor_delay_hours: 0,
    required_assets: [{ name: "libarchive_amd64.deb", sha256: "a".repeat(64), r2_key: `staging/pilot/${"a".repeat(64)}` }],
  };
  const bucket = new MemorySnapshotBucket({ "release-state/pilot.json": release });
  const env = { RELEASES: bucket };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => String(url).includes("/.well-known/jwks") ? Response.json({ keys: [jwk] }) : Response.json({});
  const snapshotClaims = {
    workflow_ref: "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main",
    event_name: "workflow_dispatch",
  };
  const authorization = `Bearer ${signedOidcToken(privateKey, snapshotClaims, privateKey, keyId)}`;
  const builderAuthorization = `Bearer ${signedOidcToken(privateKey, { ...snapshotClaims, environment: "getpatched-index-build" }, privateKey, keyId)}`;
  const stagingAuthorization = `Bearer ${signedOidcToken(privateKey, {}, privateKey, keyId)}`;
    const builderReleaseAuthorization = `Bearer ${signedOidcToken(privateKey, { ...snapshotClaims, environment: "getpatched-index-build" }, privateKey, keyId)}`;
  const buildStamp = recentSnapshotStamp(60);
  const firstId = `focal-${buildStamp}-r40210000000-public`;
  const contents = new Map([
    ["dists/focal/Release", "Origin: GetPatched\nSuite: focal\n"],
    ["dists/focal/InRelease", "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nOrigin: GetPatched\n"],
    ["dists/focal/Release.gpg", "-----BEGIN PGP SIGNATURE-----\nvalid test fixture\n-----END PGP SIGNATURE-----\n"],
    ["dists/focal/main/binary-amd64/Packages", "Package: libarchive\nVersion: 3.4.0-2ubuntu1.5+getpatched1\n"],
    ["dists/focal/main/binary-amd64/Packages.gz", "gzip fixture"],
    ["dists/focal/main/binary-amd64/Packages.xz", "xz fixture"],
    ["dists/focal/main/source/Sources", "Package: libarchive\n"],
    ["dists/focal/main/source/Sources.gz", "gzip source fixture"],
    ["dists/focal/main/source/Sources.xz", "xz source fixture"],
    ["getpatched-archive-keyring.gpg", "public key fixture"],
  ]);
  const files = [...contents].map(([path, content]) => ({ path, size: Buffer.byteLength(content), sha256: createHash("sha256").update(content).digest("hex") }));
  try {
    const request = (url, method, body) => new Request(url, {
      method, headers: { authorization, ...(body === undefined ? {} : { "content-length": String(Buffer.byteLength(body)) }) }, body,
    });
    const stagingRequest = (url, method, body) => new Request(url, {
      method, headers: { authorization: stagingAuthorization, ...(body === undefined ? {} : { "content-length": String(Buffer.byteLength(body)) }) }, body,
    });
    const stagingRegistration = await gateway.fetch(stagingRequest("https://repo.getpatched.dev/internal/repository-snapshots/public", "POST", JSON.stringify({ id: "staging-cannot-publish", release_ids: ["pilot"], files })), env);
    assert.equal(stagingRegistration.status, 401, "the artifact staging workflow cannot register repository metadata");
    const builderReleaseRegistration = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/releases", {
      method: "POST", headers: { authorization: builderReleaseAuthorization, "content-length": "2" }, body: "{}",
    }), env);
    assert.equal(builderReleaseRegistration.status, 401, "the index builder cannot register package releases");
    const registration = await gateway.fetch(request("https://repo.getpatched.dev/internal/repository-snapshots/public", "POST", JSON.stringify({ id: firstId, release_ids: ["pilot"], files })), env);
    assert.equal(registration.status, 201);
    const replay = await gateway.fetch(request("https://repo.getpatched.dev/internal/repository-snapshots/public", "POST", JSON.stringify({ id: firstId, release_ids: ["pilot"], files })), env);
    assert.equal(replay.status, 200, "repeated registration of the same immutable manifest is safe");
    bucket.entries.set("release-state/gated.json", {
      value: { ...release, id: "gated", state: "sponsor-period", repository: "getpatched/packaging-libxml2", tag: "getpatched/2.9.10+dfsg-5ubuntu0.20.04.10+getpatched1", sponsor_delay_hours: 168, sponsor_publication_complete: true, public_after: new Date(Date.now() + 86400000).toISOString() },
      etag: "gated-release",
    });
    const prematurePublic = await gateway.fetch(request("https://repo.getpatched.dev/internal/repository-snapshots/public", "POST", JSON.stringify({ id: "focal-20261025T130000-r40210000000-public", release_ids: ["gated"], files })), env);
    assert.equal(prematurePublic.status, 409, "a seven-day release cannot enter the anonymous public index before promotion");
    const beforeUpload = await gateway.fetch(request(`https://repo.getpatched.dev/internal/repository-snapshots/public/${firstId}/activate`, "POST", "{}"), env);
    assert.equal(beforeUpload.status, 409);
    for (const [path, content] of contents) {
      const result = await gateway.fetch(request(`https://repo.getpatched.dev/internal/repository-snapshots/public/${firstId}/files/${path}`, "PUT", content), env);
      assert.equal(result.status, 201, path);
    }
    const stagingUpload = await gateway.fetch(stagingRequest(`https://repo.getpatched.dev/internal/repository-snapshots/public/${firstId}/files/dists/focal/Release`, "PUT", contents.get("dists/focal/Release")), env);
    assert.equal(stagingUpload.status, 401, "the artifact staging workflow cannot write repository metadata");
    const stagingActivation = await gateway.fetch(stagingRequest(`https://repo.getpatched.dev/internal/repository-snapshots/public/${firstId}/activate`, "POST", "{}"), env);
    assert.equal(stagingActivation.status, 401, "the artifact staging workflow cannot activate repository metadata");
    const activated = await gateway.fetch(request(`https://repo.getpatched.dev/internal/repository-snapshots/public/${firstId}/activate`, "POST", "{}"), env);
    assert.equal(activated.status, 201);
    bucket.entries.get("repository-current/public.json").value.activated_at = "2026-10-25T12:01:00.050Z";
    assert.deepEqual(bucket.entries.get("repository-history/public.json").value.snapshot_ids, [firstId]);
    const inventoryAfterActivation = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/public/releases", { headers: { authorization: builderAuthorization } }), env);
    assert.equal(inventoryAfterActivation.status, 200);
    const observed = await inventoryAfterActivation.json();
    assert.deepEqual(observed.active_snapshot, { id: firstId, release_ids: ["pilot"], healthy: true });
    assert.equal(observed.active_pointer_etag, bucket.entries.get("repository-current/public.json").etag);
    const activeReleaseObject = bucket.blobs.get(`repository-snapshots/public/${firstId}/dists/focal/Release`);
    activeReleaseObject.customMetadata.path = "tampered";
    const unhealthyInventory = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/public/releases", { headers: { authorization: builderAuthorization } }), env);
    assert.equal((await unhealthyInventory.json()).active_snapshot.healthy, false, "a corrupted active snapshot must be rebuilt rather than treated as unchanged");
    activeReleaseObject.customMetadata.path = "dists/focal/Release";
    const served = await gateway.fetch(new Request("https://repo.getpatched.dev/dists/focal/InRelease"), env);
    assert.equal(served.status, 200);
    assert.equal(await served.text(), contents.get("dists/focal/InRelease"));
    assert.equal(served.headers.get("cache-control"), "public, max-age=300");

    const secondId = `focal-${recentSnapshotStamp(48 * 60)}-r40210000000-public`;
    const buildKey = `repository-snapshot-builds/public/${secondId}.json`;
    const registrationUrl = "https://repo.getpatched.dev/internal/repository-snapshots/public";
    const signatureFiles = Object.fromEntries(
      ["dists/focal/InRelease", "dists/focal/Release.gpg", "getpatched-archive-keyring.gpg"]
        .map((path) => [path, Buffer.from(contents.get(path)).toString("base64")]),
    );
    const signedManifest = { id: secondId, release_ids: ["pilot"], files, active_pointer_etag: observed.active_pointer_etag,
      signature_files: signatureFiles };
    const signingStateUrl = `${registrationUrl}/${secondId}/signing-state`;
    const unauthorizedState = await gateway.fetch(stagingRequest(signingStateUrl, "GET"), env);
    assert.equal(unauthorizedState.status, 401);
    const initialSigningState = await gateway.fetch(request(signingStateUrl, "GET"), env);
    assert.deepEqual(await initialSigningState.json(), { id: secondId, state: "unregistered" });
    const missingBuild = await gateway.fetch(request(registrationUrl, "POST", JSON.stringify(signedManifest)), env);
    assert.equal(missingBuild.status, 409, "pruning before signed registration must not drop the inventory binding");
    bucket.entries.set(buildKey, { value: { active_pointer_etag: observed.active_pointer_etag, files: [] }, etag: "build" });
    const wrongBinding = await gateway.fetch(request(registrationUrl, "POST", JSON.stringify({ ...signedManifest, active_pointer_etag: null })), env);
    assert.equal(wrongBinding.status, 409);
    const wrongSignature = { ...signatureFiles, "getpatched-archive-keyring.gpg": Buffer.from("x".repeat(contents.get("getpatched-archive-keyring.gpg").length)).toString("base64") };
    const corruptRegistration = await gateway.fetch(request(registrationUrl, "POST", JSON.stringify({ ...signedManifest, signature_files: wrongSignature })), env);
    assert.equal(corruptRegistration.status, 400);
    const leaseKey = "release-reconciliation-lock/public-focal-amd64.json";
    const read = bucket.get.bind(bucket);
    bucket.get = async (key) => {
      const loaded = await read(key);
      if (key === buildKey) {
        bucket.entries.set(leaseKey, { value: { owner: "retention", expires_at: Date.now() + 60_000 }, etag: "replacement" });
        bucket.entries.delete(buildKey);
      }
      return loaded;
    };
    const lostRegistration = await gateway.fetch(request(registrationUrl, "POST", JSON.stringify(signedManifest)), env);
    bucket.get = read;
    assert.equal(lostRegistration.status, 409);
    assert.equal(bucket.entries.has(`repository-snapshots/public/${secondId}.json`), false);
    bucket.entries.delete(leaseKey);
    bucket.entries.set(buildKey, { value: { active_pointer_etag: observed.active_pointer_etag, files: [] }, etag: "recovered-build" });
    const secondRegistration = await gateway.fetch(request(registrationUrl, "POST", JSON.stringify(signedManifest)), env);
    assert.equal(secondRegistration.status, 201, "first signing can reuse older bound staging while its manifest still exists");
    const resumedState = await gateway.fetch(request(signingStateUrl, "GET"), env);
    assert.deepEqual(await resumedState.json(), { id: secondId, state: "registered", signature_files: signatureFiles });
    const releasePath = `${registrationUrl}/${secondId}/files/dists/focal/Release`;
    bucket.entries.set(leaseKey, { value: { owner: "retention", expires_at: Date.now() + 60_000 }, etag: "retention" });
    const blockedUpload = await gateway.fetch(request(releasePath, "PUT", contents.get("dists/focal/Release")), env);
    assert.equal(blockedUpload.status, 409);
    assert.equal(blockedUpload.headers.get("retry-after"), "5");
    assert.equal(bucket.blobs.has(`repository-snapshots/public/${secondId}/dists/focal/Release`), false);
    bucket.entries.delete(leaseKey);
    const deferred = [];
    const resumedUpload = await gateway.fetch(request(releasePath, "PUT", contents.get("dists/focal/Release")), env,
      { waitUntil: (promise) => deferred.push(promise) });
    assert.equal(resumedUpload.status, 201);
    assert.equal(deferred.length, 1, "the Worker keeps the upload and its lease cleanup alive after disconnect");
    await Promise.all(deferred);
    assert.equal(bucket.entries.get(leaseKey).value.expires_at, 0);
    bucket.entries.delete(buildKey);
    const signedReplay = await gateway.fetch(request(registrationUrl, "POST", JSON.stringify(signedManifest)), env);
    assert.equal(signedReplay.status, 200, "an exact signed replay uses the immutable binding after staging is gone");
    for (const [path, content] of contents) {
      const uploaded = await gateway.fetch(request(`https://repo.getpatched.dev/internal/repository-snapshots/public/${secondId}/files/${path}`, "PUT", content), env);
      assert.equal(uploaded.status, path === "dists/focal/Release" ? 200 : 201, path);
    }
    const pointer = bucket.entries.get("repository-current/public.json");
    bucket.entries.set("repository-current/public.json", { ...pointer, etag: "changed-after-build" });
    const activateSecond = `https://repo.getpatched.dev/internal/repository-snapshots/public/${secondId}/activate`;
    const staleInventory = await gateway.fetch(request(activateSecond, "POST", "{}"), env);
    assert.equal(staleInventory.status, 409);
    assert.match((await staleInventory.json()).error, /changed since build inventory/);
    assert.equal(bucket.entries.get("repository-current/public.json").value.id, firstId);
    bucket.entries.set("repository-current/public.json", pointer);
    bucket.entries.set("release-state/another-release.json", {
      value: { ...release, id: "another-release" }, etag: "another-release",
    });
    const changedReleaseSet = await gateway.fetch(request(activateSecond, "POST", "{}"), env);
    assert.equal(changedReleaseSet.status, 409);
    assert.match((await changedReleaseSet.json()).error, /eligible releases changed/);
    assert.equal(bucket.entries.get("repository-current/public.json").etag, pointer.etag);
    bucket.entries.delete("release-state/another-release.json");
    const inventoryLock = "release-reconciliation-lock/inventory/ubuntu-focal-amd64.json";
    const inventoryList = bucket.list.bind(bucket);
    bucket.list = async (options) => {
      if (options.prefix === "release-state/") {
        bucket.entries.set(inventoryLock, { value: { owner: "replacement", expires_at: Date.now() + 60_000 }, etag: "replacement" });
      }
      return inventoryList(options);
    };
    const leaseLostActivation = await gateway.fetch(request(activateSecond, "POST", "{}"), env);
    bucket.list = inventoryList;
    bucket.entries.delete(inventoryLock);
    assert.equal(leaseLostActivation.status, 409);
    assert.match((await leaseLostActivation.json()).error, /lost its reconciliation lease/);
    assert.equal(bucket.entries.get("repository-current/public.json").etag, pointer.etag);
    const pointerKey = "repository-current/public.json";
    const originalPut = bucket.put.bind(bucket);
    bucket.put = async (key, body, options) => {
      if (key === pointerKey && JSON.parse(body).id === secondId) {
        await originalPut(pointerKey, JSON.stringify({
          ...pointer.value, revision: "inventory-transition", inventory_etag: pointer.etag,
          inventory_pending: { key: "release-state/new-release.json", state: "public" },
        }), { onlyIf: { etagMatches: pointer.etag } });
      }
      return originalPut(key, body, options);
    };
    const fencedActivation = await gateway.fetch(request(activateSecond, "POST", "{}"), env);
    bucket.put = originalPut;
    assert.equal(fencedActivation.status, 409);
    assert.equal(bucket.entries.get(pointerKey).value.id, firstId,
      "an inventory fence must invalidate a delayed activation even after its lease check");
    const pendingInventory = await gateway.fetch(request(activateSecond, "POST", "{}"), env);
    assert.equal(pendingInventory.status, 409);
    assert.match((await pendingInventory.json()).error, /unfinished release transition/);
    bucket.entries.set(pointerKey, pointer);
    const historyKey = "repository-history/public.json";
    const firstHistory = bucket.entries.get(historyKey);
    bucket.entries.delete(historyKey);
    const put = bucket.put.bind(bucket);
    bucket.put = async (key, ...args) => {
      if (key === historyKey) throw new Error("transient history write failure");
      return put(key, ...args);
    };
    const withoutHistory = await gateway.fetch(request(activateSecond, "POST", "{}"), env);
    assert.equal(withoutHistory.status, 503);
    assert.equal(bucket.entries.get("repository-current/public.json").value.id, firstId,
      "reconcile history before replacing even a first-generation pointer without a predecessor");
    bucket.entries.set(historyKey, firstHistory);
    const secondActivation = await gateway.fetch(request(activateSecond, "POST", "{}"), env);
    bucket.put = put;
    assert.equal(secondActivation.status, 503);
    assert.equal((await secondActivation.json()).history_update_pending, true);
    assert.equal(bucket.entries.get("repository-current/public.json").value.id, secondId);
    const otherRun = `Bearer ${signedOidcToken(privateKey, { ...snapshotClaims, run_id: "40210000001" }, privateKey, keyId)}`;
    const otherRunState = await gateway.fetch(new Request(signingStateUrl, { headers: { authorization: otherRun } }), env);
    assert.equal(otherRunState.status, 409);
    const legacy = await gateway.fetch(new Request(`https://repo.getpatched.dev/internal/repository-snapshots/public/${firstId}/activate`, {
      method: "POST", headers: { authorization: otherRun }, body: "{}",
    }), env);
    assert.equal(legacy.status, 409);
    const staleSameRun = await gateway.fetch(request(`https://repo.getpatched.dev/internal/repository-snapshots/public/${firstId}/activate`, "POST", "{}"), env);
    assert.equal(staleSameRun.status, 409);
    assert.equal(bucket.entries.get("repository-current/public.json").value.id, secondId);
    const rollbackUrl = `https://repo.getpatched.dev/internal/repository-snapshots/public/${firstId}/rollback`;
    const activeEtag = bucket.entries.get("repository-current/public.json").etag;
    const committedState = await gateway.fetch(request(signingStateUrl, "GET"), env);
    assert.deepEqual(await committedState.json(), { id: secondId, state: "active", active_pointer_etag: activeEtag });
    const guard = (id, etag = activeEtag) => JSON.stringify({ expected_active_id: id, expected_active_etag: etag });
    bucket.put = async (key, ...args) => {
      if (key === historyKey) throw new Error("transient history write failure");
      return put(key, ...args);
    };
    const pendingHistory = await gateway.fetch(request(rollbackUrl, "POST", guard(secondId)), env);
    bucket.put = put;
    assert.equal(pendingHistory.status, 503);
    assert.equal(bucket.entries.get("repository-current/public.json").value.id, secondId);
    const stale = await gateway.fetch(request(rollbackUrl, "POST", guard(firstId)), env);
    assert.equal(stale.status, 409);
    const staleEtag = await gateway.fetch(request(rollbackUrl, "POST", guard(secondId, "older-pointer-version")), env);
    assert.equal(staleEtag.status, 409);
    assert.equal(staleEtag.headers.get("retry-after"), null);
    assert.equal(bucket.entries.get("repository-current/public.json").value.id, secondId);
    assert.deepEqual(bucket.entries.get(historyKey).value.snapshot_ids, [firstId],
      "stale recovery requests must not rewrite pending history");
    const missing = await gateway.fetch(request(rollbackUrl, "POST", "{}"), env);
    assert.equal(missing.status, 400);
    const invalid = await gateway.fetch(request(rollbackUrl, "POST", guard("jammy-amd64-20261025T120100-r40210000000-public")), env);
    assert.equal(invalid.status, 400);
    const denied = await gateway.fetch(stagingRequest(rollbackUrl, "POST", guard(secondId)), env);
    assert.equal(denied.status, 401);
    const previousGet = bucket.get.bind(bucket);
    const priorPointer = bucket.entries.get(pointerKey);
    const priorHistory = bucket.entries.get(historyKey);
    bucket.get = async (key) => {
      if (key === historyKey) {
        bucket.entries.set(pointerKey, { value: { ...priorPointer.value, id: firstId, previous_id: secondId }, etag: "newer-pointer" });
        bucket.entries.set(historyKey, { value: { ...priorHistory.value, snapshot_ids: [firstId, secondId] }, etag: "newer-history" });
      }
      return previousGet(key);
    };
    const delayedRepair = await gateway.fetch(request(rollbackUrl.replace(firstId, secondId), "POST", guard(secondId)), env);
    bucket.get = previousGet;
    assert.equal(delayedRepair.status, 409);
    assert.deepEqual(bucket.entries.get(historyKey).value.snapshot_ids, [firstId, secondId],
      "a late repair cannot prepend its snapshot to newer rollback history");
    bucket.entries.set(pointerKey, priorPointer);
    bucket.entries.set(historyKey, priorHistory);
    const repair = await gateway.fetch(request(rollbackUrl.replace(firstId, secondId), "POST", guard(secondId)), env);
    assert.equal(repair.status, 200);
    assert.equal((await repair.json()).replay, true);
    assert.deepEqual(bucket.entries.get(historyKey).value.snapshot_ids, [secondId, firstId]);
    const firstRecordKey = `repository-snapshots/public/${firstId}.json`;
    const firstRecord = bucket.entries.get(firstRecordKey);
    bucket.entries.delete(firstRecordKey);
    const prunedSigningState = await gateway.fetch(request(signingStateUrl.replace(secondId, firstId), "GET"), env);
    assert.deepEqual(await prunedSigningState.json(), { id: firstId, state: "superseded" });
    const historyRecord = bucket.entries.get(historyKey);
    bucket.entries.set(historyKey, { ...historyRecord, value: {
      ...historyRecord.value,
      snapshot_ids: [secondId, ...Array.from({ length: 5 }, (_, number) => `focal-${buildStamp}-r${number}-public`)],
    } });
    const evictedSigningState = await gateway.fetch(request(signingStateUrl.replace(secondId, firstId), "GET"), env);
    assert.deepEqual(await evictedSigningState.json(), { id: firstId, state: "superseded" },
      "a completed target remains recognizable beyond the rollback history");
    bucket.entries.set(historyKey, historyRecord);
    bucket.entries.set(firstRecordKey, firstRecord);
    const neverActiveId = `focal-${recentSnapshotStamp(58)}-r40210000000-public`;
    const registeredOnly = await gateway.fetch(request("https://repo.getpatched.dev/internal/repository-snapshots/public", "POST",
      JSON.stringify({ id: neverActiveId, release_ids: ["pilot"], files })), env);
    assert.equal(registeredOnly.status, 201);
    for (const [path, content] of contents) {
      const uploaded = await gateway.fetch(request(`https://repo.getpatched.dev/internal/repository-snapshots/public/${neverActiveId}/files/${path}`, "PUT", content), env);
      assert.equal(uploaded.status, 201, path);
    }
    const notRetained = await gateway.fetch(request(rollbackUrl.replace(firstId, neverActiveId), "POST", guard(secondId)), env);
    assert.equal(notRetained.status, 409);
    assert.match((await notRetained.json()).error, /outside the rollback history/);
    const retiredKey = `repository-snapshots/public/${neverActiveId}.json`;
    const retiredSnapshot = bucket.entries.get(retiredKey);
    bucket.entries.set(retiredKey, { ...retiredSnapshot, value: { ...retiredSnapshot.value, retired: true } });
    const retired = await gateway.fetch(request(`${registrationUrl}/${neverActiveId}/activate`, "POST", "{}"), env);
    assert.equal(retired.status, 409);
    assert.match((await retired.json()).error, /retired/);
    assert.equal(bucket.entries.get("repository-current/public.json").value.id, secondId);
    const rollback = await gateway.fetch(request(rollbackUrl, "POST", guard(secondId)), env);
    assert.equal(rollback.status, 201);
    assert.equal((await rollback.json()).id, firstId);
    assert.equal(bucket.entries.get("repository-current/public.json").value.id, firstId);
    assert.deepEqual(bucket.entries.get("repository-history/public.json").value.snapshot_ids, [firstId, secondId]);
    bucket.entries.delete("repository-history/public.json");
    const staleBuild = await gateway.fetch(request(`https://repo.getpatched.dev/internal/repository-snapshots/public/${secondId}/activate`, "POST", "{}"), env);
    assert.equal(staleBuild.status, 409, "a build from before the latest pointer change stays blocked without history");
    assert.equal(bucket.entries.get("repository-current/public.json").value.id, firstId);
    const restored = await gateway.fetch(new Request("https://repo.getpatched.dev/dists/focal/InRelease"), env);
    assert.equal(await restored.text(), contents.get("dists/focal/InRelease"));

    const keyring = await gateway.fetch(new Request("https://early.getpatched.dev/getpatched-archive-keyring.gpg"), env);
    assert.equal(keyring.status, 200, "the public trust anchor remains anonymously available");
    const privateIndex = await gateway.fetch(new Request("https://early.getpatched.dev/dists/focal/InRelease"), env);
    assert.equal(privateIndex.status, 401);
    assert.equal(privateIndex.headers.get("cache-control"), "private, no-store");
    assert.equal((await gateway.fetch(new Request("https://repo.getpatched.dev/dists/focal/unknown"), env)).status, 404);

    const expiredEarlyId = `focal-${recentSnapshotStamp(58)}-r40210000000-early`;
    const earlyRegistration = await gateway.fetch(request("https://repo.getpatched.dev/internal/repository-snapshots/early", "POST", JSON.stringify({ id: expiredEarlyId, release_ids: ["gated", "pilot"], files })), env);
    assert.equal(earlyRegistration.status, 201);
    for (const [path, content] of contents) {
      const result = await gateway.fetch(request(`https://repo.getpatched.dev/internal/repository-snapshots/early/${expiredEarlyId}/files/${path}`, "PUT", content), env);
      assert.equal(result.status, 201, path);
    }
    const expiredRelease = bucket.entries.get("release-state/gated.json");
    expiredRelease.value.public_after = new Date(Date.now() - 1000).toISOString();
    bucket.entries.set("release-state/gated.json", expiredRelease);
    const expiredActivation = await gateway.fetch(request(`https://repo.getpatched.dev/internal/repository-snapshots/early/${expiredEarlyId}/activate`, "POST", "{}"), env);
    assert.equal(expiredActivation.status, 201, "sponsor snapshots remain available until public promotion completes");
  } finally { globalThis.fetch = originalFetch; }
});

test("protected retention keeps the active snapshot and five rollback snapshots while deleting older objects", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const keyId = "snapshot-retention-test";
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: keyId, use: "sig", alg: "RS256" };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => String(url).includes("/.well-known/jwks") ? Response.json({ keys: [jwk] }) : Response.json({});
  const claims = {
    workflow_ref: "getpatched/platform/.github/workflows/repository-snapshot.yml@refs/heads/main",
    event_name: "schedule", environment: "getpatched-signing",
  };
  const signerAuthorization = `Bearer ${signedOidcToken(privateKey, claims, privateKey, keyId)}`;
  const bucket = new MemorySnapshotBucket({ "release-state/pilot.json": {
    id: "pilot", state: "public", repository: "getpatched/packaging-libarchive", tag: "getpatched/1.2.3",
    source_commit: "b".repeat(40), sponsor_delay_hours: 0, release_checks_passed: true,
    required_assets: [{ name: "libarchive.deb", sha256: "a".repeat(64), r2_key: `staging/pilot/${"a".repeat(64)}` }],
  } });
  bucket.listPageSize = 3;
  const paths = [
    "dists/focal/Release", "dists/focal/InRelease", "dists/focal/Release.gpg",
    "dists/focal/main/binary-amd64/Packages", "dists/focal/main/binary-amd64/Packages.gz", "dists/focal/main/binary-amd64/Packages.xz",
    "dists/focal/main/source/Sources", "dists/focal/main/source/Sources.gz", "dists/focal/main/source/Sources.xz",
    "getpatched-archive-keyring.gpg",
  ];
  const files = paths.map((path) => ({ path, size: 1, sha256: createHash("sha256").update("x").digest("hex") }));
  const ids = Array.from({ length: 8 }, (_, index) => `focal-202610${String(17 + index).padStart(2, "0")}T000000-r${100 + index}-public`);
  ids.forEach((id, index) => {
    bucket.entries.set(`repository-snapshots/public/${id}.json`, {
      value: { id, channel: "public", suite: "focal", architecture: "amd64", release_ids: ["pilot"], files, created_at: new Date(Date.UTC(2026, 9, 17 + index)).toISOString() },
      etag: `snapshot-${index}`,
    });
    for (const file of files) {
      const digest = createHash("sha256").update("x").digest();
      bucket.blobs.set(`repository-snapshots/public/${id}/${file.path}`, {
        bytes: Buffer.from("x"), size: 1, checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
        customMetadata: { snapshotId: id, channel: "public", path: file.path },
      });
    }
  });
  bucket.entries.set("repository-history/public.json", {
    value: { channel: "public", snapshot_ids: [ids[0], ids[7], ids[6], ids[5], ids[4], ids[3]], updated_at: "2026-10-24T00:00:00.000Z" },
    etag: "snapshot-history",
  });
  const buildFiles = [
    "dists/focal/Release", "dists/focal/main/binary-amd64/Packages", "dists/focal/main/binary-amd64/Packages.gz",
    "dists/focal/main/binary-amd64/Packages.xz", "dists/focal/main/source/Sources", "dists/focal/main/source/Sources.gz",
    "dists/focal/main/source/Sources.xz",
  ].map((path) => ({ path, size: 1, sha256: createHash("sha256").update("x").digest("hex") }));
  const buildIdAt = (timestamp, run) => {
    const iso = new Date(timestamp).toISOString();
    return `focal-${iso.slice(0, 10).replaceAll("-", "")}T${iso.slice(11, 19).replaceAll(":", "")}-r${run}-public`;
  };
  const staleBuildAt = Date.now() - 48 * 60 * 60 * 1000;
  const freshBuildAt = Date.now() - 12 * 60 * 60 * 1000;
  const staleBuildId = buildIdAt(staleBuildAt, 200);
  const freshBuildId = buildIdAt(freshBuildAt, 201);
  const pendingUnsignedId = buildIdAt(Date.now() - 9 * 60 * 60 * 1000, 203);
  const newestBuildAt = Date.now() - 6 * 60 * 60 * 1000;
  const newestBuildId = buildIdAt(newestBuildAt, 202);
  for (const [id, createdAt] of [[staleBuildId, new Date(staleBuildAt).toISOString()], [freshBuildId, new Date(freshBuildAt).toISOString()]]) {
    bucket.entries.set(`repository-snapshot-builds/public/${id}.json`, {
      value: { id, channel: "public", release_ids: ["pilot"], files: buildFiles, created_at: createdAt, active_pointer_etag: "active" },
      etag: `build-${id}`,
    });
    for (const file of buildFiles) bucket.blobs.set(`repository-snapshot-builds/public/${id}/${file.path}`, { bytes: Buffer.from("x") });
  }
  bucket.entries.set(`repository-snapshot-builds/public/${newestBuildId}.json`, {
    value: { id: newestBuildId, channel: "public", release_ids: ["pilot"], files: buildFiles }, etag: "unsigned-only",
  });
  bucket.entries.set(`repository-snapshot-builds/public/${pendingUnsignedId}.json`, {
    value: { id: pendingUnsignedId, channel: "public", release_ids: ["pilot"], files: buildFiles, active_pointer_etag: "active" },
    etag: "pending-unsigned-target",
  });
  const pendingSignedKey = `repository-snapshots/public/${freshBuildId}.json`;
  bucket.entries.set(pendingSignedKey, { value: {
    id: freshBuildId, channel: "public", suite: "focal", architecture: "amd64", release_ids: ["pilot"], files,
    signature_files: {
      "dists/focal/InRelease": "eA==", "dists/focal/Release.gpg": "eA==", "getpatched-archive-keyring.gpg": "eA==",
    },
  }, etag: "pending-signed" });
  const staleSignedKey = `repository-snapshots/public/${staleBuildId}.json`;
  bucket.entries.set(staleSignedKey, { value: {
    id: staleBuildId, channel: "public", suite: "focal", architecture: "amd64", release_ids: ["pilot"], files,
  }, etag: "stale-signed" });
  bucket.entries.set("repository-current/public.json", { value: { id: ids[0], channel: "public" }, etag: "active" });
  const debianOrphanId = "bookworm-amd64-20261001T000000-r88-public";
  const debianStaleBuildId = "bookworm-amd64-20261001T000000-r89-public";
  bucket.entries.set(`repository-snapshots/public/${debianOrphanId}.json`, {
    value: { id: debianOrphanId, channel: "public", suite: "bookworm", architecture: "amd64", release_ids: [], files: [] }, etag: "debian-orphan",
  });
  bucket.blobs.set(`repository-snapshots/public/${debianOrphanId}/orphan`, { bytes: Buffer.from("orphan") });
  bucket.entries.set(`repository-snapshot-builds/public/${debianStaleBuildId}.json`, {
    value: { id: debianStaleBuildId, channel: "public", suite: "bookworm", architecture: "amd64", release_ids: [], files: [] }, etag: "debian-stale-build",
  });
  bucket.blobs.set(`repository-snapshot-builds/public/${debianStaleBuildId}/orphan`, { bytes: Buffer.from("orphan") });
  const env = { RELEASES: bucket };
  try {
    const unauthorized = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/retention", {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ channels: ["public"] }),
    }), env);
    assert.equal(unauthorized.status, 401, "only the protected signing workflow may prune immutable snapshots");
    const lease = "release-reconciliation-lock/public-focal-amd64.json";
    bucket.entries.set(lease, { value: { owner: "activation", expires_at: Date.now() + 60_000 }, etag: "lease" });
    const locked = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/retention", {
      method: "POST", headers: { authorization: signerAuthorization }, body: JSON.stringify({ channels: ["public"] }),
    }), env);
    assert.equal(locked.status, 409);
    assert.equal(locked.headers.get("retry-after"), null, "a prune response must not trigger a repeat of earlier target deletions");
    assert.equal(bucket.entries.has(`repository-snapshots/public/${ids[1]}.json`), true);
    bucket.entries.delete(lease);
    const list = bucket.list.bind(bucket);
    bucket.list = async (options) => {
      if (options.prefix === `repository-snapshot-builds/public/${staleBuildId}/`) {
        const held = bucket.entries.get(lease);
        bucket.entries.set(lease, { ...held, value: { owner: "replacement", expires_at: Date.now() + 60_000 } });
      }
      return list(options);
    };
    const lostLease = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/retention", {
      method: "POST", headers: { authorization: signerAuthorization }, body: JSON.stringify({ channels: ["public"] }),
    }), env);
    bucket.list = list;
    assert.equal(lostLease.status, 409);
    assert.equal(bucket.entries.has(staleSignedKey), true);
    assert.equal(bucket.entries.has(`repository-snapshot-builds/public/${staleBuildId}.json`), true);
    assert.equal(bucket.blobs.has(`repository-snapshot-builds/public/${staleBuildId}/${buildFiles[0].path}`), true);
    bucket.entries.delete(lease);
    const activeObject = bucket.blobs.get(`repository-snapshots/public/${ids[0]}/${files[0].path}`);
    activeObject.customMetadata.path = "tampered";
    const refused = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/retention", {
      method: "POST", headers: { authorization: signerAuthorization, "content-type": "application/json" }, body: JSON.stringify({ channels: ["public"] }),
    }), env);
    assert.equal(refused.status, 503, "a damaged active snapshot stops all retention deletes");
    assert.equal(bucket.entries.has(`repository-snapshots/public/${ids[1]}.json`), true);
    activeObject.customMetadata.path = files[0].path;
    const remove = bucket.delete.bind(bucket);
    bucket.delete = async (keys) => {
      if (keys === `repository-snapshot-builds/public/${staleBuildId}.json`) throw new Error("interrupted unsigned manifest deletion");
      return remove(keys);
    };
    const interrupted = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/retention", {
      method: "POST", headers: { authorization: signerAuthorization }, body: JSON.stringify({ channels: ["public"] }),
    }), env);
    bucket.delete = remove;
    assert.equal(interrupted.status, 503);
    assert.equal(bucket.entries.has(staleSignedKey), true, "prune cannot lose the signed record before its unsigned staging");
    const retained = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/retention", {
      method: "POST", headers: { authorization: signerAuthorization, "content-type": "application/json" }, body: JSON.stringify({ channels: ["public"] }),
    }), env);
    assert.equal(retained.status, 200, await retained.clone().text());
    const result = await retained.json();
    assert.equal(result.channels.public.deleted_snapshots, 4);
    assert.equal(result.channels.public.deleted_builds, 2);
    assert.equal(bucket.entries.has(`repository-snapshots/public/${debianOrphanId}.json`), false, "Debian orphan snapshots are included in target-specific retention");
    assert.equal(bucket.blobs.has(`repository-snapshots/public/${debianOrphanId}/orphan`), false);
    assert.equal(bucket.entries.has(`repository-snapshot-builds/public/${debianStaleBuildId}.json`), false, "Debian stale builds are included in target-specific retention");
    assert.equal(bucket.entries.has(`repository-snapshot-builds/public/${staleBuildId}.json`), false, "stale unsigned build manifests are pruned");
    assert.equal(bucket.entries.has(staleSignedKey), false, "expired signed records can be pruned once their unsigned staging is gone");
    assert.equal(bucket.blobs.has(`repository-snapshot-builds/public/${staleBuildId}/${buildFiles[0].path}`), false);
    assert.equal(bucket.entries.has(`repository-snapshot-builds/public/${newestBuildId}.json`), true, "the newest unsigned build is retained");
    assert.equal(bucket.entries.has(`repository-snapshot-builds/public/${freshBuildId}.json`), true, "a newer unsigned-only build does not displace a recoverable pair");
    assert.equal(bucket.entries.has(`repository-snapshot-builds/public/${pendingUnsignedId}.json`), true,
      "a still-current target that the interrupted signer did not reach remains recoverable");
    assert.equal(bucket.entries.has(pendingSignedKey), true, "the signed record for the recoverable build is also retained");
    assert.equal(bucket.entries.has(`repository-snapshots/public/${ids[0]}.json`), true, "the active snapshot remains even when old");
    assert.equal(bucket.entries.has(`repository-snapshots/public/${ids[1]}.json`), false);
    assert.equal(bucket.entries.has(`repository-snapshots/public/${ids[2]}.json`), false);
    for (const id of ids.slice(3)) assert.equal(bucket.entries.has(`repository-snapshots/public/${id}.json`), true, "the five newest non-active rollback snapshots remain");
    assert.equal(bucket.blobs.has(`repository-snapshots/public/${ids[1]}/${files[0].path}`), false, "pruning removes old immutable snapshot bytes");

    const lateSigned = `repository-snapshots/public/${staleBuildId}/${files[0].path}`;
    const lateUnsigned = `repository-snapshot-builds/public/${staleBuildId}/${buildFiles[0].path}`;
    const recentUntracked = `repository-snapshot-builds/public/${newestBuildId.replace(/-r202-/, "-r204-")}/${buildFiles[0].path}`;
    const invalidLegacyId = `repository-snapshot-builds/public/focal-20261099T120000-r204-public/${buildFiles[0].path}`;
    const futureLegacyId = `repository-snapshot-builds/public/${buildIdAt(Date.now() + 72 * 60 * 60 * 1000, 205)}/${buildFiles[0].path}`;
    const nearFutureId = `repository-snapshot-builds/public/${buildIdAt(Date.now() + 10 * 60_000, 206)}/${buildFiles[0].path}`;
    const unrelated = "repository-snapshots/public/unrecognized-data/keep";
    for (const key of [lateSigned, lateUnsigned, recentUntracked, invalidLegacyId, futureLegacyId, nearFutureId, unrelated]) {
      bucket.blobs.set(key, { bytes: Buffer.from("x") });
    }
    for (const [prefix, paths] of [["repository-snapshots", files], ["repository-snapshot-builds", buildFiles]]) {
      const request = new Request(`https://repo.getpatched.dev/internal/${prefix}/public`, {
        method: "POST",
        headers: { authorization: prefix === "repository-snapshots" ? signerAuthorization :
          `Bearer ${signedOidcToken(privateKey, { ...claims, environment: "getpatched-index-build" }, privateKey, keyId)}` },
        body: JSON.stringify({ id: staleBuildId, release_ids: ["pilot"], files: paths }),
      });
      const staleRegistration = await gateway.fetch(request, env);
      assert.equal(staleRegistration.status, 409);
      assert.match((await staleRegistration.json()).error, /outside the registration window/);
    }

    const historical = bucket.entries.get(`repository-snapshots/public/${ids[7]}.json`);
    historical.value.release_ids = ["withdrawn-release"];
    bucket.entries.set(`repository-snapshots/public/${ids[7]}.json`, historical);
    const afterRevocation = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/retention", {
      method: "POST", headers: { authorization: signerAuthorization, "content-type": "application/json" }, body: JSON.stringify({ channels: ["public"] }),
    }), env);
    assert.equal(afterRevocation.status, 200, await afterRevocation.clone().text());
    const pruned = await afterRevocation.json();
    assert.equal(pruned.channels.public.swept_orphan_prefixes, 3);
    assert.equal(pruned.channels.public.retained_snapshots, 6, "retention keeps five eligible history entries and the recoverable signing record");
    assert.equal(pruned.channels.public.deleted_snapshots, 1);
    assert.equal(bucket.entries.has(`repository-snapshots/public/${ids[7]}.json`), false);
    assert.equal(bucket.blobs.has(`repository-snapshots/public/${ids[7]}/${files[0].path}`), false, "payload is removed before its manifest");
    assert.equal(bucket.blobs.has(lateSigned), false, "a late signed upload must remain discoverable after manifest deletion");
    assert.equal(bucket.blobs.has(lateUnsigned), false, "a late unsigned upload must remain discoverable after manifest deletion");
    assert.equal(bucket.blobs.has(recentUntracked), true, "untracked data within the recovery window is preserved");
    assert.equal(bucket.blobs.has(invalidLegacyId), false, "legacy IDs with impossible timestamps cannot be registered again");
    assert.equal(bucket.blobs.has(futureLegacyId), true, "future-dated legacy data can still enter the registration window");
    assert.equal(bucket.blobs.has(nearFutureId), true, "cleanup leaves IDs that could soon enter the registration window");
    assert.equal(bucket.blobs.has(unrelated), true, "cleanup remains scoped to canonical snapshot IDs");
    const lateHistorical = `repository-snapshots/public/${ids[7]}/${files[0].path}`;
    bucket.blobs.set(lateHistorical, { bytes: Buffer.from("x") });
    bucket.groupWithoutDelimiter = true;
    const afterLateUpload = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/retention", {
      method: "POST", headers: { authorization: signerAuthorization }, body: JSON.stringify({ channels: ["public"] }),
    }), env);
    assert.equal(afterLateUpload.status, 200);
    assert.equal((await afterLateUpload.json()).channels.public.swept_orphan_prefixes, 1);
    assert.equal(bucket.blobs.has(lateHistorical), false, "expired data without a manifest can be swept even if history still names its ID");

    const restored = bucket.entries.get("repository-current/public.json");
    bucket.entries.set("repository-current/public.json", { ...restored, value: { ...restored.value, retiring_id: ids[6] } });
    const preserved = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/retention", {
      method: "POST", headers: { authorization: signerAuthorization }, body: JSON.stringify({ channels: ["public"] }),
    }), env);
    assert.equal(preserved.status, 200, await preserved.clone().text());
    assert.equal(bucket.entries.get(`repository-snapshots/public/${ids[6]}.json`).value.retired, undefined);
    assert.equal(bucket.entries.get("repository-current/public.json").value.retiring_id, undefined);

    const futureRegistrationId = buildIdAt(Date.now() + 10 * 60_000, 207);
    const futureBuildKey = `repository-snapshot-builds/public/${futureRegistrationId}.json`;
    const futureSnapshotKey = `repository-snapshots/public/${futureRegistrationId}.json`;
    bucket.entries.set(futureBuildKey, { value: {
      id: futureRegistrationId, channel: "public", suite: "focal", architecture: "amd64", release_ids: ["pilot"], files: buildFiles,
    }, etag: "legacy-future-build" });
    bucket.entries.set(futureSnapshotKey, { value: {
      id: futureRegistrationId, channel: "public", suite: "focal", architecture: "amd64", release_ids: ["pilot"], files,
    }, etag: "legacy-future-signed" });
    const current = bucket.entries.get("repository-current/public.json");
    bucket.entries.set("repository-current/public.json", { ...current, value: { ...current.value, retiring_id: futureRegistrationId } });
    bucket.listPageSize = 1000;
    for (let run = 300; run < 10_400; run++) {
      const id = buildIdAt(staleBuildAt, run);
      bucket.blobs.set(`repository-snapshot-builds/public/${id}/${buildFiles[0].path}`, { bytes: Buffer.from("x") });
    }
    const calls = [];
    bucket.list = (options) => { calls.push(options); return list(options); };
    const prune = () => gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/target/retention", {
      method: "POST", headers: { authorization: signerAuthorization },
      body: JSON.stringify({ channels: ["public"], target_id: "ubuntu-focal-amd64" }),
    }), env);
    for (const expectedContinuation of [false, true]) {
      calls.length = 0;
      const completed = await prune();
      assert.equal(completed.status, 200, await completed.clone().text());
      const result = await completed.json();
      assert.equal(result.target_id, "ubuntu-focal-amd64");
      assert.equal(result.channels.public.swept_orphan_prefixes, 10);
      assert.equal(result.channels.public.pending_scan_targets, 1);
      const inventory = calls.filter((options) => options.delimiter === "/");
      assert.equal(Boolean(inventory[0].cursor), expectedContinuation);
      assert.equal(inventory.filter((options) => options.prefix === "repository-snapshot-builds/public/focal-").length, 8);
      assert.ok(inventory.every((options) => options.prefix.endsWith("/focal-")));
    }
    assert.equal(bucket.entries.has(futureBuildKey), true, "legacy unsigned IDs remain immutable through their admission window");
    assert.equal(bucket.entries.get(futureSnapshotKey).value.retired, true, "pending retirement is completed without dropping the signed ID guard");

    const oversizedId = buildIdAt(staleBuildAt, 301);
    const oversizedRoot = `repository-snapshot-builds/public/${oversizedId}/`;
    const isolated = new MemorySnapshotBucket();
    const oversizedManifest = `repository-snapshot-builds/public/${oversizedId}.json`;
    isolated.entries.set(oversizedManifest, { value: { id: oversizedId }, etag: "legacy" });
    for (let file = 0; file < 1001; file++) isolated.blobs.set(`${oversizedRoot}historical-${file}`, { bytes: Buffer.from("x") });
    for (const remaining of [1, 0]) {
      const partial = await gateway.fetch(new Request("https://repo.getpatched.dev/internal/repository-snapshots/target/retention", {
        method: "POST", headers: { authorization: signerAuthorization },
        body: JSON.stringify({ channels: ["public"], target_id: "ubuntu-focal-amd64" }),
      }), { RELEASES: isolated });
      assert.equal(partial.status, 200, await partial.clone().text());
      assert.equal(isolated.blobs.size, remaining);
      assert.equal(isolated.entries.has(oversizedManifest), Boolean(remaining), "manifest survives until all its objects are removed");
    }

    const completedId = buildIdAt(freshBuildAt, 208);
    const history = bucket.entries.get("repository-history/public.json");
    bucket.entries.set("repository-history/public.json", { ...history, value: { ...history.value, completed_build_ids: [completedId] } });
    const builderAuthorization = `Bearer ${signedOidcToken(privateKey, { ...claims, environment: "getpatched-index-build" }, privateKey, keyId)}`;
    const manifestlessId = buildIdAt(Date.now() + 4 * 60_000, 209);
    bucket.blobs.set(`repository-snapshots/public/${manifestlessId}/${files[0].path}`, { bytes: Buffer.from("x") });
    for (const [prefix, paths, authorization] of [
      ["repository-snapshots", files, signerAuthorization], ["repository-snapshot-builds", buildFiles, builderAuthorization],
    ]) {
      for (const [id, reason] of [[completedId, /already been activated/], [manifestlessId, /existing payloads without a manifest/]]) {
        const replay = await gateway.fetch(new Request(`https://repo.getpatched.dev/internal/${prefix}/public`, {
          method: "POST", headers: { authorization }, body: JSON.stringify({ id, release_ids: ["pilot"], files: paths }),
        }), env);
        assert.equal(replay.status, 409);
        assert.match((await replay.json()).error, reason);
      }
    }
  } finally { globalThis.fetch = originalFetch; }
});

test("GitHub OAuth login issues hashed per-device APT credentials that can be listed and revoked", async () => {
  const bucket = new MemoryBucket();
  const env = { RELEASES: bucket, PUBLIC_ORIGIN: "https://getpatched.dev", GITHUB_OAUTH_CLIENT_ID: "client-id", GITHUB_OAUTH_CLIENT_SECRET: "test-client-secret" };
  const login = await gateway.fetch(new Request("https://getpatched.dev/auth/github"), env);
  assert.equal(login.status, 302);
  const authorization = new URL(login.headers.get("location"));
  assert.equal(authorization.searchParams.get("scope"), "read:user");
  assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
  assert.match(authorization.searchParams.get("code_challenge"), /^[A-Za-z0-9_-]{43}$/);
  const state = authorization.searchParams.get("state");
  const stateCookie = login.headers.get("set-cookie").match(/getpatched_oauth_state=([^;,]+)/)[1];
  assert.equal(decodeURIComponent(stateCookie), state);

  const now = new Date();
  bucket.entries.set("sponsor-entitlements/current.json", {
    value: {
      organization: "getpatched", authority: "github-sponsors-graphql-active-only",
      sponsors: [{ github_user_id: 17, tier_ids: ["tier-early"] }],
      reconciled_at: now.toISOString(), valid_until: new Date(now.getTime() + 1800000).toISOString(),
    }, etag: "snapshot",
  });
  const originalFetch = globalThis.fetch;
  let oauthCalls = 0;
  let submittedVerifier;
  globalThis.fetch = async (url, options) => {
    oauthCalls += 1;
    if (String(url).includes("login/oauth/access_token")) {
      submittedVerifier = JSON.parse(options.body).code_verifier;
      return Response.json({ access_token: "transient-oauth-secret", scope: "read:user" });
    }
    if (String(url) === "https://api.github.com/user") return Response.json({ id: 17, login: "alice" });
    throw new Error("unexpected test URL");
  };
  try {
    const callback = await gateway.fetch(new Request(`https://getpatched.dev/auth/github/callback?code=one-time-code&state=${state}`, {
      headers: { cookie: `aptto_oauth_state=${stateCookie}` },
    }), env);
    assert.equal(callback.status, 302);
    assert.equal(callback.headers.get("location"), "https://getpatched.dev/account");
    const callbackCookies = callback.headers.getSetCookie();
    assert.equal(callbackCookies.length, 3);
    const sessionCookie = callbackCookies.find((cookie) => cookie.startsWith("getpatched_session=")).match(/getpatched_session=([^;,]+)/)[1];
    const legacySessionCookie = `aptto_session=${sessionCookie}`;
    const stateRecord = await bucket.get(`oauth-states/${createHash("sha256").update(state).digest("hex")}.json`);
    const consumedState = await stateRecord.json();
    assert.equal(consumedState.code_verifier, null);
    assert.ok(consumedState.consumed_at);
    assert.equal(oauthCalls, 2);
    assert.match(submittedVerifier, /^[a-f0-9]{96}$/);

    const missingLicenseResponse = await gateway.fetch(new Request("https://getpatched.dev/api/device-tokens", {
      method: "POST", headers: { origin: "https://getpatched.dev", cookie: legacySessionCookie, "content-type": "application/json" },
      body: JSON.stringify({ label: "workstation" }),
    }), env);
    assert.equal(missingLicenseResponse.status, 400);
    const previous = await gateway.fetch(new Request("https://getpatched.dev/api/device-tokens", {
      method: "POST", headers: { origin: "https://getpatched.dev", cookie: legacySessionCookie, "content-type": "application/json" },
      body: JSON.stringify({ earlyBinaryLicenseId: "LicenseRef-GetPatched-Early-Binary-1.2" }),
    }), env);
    assert.equal(previous.status, 201);
    const previousHash = createHash("sha256").update((await previous.json()).token).digest("hex");
    assert.ok(bucket.entries.get(`apt-device-tokens/${previousHash}.json`).value.early_binary_terms_accepted_at);
    const prepareReplacement = (digest) => gateway.fetch(new Request("https://getpatched.dev/api/device-tokens", {
      method: "POST", headers: { origin: "https://getpatched.dev", cookie: legacySessionCookie, "content-type": "application/json" },
      body: JSON.stringify({ earlyBinaryLicenseId: "LicenseRef-GetPatched-Early-Binary-1.2", nextChannelTermsSha256: digest }),
    }), env);
    assert.equal((await prepareReplacement(channel.termsSha256)).status, 409);
    env.SPONSOR_TRANSITION_SHA256 = channel.termsSha256;
    assert.equal((await prepareReplacement("0".repeat(64))).status, 409);
    const optedIn = await prepareReplacement(channel.termsSha256);
    assert.equal(optedIn.status, 201);
    const replacementHash = createHash("sha256").update((await optedIn.json()).token).digest("hex");
    const replacement = bucket.entries.get(`apt-device-tokens/${replacementHash}.json`).value;
    assert.equal(replacement.next_channel_terms_sha256, channel.termsSha256);
    assert.equal(Date.parse(replacement.expires_at) - Date.parse(replacement.created_at), 90 * 86400000);
    const list = async () => (await gateway.fetch(new Request("https://getpatched.dev/api/device-tokens", {
      headers: { cookie: legacySessionCookie },
    }), env)).json();
    assert.equal((await list()).next_channel_terms_sha256, channel.termsSha256);
    assert.ok((await list()).devices.every(device => !device.replacement_required));
    env.SPONSOR_CHANNEL_SHA256 = channel.termsSha256;
    const migrated = await list();
    assert.equal(migrated.next_channel_terms_sha256, null);
    assert.equal(migrated.devices.find(d => d.id === previousHash).replacement_required, true);
    assert.equal(migrated.devices.find(d => d.id === replacementHash).replacement_required, false);
    delete env.SPONSOR_TRANSITION_SHA256;
    bucket.entries.delete(`apt-device-tokens/${replacementHash}.json`);
    bucket.entries.delete(`apt-device-tokens/${previousHash}.json`);
    env.SPONSOR_CHANNEL_SHA256 = channel.termsSha256;
    const oldTerms = await gateway.fetch(new Request("https://getpatched.dev/api/device-tokens", {
      method: "POST", headers: { origin: "https://getpatched.dev", cookie: legacySessionCookie, "content-type": "application/json" },
      body: JSON.stringify({ earlyBinaryLicenseId: "LicenseRef-GetPatched-Early-Binary-1.2" }),
    }), env);
    assert.equal(oldTerms.status, 400);
    const tokenResponse = await gateway.fetch(new Request("https://getpatched.dev/api/device-tokens", {
      method: "POST", headers: { origin: "https://getpatched.dev", cookie: legacySessionCookie, "content-type": "application/json" },
      body: JSON.stringify({ label: "workstation", channelTermsSha256: channel.termsSha256 }),
    }), env);
    assert.equal(tokenResponse.status, 201);
    const issued = await tokenResponse.json();
    assert.match(issued.token, /^getpatched_[a-f0-9]{64}$/);
    const tokenHash = createHash("sha256").update(issued.token).digest("hex");
    assert.ok(bucket.entries.has(`apt-device-tokens/${tokenHash}.json`));
    const tokenRecord = await (await bucket.get(`apt-device-tokens/${tokenHash}.json`)).json();
    assert.equal(tokenRecord.channel_terms_sha256, channel.termsSha256);
    assert.ok(tokenRecord.channel_terms_accepted_at);
    assert.equal(JSON.stringify([...bucket.entries.values()]).includes(issued.token), false);
    assert.equal(JSON.stringify([...bucket.entries.values()]).includes("transient-oauth-secret"), false);

    const listed = await gateway.fetch(new Request("https://getpatched.dev/api/device-tokens", {
      headers: { cookie: legacySessionCookie },
    }), env);
    const devices = (await listed.json()).devices;
    assert.equal(devices.length, 1);
    assert.equal(devices[0].replacement_required, false);
    delete bucket.entries.get(`apt-device-tokens/${tokenHash}.json`).value.channel_terms_sha256;
    const legacy = await gateway.fetch(new Request("https://getpatched.dev/api/device-tokens", {
      headers: { cookie: legacySessionCookie },
    }), env);
    assert.equal((await legacy.json()).devices[0].replacement_required, true);
    const revoked = await gateway.fetch(new Request(`https://getpatched.dev/api/device-tokens/${tokenHash}/revoke`, {
      method: "POST", headers: { origin: "https://getpatched.dev", cookie: legacySessionCookie },
    }), env);
    assert.equal(revoked.status, 200);
    const listedAfterRevoke = await gateway.fetch(new Request("https://getpatched.dev/api/device-tokens", {
      headers: { cookie: legacySessionCookie },
    }), env);
    assert.ok((await listedAfterRevoke.json()).devices[0].revoked_at);

    const loggedOut = await gateway.fetch(new Request("https://getpatched.dev/api/logout", {
      method: "POST", headers: { origin: "https://getpatched.dev", cookie: legacySessionCookie },
    }), env);
    assert.equal(loggedOut.status, 204);
    assert.ok(loggedOut.headers.getSetCookie().some((cookie) => cookie.startsWith("aptto_session=;")));
    const afterLogout = await gateway.fetch(new Request("https://getpatched.dev/api/device-tokens", {
      headers: { cookie: legacySessionCookie },
    }), env);
    assert.equal(afterLogout.status, 401);

    const replay = await gateway.fetch(new Request(`https://getpatched.dev/auth/github/callback?code=one-time-code&state=${state}`, {
      headers: { cookie: `getpatched_oauth_state=${stateCookie}` },
    }), env);
    assert.equal(replay.status, 400);
    assert.equal(oauthCalls, 2);
  } finally { globalThis.fetch = originalFetch; }
});

test("account status reports when GitHub sign-in is not configured", async () => {
  const response = await gateway.fetch(new Request("https://getpatched.dev/api/me"), { RELEASES: new MemoryBucket() });
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: "GitHub sign-in is not configured" });
});

test("account status requires a valid session and fails closed when sponsor data is stale", async () => {
  const session = "session-for-account-test";
  const sessionHash = createHash("sha256").update(session).digest("hex");
  const now = new Date();
  const bucket = new MemoryBucket({
    [`apt-sessions/${sessionHash}.json`]: {
      github_user_id: 17, github_login: "alice", expires_at: new Date(now.getTime() + 3600000).toISOString(),
    },
    "sponsor-entitlements/current.json": {
      organization: "getpatched", authority: "github-sponsors-graphql-active-only",
      sponsors: [{ github_user_id: 17 }], valid_until: new Date(now.getTime() + 1800000).toISOString(),
    },
  });
  const env = {
    RELEASES: bucket,
    GITHUB_OAUTH_CLIENT_ID: "test-client-id",
    GITHUB_OAUTH_CLIENT_SECRET: "test-client-secret",
    PUBLIC_ORIGIN: "https://getpatched.dev",
  };
  const anonymous = await gateway.fetch(new Request("https://getpatched.dev/api/me"), env);
  assert.equal(anonymous.status, 401);

  const statusRequest = () => new Request("https://getpatched.dev/api/me", { headers: { cookie: `getpatched_session=${session}` } });
  const eligible = await gateway.fetch(statusRequest(), env);
  assert.deepEqual(await eligible.json(), {
    github_login: "alice", sponsorship: "eligible", snapshot_valid_until: new Date(now.getTime() + 1800000).toISOString(),
  });

  const snapshot = bucket.entries.get("sponsor-entitlements/current.json");
  snapshot.value = { ...snapshot.value, valid_until: new Date(now.getTime() - 1).toISOString() };
  const stale = await gateway.fetch(statusRequest(), env);
  assert.equal((await stale.json()).sponsorship, "unavailable");
});

test("Worker serves the account shell through the clean asset URL and keeps unknown APIs private", async () => {
  const requested = [];
  const env = { ASSETS: { fetch: async (request) => {
    const pathname = new URL(request.url).pathname;
    requested.push(pathname);
    if (pathname.endsWith(".html")) {
      return new Response(null, { status: 307, headers: { location: pathname.slice(0, -5) } });
    }
    const assetPath = pathname === "/account" ? "/account.html" : pathname;
    return new Response(assetPath, { status: 200 });
  } } };
  const account = await gateway.fetch(new Request("https://getpatched.dev/account"), env);
  assert.equal(account.status, 200);
  assert.equal(await account.text(), "/account.html");
  assert.deepEqual(requested, ["/account"]);
  const home = await gateway.fetch(new Request("https://getpatched.dev/"), env);
  assert.equal(home.status, 200);
  assert.deepEqual(requested, ["/account", "/"]);
  const missingApi = await gateway.fetch(new Request("https://getpatched.dev/api/private"), env);
  assert.equal(missingApi.status, 404);
  assert.deepEqual(requested, ["/account", "/"]);
});

test("signed cancellation immediately revokes cached sponsor access; a later active-only snapshot can restore it", async () => {
  const now = new Date();
  const snapshot = {
    organization: "getpatched", authority: "github-sponsors-graphql-active-only",
    sponsors: [{ github_user_id: 42, github_login: "alice" }],
    reconciled_at: new Date(now.getTime() - 60_000).toISOString(),
    valid_until: new Date(now.getTime() + 600_000).toISOString(),
  };
  const bucket = new MemoryBucket({ "sponsor-entitlements/current.json": snapshot });
  const payload = JSON.stringify({ action: "cancelled", sponsorship: { sponsor: { id: 42 } } });
  const signature = `sha256=${createHmac("sha256", "webhook-secret").update(payload).digest("hex")}`;
  const makeRequest = (sig = signature) => new Request("https://worker.test/webhooks/github/sponsorship", {
    method: "POST",
    headers: { "x-github-event": "sponsorship", "x-github-delivery": "12345678-1234-1234-1234-123456789abc", "x-hub-signature-256": sig },
    body: payload,
  });
  const env = { SPONSOR_WEBHOOK_SECRET: "webhook-secret", RELEASES: bucket };
  assert.equal(await hasActiveSponsorship(bucket, snapshot, 42), true);
  assert.equal((await gateway.fetch(makeRequest("sha256=" + "0".repeat(64)), env)).status, 401);
  assert.equal(await hasActiveSponsorship(bucket, snapshot, 42), true);
  const accepted = await gateway.fetch(makeRequest(), env);
  assert.equal(accepted.status, 202);
  assert.equal((await accepted.json()).reconciliation_required, true);
  assert.equal(await hasActiveSponsorship(bucket, snapshot, 42), false);
  const duplicate = await gateway.fetch(makeRequest(), env);
  assert.equal((await duplicate.json()).duplicate, true);
  const renewedSnapshot = { ...snapshot, reconciled_at: new Date(Date.now() + 1_000).toISOString() };
  assert.equal(await hasActiveSponsorship(bucket, renewedSnapshot, 42), true);
  const event = await bucket.get("sponsor-deliveries/12345678-1234-1234-1234-123456789abc.json");
  assert.deepEqual(await event.json(), {
    delivery_id: "12345678-1234-1234-1234-123456789abc",
    action: "cancelled",
    sponsor_id: 42,
    received_at: (await event.json()).received_at,
    effect: "early-access-revoked",
  });
  const revocation = await bucket.get("sponsor-revocations/42.json");
  assert.equal((await revocation.json()).reason, "github-sponsorship-cancelled");
});

test("deadline parser requires an explicit timezone", () => {
  assert.equal(parseUtc("2026-11-01T14:00:00Z").toISOString(), "2026-11-01T14:00:00.000Z");
  assert.throws(() => parseUtc("2026-11-01T14:00:00"), /UTC offset/);
});

test("release gate requires the named successful package job and exact tested source commit", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  const authorizations = new Map();
  const verifiedPolicy = JSON.parse(readFileSync(new URL("../../packages.json", import.meta.url), "utf8"));
  const previousPolicy = structuredClone(verifiedPolicy);
  useChannel(verifiedPolicy);
  verifiedPolicy.packages.libxml2.targets["ubuntu-focal-amd64"].packageVersion = "1.2.3";
  let policyBytes = Buffer.from(JSON.stringify(verifiedPolicy));
  const policyDigest = createHash("sha256").update(policyBytes).digest("hex");
  let displayTitle = `Verify libxml2 on ubuntu-focal-amd64 at ${"b".repeat(40)}`;
  let signerLogin = TEST_RELEASE_TAG_SIGNER;
  let annotatedSha = "d".repeat(40);
  let immutablePolicy = { enabled: false };
  let immutableStatus = 403;
  let releaseTagStatus = 200;
  let actionsStatus = 200;
  let signerErrors = null;
  let signerStatus = 200;
  let malformedPolicyResponse = false;
  let immutableNetworkFailure = false;
  let immutableHeaders = {};
  let immutableOverride;
  let sourceReleaseTagStatus = 404;
  let sourceReleaseCommit = "b".repeat(40);
  const tagRuleset = {
    target: "tag", enforcement: "active", bypass_actors: [{ actor_id: 1 }],
    conditions: { ref_name: { include: ["refs/tags/getpatched-source/*", "refs/tags/getpatched-source/**/*"], exclude: [] } },
    rules: [{ type: "update" }, { type: "deletion" }],
  };
  globalThis.fetch = async (url, options = {}) => {
    assert.equal(options.headers?.["user-agent"], "getpatched-release-gateway");
    if (String(url).endsWith("/graphql")) {
      const { query, variables } = JSON.parse(options.body);
      assert.match(query, /object\(oid: \$oid\)/);
      assert.equal(variables.oid, "d".repeat(40));
    }
    calls.push(String(url));
    authorizations.set(String(url), options.headers?.authorization);
    if (String(url).endsWith("/immutable-releases")) {
      if (immutableOverride) return immutableOverride();
      if (immutableNetworkFailure) throw new TypeError("private upstream network details");
      return Response.json(immutablePolicy, { status: immutableStatus, headers: immutableHeaders });
    }
    if (String(url).includes("/rulesets?")) {
      return Response.json([{ id: 17, name: "Protect GetPatched source release tags", enforcement: "active" }]);
    }
    if (String(url).endsWith("/rulesets/17")) return Response.json(tagRuleset);
    if (String(url).endsWith("/actions/runs/456")) {
      if (actionsStatus !== 200) return Response.json({ message: "private upstream details" }, { status: actionsStatus, headers: { "retry-after": "75" } });
      return Response.json({
        id: 456, event: "workflow_dispatch", conclusion: "success", head_branch: "main",
        path: ".github/workflows/package-verification.yml",
        display_title: displayTitle, head_sha: "c".repeat(40), updated_at: "2026-10-25T14:00:00Z", run_attempt: 2,
      });
    }
    if (String(url).includes("/contents/packages.json?ref=")) {
      if (malformedPolicyResponse) return new Response("private upstream details");
      return Response.json({ encoding: "base64", content: policyBytes.toString("base64") });
    }
    if (String(url).endsWith("/jobs?per_page=100")) {
      return Response.json({ jobs: [{ id: 9, name: "package (libxml2)", run_attempt: 2, conclusion: "success" }] });
    }
    if (String(url).endsWith("/git/ref/tags/getpatched-source/1.2.3")) {
      return sourceReleaseTagStatus === 200
        ? Response.json({ ref: "refs/tags/getpatched-source/1.2.3", object: { type: "commit", sha: sourceReleaseCommit } })
        : Response.json({}, { status: sourceReleaseTagStatus });
    }
    if (String(url).endsWith("/git/ref/tags/getpatched/1.2.3")) {
      return Response.json({ ref: "refs/tags/getpatched/1.2.3", object: { type: "tag", sha: "d".repeat(40) } }, { status: releaseTagStatus });
    }
    if (String(url).endsWith("/graphql") && signerErrors) {
      return Response.json({ errors: signerErrors }, { status: signerStatus, headers: signerStatus === 200 ? { "retry-after": "75" } : {} });
    }
    if (String(url).endsWith("/graphql")) return Response.json({ data: { repository: { object: {
      __typename: "Tag", oid: "d".repeat(40), name: "getpatched/1.2.3",
      tagger: { email: "releases@getpatched.dev", user: { login: signerLogin } },
    } } } });
    if (String(url).includes("/compare/getpatched%2Ffocal...")) {
      return Response.json({ merge_base_commit: { sha: "b".repeat(40) } });
    }
    return Response.json({ sha: annotatedSha, verification: { verified: true, reason: "valid" }, tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: "b".repeat(40) } });
  };
  try {
    const verified = await verifyPackageRun(
      { GITHUB_API: "https://api.github.com", GITHUB_ACTIONS_TOKEN: "actions-only", GITHUB_RELEASE_TOKEN: "release-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER },
      "getpatched/packaging-libxml2", "b".repeat(40), "getpatched/1.2.3", 456, "ubuntu-focal-amd64", "getpatched/focal", policyDigest,
    );
    assert.equal(verified.job_id, 9);
    assert.equal(verified.run_id, 456);
    assert.equal(verified.platform_policy_sha256, policyDigest);
    assert.equal(calls.length, 7);
    assert.equal(authorizations.get("https://api.github.com/repos/getpatched/platform/actions/runs/456"), "Bearer actions-only");
    assert.equal(authorizations.get("https://api.github.com/repos/getpatched/platform/actions/runs/456/jobs?per_page=100"), "Bearer actions-only");
    assert.equal(authorizations.get(`https://api.github.com/repos/getpatched/platform/contents/packages.json?ref=${"c".repeat(40)}`), "Bearer actions-only");
    assert.equal(authorizations.get("https://api.github.com/repos/getpatched/packaging-libxml2/git/ref/tags/getpatched/1.2.3"), "Bearer release-only");
    assert.equal(authorizations.get("https://api.github.com/graphql"), "Bearer release-only");

    const config = JSON.parse(readFileSync(new URL("../../packages.json", import.meta.url), "utf8"));
    const target = config.targets["ubuntu-focal-amd64"];
    useChannel(config);
    // A later builder pin can differ from the pin used by the recorded verification.
    target.baseImage = "ubuntu:focal@sha256:" + "f".repeat(64);
    const configuredBinaries = config.packages.libxml2.targets["ubuntu-focal-amd64"].binaryPackages;
    const requiredAssets = configuredBinaries.map((name) => ({ name: `${name}_1.2.3_amd64.deb`, sha256: "a".repeat(64) }));
    const sourceAssets = [{ name: "libxml2.dsc", sha256: "b".repeat(64) }];
    const registration = {
      id: "libxml2-registration", repository: "getpatched/packaging-libxml2",
      target_id: "ubuntu-focal-amd64", tag: "getpatched/1.2.3", source_commit: "b".repeat(40),
      platform_policy_sha256: policyDigest, verification_run_id: 456, sponsor_delay_hours: 168,
      channel_terms_sha256: channel.termsSha256, public_contribution_spdx: "MIT",
      required_assets: requiredAssets,
      source_assets: sourceAssets,
      vendor_apt: {
        observedAt: new Date().toISOString(), targetId: "ubuntu-focal-amd64", baseImage: verifiedPolicy.targets["ubuntu-focal-amd64"].baseImage,
        platformPolicySha256: policyDigest, vendorInReleaseSha256: { archive_focal_InRelease: "a".repeat(64) },
        candidate: { source: "libxml2", version: "1.2.3", sourceCommit: "b".repeat(40), manifestSha256: "c".repeat(64),
          binaryAssets: requiredAssets, sourceAssets },
        comparisons: configuredBinaries.map((binary) => ({
          source: "libxml2", binary, configuredVersion: "1.2.3", vendorCandidate: "1.2.2", highestVendorVersion: "1.2.2", ordering: "newer",
        })),
      },
    };
    const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const keyId = "release-preflight-concurrency-oidc";
    const jwk = { ...publicKey.export({ format: "jwk" }), kid: keyId, use: "sig", alg: "RS256" };
    const githubFetch = globalThis.fetch;
    globalThis.fetch = async (url, options) => String(url).endsWith("/.well-known/jwks")
      ? Response.json({ keys: [jwk] }) : githubFetch(url, options);
    const env = {
      RELEASES: new MemoryBucket(), ASSETS: { fetch: async () => Response.json(config) },
      GITHUB_API: "https://api.github.com", GITHUB_ACTIONS_TOKEN: "actions-only", GITHUB_RELEASE_TOKEN: "release-only",
      RELEASE_ADMIN_TOKEN: "secret-test",
      GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER,
    };
    const register = (id = registration.id, { authorization = "Bearer secret-test", replayOnly = false, ...changes } = {}) =>
      gateway.fetch(new Request(`https://worker.test/internal/releases${replayOnly ? "/replay" : ""}`, {
        method: "POST", headers: { authorization }, body: JSON.stringify({ ...registration, id, ...changes }),
      }), env);
    assert.equal((await register()).status, 422, "channel registration requires activation");
    env.SPONSOR_CHANNEL_SHA256 = channel.termsSha256;
    releaseTagStatus = 403;
    const callsBeforePreflight = calls.length;
    for (const [status, policy] of [[403, { message: "private upstream details" }], [404, {}], [200, { enabled: false }], [200, { enabled: true }]]) {
      immutableStatus = status;
      immutablePolicy = policy;
      const blocked = await register();
      assert.equal(blocked.status, 412);
      assert.deepEqual(await blocked.json(), { error: "GitHub release repository protections could not be verified with the Worker release credential" });
      assert.equal(env.RELEASES.entries.size, 0);
    }
    delete tagRuleset.bypass_actors;
    assert.equal((await register()).status, 412, "GitHub must expose the bypass list to the release credential");
    assert.equal(env.RELEASES.entries.size, 0);
    assert.ok(calls.slice(callsBeforePreflight).every((path) => !path.includes("/git/ref/tags/")));
    tagRuleset.bypass_actors = [];
    for (const status of [408, 503]) {
      immutableStatus = status;
      const unavailable = await register();
      assert.equal(unavailable.status, 503);
      assert.deepEqual(await unavailable.json(), { error: "GitHub release repository protection check is temporarily unavailable" });
    }
    for (const [status, headers, policy, wait] of [
      [429, { "retry-after": "75" }, {}, 75],
      [403, { "x-ratelimit-remaining": "0" }, {}, 60],
      [403, {}, { message: "You have exceeded a secondary rate limit. private upstream details" }, 60],
    ]) {
      immutableStatus = status;
      immutableHeaders = headers;
      immutablePolicy = policy;
      const throttled = await register();
      assert.equal(throttled.status, 429);
      assert.equal(throttled.headers.get("retry-after"), String(wait));
      assert.deepEqual(await throttled.json(), { error: "GitHub rate limited the release repository protection check" });
    }
    immutableHeaders = {};
    immutablePolicy = { enabled: true };
    immutableNetworkFailure = true;
    assert.equal((await register()).status, 503);
    immutableNetworkFailure = false;
    immutableOverride = () => new Response(new ReadableStream({
      start(controller) { controller.error(new Error("private upstream stream details")); },
    }));
    const bodyFailure = await register();
    assert.equal(bodyFailure.status, 503);
    assert.deepEqual(await bodyFailure.json(), { error: "GitHub release repository protection check is temporarily unavailable" });
    immutableOverride = undefined;
    immutableStatus = 503;
    immutableHeaders = { "retry-after": "75" };
    const outage = await register();
    assert.equal(outage.status, 503);
    assert.equal(outage.headers.get("retry-after"), "75");
    assert.deepEqual(await outage.json(), { error: "GitHub release repository protection check is temporarily unavailable" });
    immutableHeaders = {};
    immutableStatus = 200;
    assert.notEqual((await register()).status, 201, "repository protection checks do not replace provenance checks");
    assert.equal(env.RELEASES.entries.size, 0);
    releaseTagStatus = 200;
    tagRuleset.rules.push({ type: "creation" });
    assert.equal((await register()).status, 412, "a required source tag that cannot be created blocks registration");
    assert.equal(env.RELEASES.entries.size, 0);
    sourceReleaseTagStatus = 503;
    assert.equal((await register()).status, 503);
    sourceReleaseTagStatus = 429;
    const sourceTagThrottled = await register();
    assert.equal(sourceTagThrottled.status, 429);
    assert.equal(sourceTagThrottled.headers.get("retry-after"), "60");
    assert.equal(env.RELEASES.entries.size, 0);
    sourceReleaseTagStatus = 200;
    releaseTagStatus = 429;
    const provenanceThrottle = await register();
    assert.equal(provenanceThrottle.status, 429);
    assert.equal(provenanceThrottle.headers.get("retry-after"), "60");
    assert.deepEqual(await provenanceThrottle.json(), { error: "GitHub rate limited the release provenance check" });
    assert.equal(env.RELEASES.entries.size, 0);
    releaseTagStatus = 200;
    signerErrors = [{ type: "RATE_LIMITED", message: "private upstream details" }];
    const graphThrottle = await register();
    assert.equal(graphThrottle.status, 429);
    assert.equal(graphThrottle.headers.get("retry-after"), "75");
    assert.deepEqual(await graphThrottle.json(), { error: "GitHub rate limited the release provenance check" });
    signerStatus = 403;
    signerErrors = [{ message: "You have exceeded a secondary rate limit. private upstream details" }];
    const secondaryThrottle = await register();
    assert.equal(secondaryThrottle.status, 429);
    assert.equal(secondaryThrottle.headers.get("retry-after"), "60");
    assert.deepEqual(await secondaryThrottle.json(), { error: "GitHub rate limited the release provenance check" });
    signerStatus = 200;
    signerErrors = [{ type: "FORBIDDEN", message: "private upstream details" }];
    const signerDenied = await register();
    assert.equal(signerDenied.status, 400);
    assert.deepEqual(await signerDenied.json(), { error: "GitHub signer lookup failed" });
    assert.equal(env.RELEASES.entries.size, 0);
    signerErrors = null;
    malformedPolicyResponse = true;
    const malformedPolicy = await register();
    assert.equal(malformedPolicy.status, 503);
    assert.deepEqual(await malformedPolicy.json(), { error: "GitHub release provenance check is temporarily unavailable" });
    assert.equal(env.RELEASES.entries.size, 0);
    malformedPolicyResponse = false;
    const vendor = registration.vendor_apt;
    assert.equal((await register(registration.id, { replayOnly: true })).status, 404);
    assert.equal(env.RELEASES.entries.size, 0);
    for (const invalid of [undefined, null, { ...vendor, platformPolicySha256: "f".repeat(64) },
      { ...vendor, targetId: "ubuntu-jammy-amd64" }, { ...vendor, vendorInReleaseSha256: {} },
      { ...vendor, observedAt: "2026-01-01T10:00:00Z" },
      { ...vendor, observedAt: new Date(Date.now() + 120_000).toISOString() },
      { ...vendor, candidate: { ...vendor.candidate, sourceCommit: "c".repeat(40) } },
      { ...vendor, candidate: { ...vendor.candidate, version: "1.2.4" } },
      { ...vendor, candidate: { ...vendor.candidate, binaryAssets: [{ ...requiredAssets[0], sha256: "d".repeat(64) }, requiredAssets[1]] } },
      { ...vendor, candidate: { ...vendor.candidate, sourceAssets: [{ ...sourceAssets[0], sha256: "d".repeat(64) }] } },
      { ...vendor, comparisons: vendor.comparisons.map((row) => ({ ...row, highestVendorVersion: "1:1.0" })) },
      { ...vendor, comparisons: vendor.comparisons.map((row) => ({ ...row, highestVendorVersion: "1.2.3-0" })) },
      { ...vendor, comparisons: vendor.comparisons.map((row) => ({ ...row, vendorCandidate: undefined })) },
      { ...vendor, comparisons: vendor.comparisons.map((row) => ({ ...row, vendorCandidate: "1:1.0" })) },
      { ...vendor, comparisons: [] }, { ...vendor, comparisons: [vendor.comparisons[0], vendor.comparisons[0]] },
      ...["older", "equal", "missing"].map((ordering) => ({
        ...vendor, comparisons: vendor.comparisons.map((row) => ({ ...row, ordering })),
      })),
    ]) {
      const denied = await register(registration.id, { vendor_apt: invalid });
      assert.equal(denied.status, 428);
      assert.deepEqual(await denied.json(), { error: "new releases require a recent stock vendor APT report for the exact candidate" });
      assert.equal(env.RELEASES.entries.size, 0);
    }
    const fewerBinaries = requiredAssets.slice(0, 1);
    assert.equal((await register(registration.id, { required_assets: fewerBinaries,
      vendor_apt: { ...vendor, candidate: { ...vendor.candidate, binaryAssets: fewerBinaries } },
    })).status, 428, "a passing policy comparison must cover the exact registered binaries");
    // Register under the original policy, then replay after the catalogue switches.
    const currentBytes = policyBytes;
    const previousEnv = { ...env, RELEASES: new MemoryBucket(), ASSETS: { fetch: async () => Response.json(previousPolicy) } };
    delete previousEnv.SPONSOR_CHANNEL_SHA256;
    previousPolicy.packages.libxml2.targets[registration.target_id].packageVersion = "1.2.3";
    policyBytes = Buffer.from(JSON.stringify(previousPolicy));
    const previousDigest = createHash("sha256").update(policyBytes).digest("hex");
    const previous = {
      id: "libxml2-legacy", early_binary_license_id: "LicenseRef-GetPatched-Early-Binary-1.2",
      channel_terms_sha256: undefined, platform_policy_sha256: previousDigest,
      vendor_apt: { ...vendor, platformPolicySha256: previousDigest },
    };
    const previousRequest = (replay, changes = {}) => gateway.fetch(new Request(
      "https://worker.test/internal/releases" + (replay ? "/replay" : ""), {
        method: "POST", headers: { authorization: "Bearer secret-test" },
        body: JSON.stringify({ ...registration, ...previous, ...changes }),
      }), previousEnv);
    assert.equal((await previousRequest(false)).status, 201);
    previousEnv.SPONSOR_CHANNEL_SHA256 = channel.termsSha256;
    assert.equal((await previousRequest(false, { id: "libxml2-another" })).status, 422);
    const updated = structuredClone(config);
    updated.packages.libxml2.targets[registration.target_id].candidateStatus = "unverified-development-candidate";
    previousEnv.ASSETS = { fetch: async () => Response.json(updated) };
    assert.equal((await previousRequest(true)).status, 200);
    assert.equal((await previousRequest(true, { required_assets: fewerBinaries })).status, 409);
    assert.equal((await previousRequest(true, { platform_policy_sha256: policyDigest })).status, 409);
    policyBytes = currentBytes;
    assert.equal((await register()).status, 201);
    tagRuleset.rules.pop();
    sourceReleaseCommit = "f".repeat(40);
    assert.equal((await register("libxml2-wrong-source-tag")).status, 412, "an existing source tag must point to the verified commit");
    assert.equal(env.RELEASES.entries.size, 1);
    sourceReleaseCommit = "b".repeat(40);
    assert.equal(authorizations.get("https://api.github.com/repos/getpatched/packaging-libxml2/immutable-releases"), "Bearer release-only");
    assert.equal(authorizations.get("https://api.github.com/repos/getpatched/packaging-libxml2/rulesets/17"), "Bearer release-only");
    const key = `release-state/${registration.id}.json`;
    const originalRecord = await (await env.RELEASES.get(key)).json();
    assert.deepEqual(originalRecord.vendor_apt, registration.vendor_apt);
    const preflightCalls = calls.filter((path) => path.includes("/immutable-releases") || path.includes("/rulesets")).length;
    immutableStatus = 503;
    for (const repository of [{ enabled: false }, { enabled: "true" }, null]) {
      target.repository = repository;
      const disabled = await register("libxml2-disabled");
      assert.equal(disabled.status, 422);
      assert.match((await disabled.json()).error, /repository publication is disabled for this target/);
      assert.equal(env.RELEASES.entries.size, 1);
    }
    const replay = await register(registration.id, { vendor_apt: undefined });
    assert.equal(replay.status, 200, "a preflight-era run can replay the same immutable record");
    assert.equal((await replay.json()).replay, true);
    assert.deepEqual(await (await env.RELEASES.get(key)).json(), originalRecord);
    const preparedReplay = await register(registration.id, { replayOnly: true, vendor_apt: undefined });
    assert.equal(preparedReplay.status, 200);
    assert.deepEqual(await preparedReplay.json(), { id: registration.id, state: "prepared", replay: true });
    const conflictReplay = await register(registration.id, { replayOnly: true, vendor_apt: undefined, required_assets: fewerBinaries });
    assert.equal(conflictReplay.status, 409);
    assert.deepEqual(await (await env.RELEASES.get(key)).json(), originalRecord);
    actionsStatus = 503;
    const replayOutage = await register();
    assert.equal(replayOutage.status, 503);
    assert.equal(replayOutage.headers.get("retry-after"), "75");
    assert.deepEqual(await replayOutage.json(), { error: "GitHub release provenance check is temporarily unavailable" });
    assert.deepEqual(await (await env.RELEASES.get(key)).json(), originalRecord);
    actionsStatus = 200;
    assert.equal(calls.filter((path) => path.includes("/immutable-releases") || path.includes("/rulesets")).length, preflightCalls);

    target.repository = { enabled: true };
    immutableStatus = 200;
    const concurrentId = "libxml2-concurrent";
    const concurrentKey = `release-state/${concurrentId}.json`;
    const runIds = [40210000001, 40210000002];
    const signedAuthorization = (run_id) => `Bearer ${signedOidcToken(privateKey, { run_id: String(run_id) }, privateKey, keyId)}`;
    const createGate = Promise.withResolvers();
    const put = env.RELEASES.put.bind(env.RELEASES);
    let creates = 0;
    env.RELEASES.put = async (storageKey, body, options) => {
      if (storageKey === concurrentKey && options.onlyIf.etagDoesNotMatch === "*") {
        creates += 1;
        if (creates === 2) createGate.resolve();
        await createGate.promise;
      }
      return put(storageKey, body, options);
    };
    const concurrent = await Promise.all(runIds.map((id) => register(concurrentId, { authorization: signedAuthorization(id) })));
    assert.deepEqual(concurrent.map((response) => response.status).sort(), [200, 201]);
    assert.equal((await concurrent.find((response) => response.status === 200).json()).replay, true);
    const concurrentRecord = await (await env.RELEASES.get(concurrentKey)).json();
    assert.deepEqual([...concurrentRecord.staging_run_ids].sort(), runIds);
    const conflict = await register(concurrentId, { required_assets: [{ name: "libxml2.deb", sha256: "c".repeat(64) }] });
    assert.equal(conflict.status, 409);
    assert.deepEqual(await (await env.RELEASES.get(concurrentKey)).json(), concurrentRecord);

    const preflightStarted = Promise.withResolvers();
    const delayedPreflight = Promise.withResolvers();
    immutableOverride = () => {
      immutableOverride = undefined;
      preflightStarted.resolve();
      return delayedPreflight.promise;
    };
    const delayed = register("libxml2-delayed", { authorization: signedAuthorization(runIds[1]) });
    await preflightStarted.promise;
    assert.equal((await register("libxml2-delayed", { authorization: signedAuthorization(runIds[0]) })).status, 201);
    delayedPreflight.resolve(Response.json({ enabled: false }));
    assert.equal((await delayed).status, 200);
    assert.deepEqual((await (await env.RELEASES.get("release-state/libxml2-delayed.json")).json()).staging_run_ids, runIds);

    let writeAttempts = 0;
    env.RELEASES.put = async (storageKey, body, options) => {
      if (storageKey === concurrentKey && options.onlyIf.etagMatches) {
        writeAttempts += 1;
        if (writeAttempts === 1) throw new Error("private upstream storage details (10058)");
        return null;
      }
      return put(storageKey, body, options);
    };
    const storageThrottle = await register(concurrentId);
    assert.equal(storageThrottle.status, 503);
    assert.deepEqual(await storageThrottle.json(), { error: "release registration storage is temporarily unavailable" });
    assert.equal((await register(concurrentId)).status, 503, "ETag contention exhaustion remains retryable");
    assert.ok(writeAttempts > 2);
    env.RELEASES.put = put;
    assert.equal((await register(concurrentId)).status, 200);

    for (const [route, name] of [["assets", requiredAssets[0].name], ["source-assets", sourceAssets[0].name]]) {
      const upload = (run) => gateway.fetch(new Request(`https://worker.test/internal/releases/${concurrentId}/${route}/${name}`, {
        method: "PUT", headers: { authorization: signedAuthorization(run), "content-length": "1" }, body: "x",
      }), env);
      for (const code of [10054, 10058]) {
        env.RELEASES.put = async () => { throw new Error(`private upstream storage details (${code})`); };
        const interruptedUpload = await upload(runIds[1]);
        assert.equal(interruptedUpload.status, 503);
        assert.deepEqual(await interruptedUpload.json(), { error: "release asset upload storage is temporarily unavailable" });
      }
      env.RELEASES.put = async () => { throw new Error("synthetic-sensitive-marker"); };
      const unknownFailure = await upload(runIds[1]);
      assert.deepEqual(await unknownFailure.json(), { error: "release asset upload failed" });
      env.RELEASES.put = async () => { throw new Error("private upstream storage details (10037)"); };
      const badDigest = await upload(runIds[1]);
      assert.equal(badDigest.status, 422);
      assert.deepEqual(await badDigest.json(), { error: "staged asset checksum did not match the verified manifest" });
      env.RELEASES.put = async (_key, _body, options) => ({ size: 1, checksums: { sha256: options.sha256 } });
      assert.equal((await upload(runIds[1])).status, 201);
      env.RELEASES.put = async () => ({ size: 1, checksums: { sha256: new ArrayBuffer(32) } });
      assert.equal((await upload(runIds[1])).status, 422, "a real checksum mismatch must still fail closed");
    }
    env.RELEASES.put = put;

    await assert.rejects(
      verifyPackageRun({ GITHUB_API: "https://api.github.com", GITHUB_ACTIONS_TOKEN: "actions-only", GITHUB_RELEASE_TOKEN: "release-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "b".repeat(40), "getpatched/1.2.3", 456, "ubuntu-focal-amd64", "getpatched/focal", "f".repeat(64)),
      /candidate platform policy digest does not match/,
    );
    await assert.rejects(
      verifyPackageRun({ GITHUB_API: "https://api.github.com", GITHUB_RELEASE_TOKEN: "release-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "b".repeat(40), "getpatched/1.2.3", 456),
      /GitHub actions token is not configured/,
    );
    annotatedSha = "e".repeat(40);
    await assert.rejects(
      verifyPackageRun({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "b".repeat(40), "getpatched/1.2.3", 456, "ubuntu-focal-amd64", "getpatched/focal", policyDigest),
      /signed package tag must verify/,
    );
    annotatedSha = "d".repeat(40);
    signerLogin = "unexpected-maintainer";
    await assert.rejects(
      verifyPackageRun({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "b".repeat(40), "getpatched/1.2.3", 456, "ubuntu-focal-amd64", "getpatched/focal", policyDigest),
      /configured GitHub account/,
    );
    signerLogin = TEST_RELEASE_TAG_SIGNER;
    const savedLogin = signerLogin;
    signerLogin = null;
    await assert.rejects(
      verifyPackageRun({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "b".repeat(40), "getpatched/1.2.3", 456, "ubuntu-focal-amd64", "getpatched/focal", policyDigest),
      /configured GitHub account/,
    );
    signerLogin = savedLogin;
    displayTitle = `Verify all at ${"b".repeat(40)}`;
    await assert.rejects(
      verifyPackageRun({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "b".repeat(40), "getpatched/1.2.3", 456, "ubuntu-focal-amd64", "getpatched/focal", policyDigest),
      /successful package-verification dispatch/,
    );
    displayTitle = `Verify libxml2 at ${"b".repeat(40)}`;
    await assert.rejects(
      verifyPackageRun({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "a".repeat(40), "getpatched/1.2.3", 456, "ubuntu-focal-amd64", "getpatched/focal", policyDigest),
      /successful package-verification dispatch/,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("signed source tag must point to the tested commit", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (String(url).endsWith("/git/ref/tags/getpatched/1.2.3")) {
      return Response.json({ ref: "refs/tags/getpatched/1.2.3", object: { type: "tag", sha: "d".repeat(40) } });
    }
    if (String(url).includes("/compare/getpatched%2Ffocal...")) {
      return Response.json({ merge_base_commit: { sha: "e".repeat(40) } });
    }
    return Response.json({ sha: "d".repeat(40), verification: { verified: true, reason: "valid" }, object: { type: "commit", sha: "e".repeat(40) } });
  };
  try {
    await assert.rejects(
      verifySignedSourceTag({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "getpatched/1.2.3", "b".repeat(40)),
      /point to the tested source commit/,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("signed source tag verification retries transient GitHub GraphQL failures without relaxing signer checks", async () => {
  const originalFetch = globalThis.fetch;
  let graphqlAttempts = 0;
  const graphqlFailures = [504, 408, 429];
  let comparisonRequests = 0;
  globalThis.fetch = async (url) => {
    const value = String(url);
    if (value.endsWith("/git/ref/tags/getpatched/1.2.3")) {
      return Response.json({ ref: "refs/tags/getpatched/1.2.3", object: { type: "tag", sha: "d".repeat(40) } });
    }
    if (value.includes("/git/tags/")) {
      return Response.json({ sha: "d".repeat(40), verification: { verified: true, reason: "valid" }, tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: "b".repeat(40) } });
    }
    if (value.endsWith("/graphql")) {
      graphqlAttempts += 1;
      const failureStatus = graphqlFailures[graphqlAttempts - 1];
      if (failureStatus) return new Response("transient GitHub response", {
        status: failureStatus,
        headers: failureStatus === 429 ? { "retry-after": "1" } : undefined,
      });
      return Response.json({ data: { repository: { object: {
        __typename: "Tag", oid: "d".repeat(40), name: "getpatched/1.2.3",
        tagger: { email: "releases@getpatched.dev", user: { login: TEST_RELEASE_TAG_SIGNER } },
      } } } });
    }
    if (value.includes("/compare/")) {
      comparisonRequests += 1;
      return Response.json({ merge_base_commit: { sha: "b".repeat(40) } });
    }
    throw new Error(`unexpected GitHub request: ${value}`);
  };
  try {
    const startedAt = Date.now();
    await verifySignedSourceTag({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "getpatched/1.2.3", "b".repeat(40));
    assert.equal(graphqlAttempts, 4);
    assert.equal(comparisonRequests, 1);
    assert.ok(Date.now() - startedAt >= 1500, "honors the bounded Retry-After delay for HTTP 429");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("signed source tag verification remains fail-closed after bounded retries and does not retry authorization errors", async () => {
  const originalFetch = globalThis.fetch;
  let graphqlAttempts = 0;
  let graphqlStatus = 504;
  let retryAfter = null;
  let comparisonRequests = 0;
  globalThis.fetch = async (url) => {
    const value = String(url);
    if (value.endsWith("/git/ref/tags/getpatched/1.2.3")) {
      return Response.json({ ref: "refs/tags/getpatched/1.2.3", object: { type: "tag", sha: "d".repeat(40) } });
    }
    if (value.includes("/git/tags/")) {
      return Response.json({ sha: "d".repeat(40), verification: { verified: true, reason: "valid" }, tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: "b".repeat(40) } });
    }
    if (value.endsWith("/graphql")) {
      graphqlAttempts += 1;
      return new Response("upstream response", { status: graphqlStatus, headers: retryAfter ? { "retry-after": retryAfter } : undefined });
    }
    if (value.includes("/compare/")) comparisonRequests += 1;
    return Response.json({ merge_base_commit: { sha: "b".repeat(40) } });
  };
  try {
    await assert.rejects(
      verifySignedSourceTag({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "getpatched/1.2.3", "b".repeat(40)),
      /GitHub signer lookup returned 504/,
    );
    assert.equal(graphqlAttempts, 4);
    assert.equal(comparisonRequests, 0);

    graphqlStatus = 403;
    graphqlAttempts = 0;
    await assert.rejects(
      verifySignedSourceTag({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "getpatched/1.2.3", "b".repeat(40)),
      /GitHub signer lookup returned 403/,
    );
    assert.equal(graphqlAttempts, 1);
    assert.equal(comparisonRequests, 0);

    graphqlStatus = 429;
    retryAfter = "30";
    graphqlAttempts = 0;
    await assert.rejects(
      verifySignedSourceTag({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "getpatched/1.2.3", "b".repeat(40)),
      /GitHub signer lookup returned 429/,
    );
    assert.equal(graphqlAttempts, 1, "does not retry before an over-budget Retry-After interval");
    assert.equal(comparisonRequests, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("release-tag verification fails closed without the approved signer account", async () => {
  const originalFetch = globalThis.fetch;
  let requests = 0;
  globalThis.fetch = async () => { requests += 1; return Response.json({}); };
  try {
    await assert.rejects(
      verifySignedSourceTag({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" }, "getpatched/packaging-libxml2", "getpatched/1.2.3", "b".repeat(40)),
      /allowed GitHub release-tag signer is not configured/,
    );
    assert.equal(requests, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("signed source commit must be reachable from the supported packaging branch", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (String(url).endsWith("/git/ref/tags/getpatched/1.2.3")) {
      return Response.json({ ref: "refs/tags/getpatched/1.2.3", object: { type: "tag", sha: "d".repeat(40) } });
    }
    if (String(url).endsWith("/graphql")) return Response.json({ data: { repository: { object: {
      __typename: "Tag", oid: "d".repeat(40), name: "getpatched/1.2.3",
      tagger: { email: "releases@getpatched.dev", user: { login: TEST_RELEASE_TAG_SIGNER } },
    } } } });
    if (String(url).includes("/git/tags/")) {
      return Response.json({ sha: "d".repeat(40), verification: { verified: true, reason: "valid" }, tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: "b".repeat(40) } });
    }
    return Response.json({ merge_base_commit: { sha: "e".repeat(40) } });
  };
  try {
    await assert.rejects(
      verifySignedSourceTag({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, "getpatched/packaging-libxml2", "getpatched/1.2.3", "b".repeat(40)),
      /reachable from getpatched\/focal/,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Debian source tag ancestry is checked against its configured target branch", async () => {
  const originalFetch = globalThis.fetch;
  let comparisonSha = "b".repeat(40);
  let comparisonUrl;
  globalThis.fetch = async (url) => {
    const value = String(url);
    if (value.endsWith("/git/ref/tags/getpatched/1.2.3")) {
      return Response.json({ ref: "refs/tags/getpatched/1.2.3", object: { type: "tag", sha: "d".repeat(40) } });
    }
    if (value.endsWith("/graphql")) return Response.json({ data: { repository: { object: {
      __typename: "Tag", oid: "d".repeat(40), name: "getpatched/1.2.3",
      tagger: { email: "releases@getpatched.dev", user: { login: TEST_RELEASE_TAG_SIGNER } },
    } } } });
    if (value.includes("/git/tags/")) {
      return Response.json({ sha: "d".repeat(40), verification: { verified: true, reason: "valid" },
        tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: "b".repeat(40) } });
    }
    comparisonUrl = value;
    return Response.json({ merge_base_commit: { sha: comparisonSha } });
  };
  const env = { GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER };
  try {
    await verifySignedSourceTag(env, "getpatched/packaging-tiff", "getpatched/1.2.3", "b".repeat(40), "getpatched/debian-bookworm");
    assert.match(comparisonUrl, /compare\/getpatched%2Fdebian-bookworm\.\.\./);
    comparisonSha = "e".repeat(40);
    await assert.rejects(
      verifySignedSourceTag(env, "getpatched/packaging-tiff", "getpatched/1.2.3", "b".repeat(40), "getpatched/debian-bookworm"),
      /reachable from getpatched\/debian-bookworm/,
    );
  } finally { globalThis.fetch = originalFetch; }
});

test("public releases require repository-level immutable-release enforcement", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ enabled: false });
  try {
    await assert.rejects(
      requireImmutableReleasesEnabled({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" }, "getpatched/packaging-libxml2"),
      /must be enabled/,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("public state audits fail closed if GitHub reports a mutable release", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ draft: false, immutable: false, tag_name: "getpatched/1.2.3", assets: [] });
  const bucket = new MemoryBucket({
    "release-state/pilot.json": {
      id: "pilot", state: "public", repository: "getpatched/packaging-libxml2", tag: "getpatched/1.2.3",
      source_commit: "b".repeat(40), public_release_id: 42,
      sponsor_delay_hours: 168,
      required_assets: [{ name: "libxml2.deb", sha256: "a".repeat(64), r2_key: "staging/libxml2" }],
      verified_assets: [{ name: "libxml2.deb", sha256: "a".repeat(64), r2_key: "staging/libxml2" }],
    },
  });
  try {
    await assert.rejects(publishOne({ RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" }, "release-state/pilot.json", new Date()), /not immutable/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("public release staging copies remain for 30 days and are deleted after an immutable GitHub audit", async () => {
  const binaryBytes = Buffer.from("published binary");
  const sourceBytes = Buffer.from("published source");
  const binaryHash = createHash("sha256").update(binaryBytes).digest("hex");
  const sourceHash = createHash("sha256").update(sourceBytes).digest("hex");
  const record = {
    id: "pilot", state: "public", repository: "getpatched/packaging-libxml2", tag: "getpatched/2.9.10-getpatched1",
    source_commit: "b".repeat(40), public_release_id: 901, source_release_id: 902,
    source_release_tag: "getpatched-source/2.9.10-getpatched1", sponsor_delay_hours: 168,
    public_published_at: "2026-01-01T00:00:00.000Z", staging_cleanup_after: "2026-01-31T00:00:00.000Z",
    required_assets: [{ name: "libxml2.deb", sha256: binaryHash, r2_key: `staging/pilot/${binaryHash}` }],
    source_assets: [{ name: "libxml2.dsc", sha256: sourceHash, r2_key: `staging/pilot/source/${sourceHash}` }],
    verified_assets: [{ name: "libxml2.deb", sha256: binaryHash, r2_key: `staging/pilot/${binaryHash}` }],
  };
  const bucket = new MemoryAssetBucket(record);
  bucket.assets.set(record.required_assets[0].r2_key, { bytes: binaryBytes });
  bucket.assets.set(record.source_assets[0].r2_key, { bytes: sourceBytes });
  const originalFetch = globalThis.fetch;
  let sourceTampered = false;
  globalThis.fetch = async (url) => {
    const target = new URL(String(url));
    if (target.pathname.includes("/git/ref/tags/getpatched-source/")) return Response.json({
      ref: "refs/tags/getpatched-source/2.9.10-getpatched1", object: { type: "commit", sha: record.source_commit },
    });
    if (target.pathname.includes("/git/ref/tags/")) return Response.json({ ref: "refs/tags/getpatched/2.9.10-getpatched1", object: { type: "tag", sha: "d".repeat(40) } });
    if (target.pathname === "/graphql") return Response.json({ data: { repository: { object: {
      __typename: "Tag", oid: "d".repeat(40), name: "getpatched/2.9.10-getpatched1", tagger: { email: "releases@getpatched.dev", user: { login: TEST_RELEASE_TAG_SIGNER } },
    } } } });
    if (target.pathname.includes("/git/tags/")) return Response.json({ sha: "d".repeat(40), verification: { verified: true, reason: "valid" }, tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: record.source_commit } });
    if (target.pathname.includes("/compare/getpatched%2Ffocal...")) return Response.json({ merge_base_commit: { sha: record.source_commit } });
    if (target.pathname.endsWith("/releases/901")) return Response.json({ id: 901, tag_name: record.tag, draft: false, immutable: true, assets: [{ name: "libxml2.deb" }] });
    if (target.pathname.endsWith("/releases/902")) return Response.json({ id: 902, tag_name: record.source_release_tag, draft: false, immutable: true, assets: [{ name: "libxml2.dsc" }] });
    if (target.pathname.endsWith("/releases/901/assets")) return Response.json([{ id: fakeAssetId("libxml2.deb"), name: "libxml2.deb", state: "uploaded", url: "https://api.github.com/assets/libxml2.deb" }]);
    if (target.pathname.endsWith("/releases/902/assets")) return Response.json([{ id: fakeAssetId("libxml2.dsc"), name: "libxml2.dsc", state: "uploaded", url: "https://api.github.com/assets/libxml2.dsc" }]);
    if (target.pathname === "/assets/libxml2.deb") return new Response(binaryBytes);
    if (target.pathname === "/assets/libxml2.dsc") return new Response(sourceTampered ? Buffer.from("altered source") : sourceBytes);
    return Response.json({});
  };
  try {
    const env = { RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER };
    await publishOne(env, "release-state/pilot.json", new Date("2026-01-30T23:59:59.999Z"));
    assert.equal(bucket.assets.has(record.required_assets[0].r2_key), true, "copies are still available immediately before the recovery deadline");
    sourceTampered = true;
    await assert.rejects(publishOne(env, "release-state/pilot.json", new Date("2026-01-31T00:00:00.000Z")), /readback hash mismatch for libxml2.dsc/);
    assert.equal(bucket.assets.has(record.required_assets[0].r2_key), true, "a failed public source audit preserves binary recovery data");
    assert.equal(bucket.assets.has(record.source_assets[0].r2_key), true, "a failed public source audit preserves source recovery data");
    sourceTampered = false;
    await publishOne(env, "release-state/pilot.json", new Date("2026-01-31T00:00:00.000Z"));
    assert.equal(bucket.assets.has(record.required_assets[0].r2_key), false, "binary copy is deleted at the documented deadline");
    assert.equal(bucket.assets.has(record.source_assets[0].r2_key), false, "source copy is deleted after the public source asset audit");
    const replay = await gateway.fetch(new Request("https://worker.test/internal/releases/pilot/publish-sources", {
      method: "POST", headers: { authorization: "Bearer admin-secret" },
    }), { ...env, RELEASE_ADMIN_TOKEN: "admin-secret" });
    assert.equal(replay.status, 200, await replay.clone().text());
    assert.equal((await replay.json()).source_release_tag, record.source_release_tag);
  } finally { globalThis.fetch = originalFetch; }
});

test("prepared seven-day releases cannot bypass the private sponsor publication transition", async () => {
  const bucket = new MemoryBucket({
    "release-state/pilot.json": {
      id: "pilot", state: "prepared", repository: "getpatched/packaging-libxml2", tag: "getpatched/1.2.3",
      sponsor_delay_hours: 168, release_checks_passed: true,
      required_assets: [{ name: "libxml2.deb", sha256: "a".repeat(64), r2_key: "staging/libxml2" }],
    },
  });
  await assert.rejects(publishOne({ RELEASES: bucket }, "release-state/pilot.json", new Date()), /verified Debian source assets are required/);
  assert.equal((await (await bucket.get("release-state/pilot.json")).json()).state, "prepared");
});

test("prepared releases are not reconciled until the immutable source release is recorded", async () => {
  const record = {
    id: "pilot", state: "prepared", repository: "getpatched/packaging-libarchive", tag: "getpatched/1.2.3+getpatched1",
    source_commit: "b".repeat(40), release_checks_passed: true, sponsor_delay_hours: 0,
    required_assets: [{ name: "libarchive.deb", sha256: "a".repeat(64), r2_key: "staging/pilot/binary" }],
    source_assets: [{ name: "libarchive.dsc", sha256: "c".repeat(64), r2_key: "staging/pilot/source" }],
  };
  const bucket = new MemoryBucket({ "release-state/pilot.json": record });
  bucket.head = async () => null;
  const originalFetch = globalThis.fetch;
  let requests = 0;
  globalThis.fetch = async () => { requests += 1; throw new Error("must wait for source publication"); };
  try {
    await assert.rejects(publishOne({ RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" }, "release-state/pilot.json", new Date()), /source staging is incomplete/);
    assert.equal(requests, 0);
    assert.equal((await (await bucket.get("release-state/pilot.json")).json()).state, "prepared");
  } finally { globalThis.fetch = originalFetch; }
});

test("a mismatched channel clock cannot publish even when public_after is past", async () => {
  const key = "release-state/pilot.json";
  const record = {
    id: "pilot", state: "sponsor-period", repository: "getpatched/packaging-libxml2", tag: "getpatched/2.9.10-getpatched1",
    source_commit: "b".repeat(40), release_checks_passed: true, sponsor_delay_hours: 168, source_release_id: 902,
    sponsor_clock_pending: false, sponsor_publication_complete: true, public_contribution_spdx: "MIT",
    channel_terms_sha256: channel.termsSha256, sponsor_published_at: "2026-10-01T12:00:00.000Z",
    public_after: "2026-10-02T12:00:00.000Z",
    required_assets: [{ name: "libxml2_amd64.deb", sha256: "a".repeat(64), r2_key: "staging/pilot/" + "a".repeat(64) }],
  };
  const bucket = new MemoryBucket({ [key]: record });
  const failures = await reconcile({ RELEASES: bucket }, new Date("2026-10-03T00:00:00Z"));
  assert.match(failures[0].error, /invalid sponsor publication clock/);
  assert.equal((await (await bucket.get(key)).json()).state, "sponsor-period");
});

test("sponsor promotion stays closed before 168 hours and catches up after a missed cron window", async () => {
  const bytes = Buffer.from("verified sponsor package bytes");
  const digest = createHash("sha256").update(bytes).digest("hex");
  const deadline = new Date("2026-10-01T12:00:00.000Z");
  const key = "release-state/pilot.json";
  const originalFetch = globalThis.fetch;
  try {
    const missedCronOffsetMs = 8 * 24 * 60 * 60 * 1000;
    for (const [offsetMs, expectedState] of [
      [-1, "sponsor-period"],
      [0, "public"],
      [1, "public"],
      [missedCronOffsetMs, "public"],
    ]) {
      const bucket = new MemoryBucket({ [key]: {
        id: "pilot", state: "sponsor-period", repository: "getpatched/packaging-libxml2", tag: "getpatched/2.9.10-getpatched1",
        source_commit: "b".repeat(40), release_checks_passed: true, sponsor_delay_hours: 168, source_release_id: 902,
        sponsor_publication_complete: true, public_after: deadline.toISOString(),
        required_assets: [{ name: "libxml2_amd64.deb", sha256: digest, r2_key: `staging/pilot/${digest}` }],
      } });
      let packageAssetDownloads = 0;
      globalThis.fetch = async (url, options) => {
        const target = new URL(String(url));
        if (target.pathname.includes("/git/ref/tags/")) {
          return Response.json({ ref: "refs/tags/getpatched/2.9.10-getpatched1", object: { type: "tag", sha: "d".repeat(40) } });
        }
        if (target.pathname === "/graphql") return Response.json({ data: { repository: { object: {
          __typename: "Tag", oid: "d".repeat(40), name: "getpatched/2.9.10-getpatched1",
          tagger: { email: "releases@getpatched.dev", user: { login: TEST_RELEASE_TAG_SIGNER } },
        } } } });
        if (target.pathname.includes("/git/tags/")) {
          return Response.json({ sha: "d".repeat(40), verification: { verified: true, reason: "valid" }, tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: "b".repeat(40) } });
        }
        if (target.pathname.includes("/compare/getpatched%2Ffocal...")) return Response.json({ merge_base_commit: { sha: "b".repeat(40) } });
        if (target.pathname.includes("/releases/tags/")) {
          return Response.json({ id: 901, tag_name: "getpatched/2.9.10-getpatched1", draft: false, immutable: true, assets: [{ id: fakeAssetId("libxml2_amd64.deb"), name: "libxml2_amd64.deb", state: "uploaded", url: "https://api.github.com/assets/libxml2_amd64.deb" }] });
        }
        if (target.pathname.endsWith("/releases/901/assets")) {
          return Response.json([{ id: fakeAssetId("libxml2_amd64.deb"), name: "libxml2_amd64.deb", state: "uploaded", url: "https://api.github.com/assets/libxml2_amd64.deb" }]);
        }
        if (target.pathname === "/assets/libxml2_amd64.deb") {
          assert.equal(options.headers["user-agent"], "getpatched-release-gateway");
          assert.equal(options.headers.accept, "application/octet-stream");
          packageAssetDownloads += 1;
          return new Response(bytes);
        }
        return Response.json({});
      };
      const now = new Date(deadline.getTime() + offsetMs);
      const failures = await reconcile({ RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER }, now);
      assert.deepEqual(failures, [], `reconciliation should succeed at ${offsetMs} ms from deadline`);
      const saved = await (await bucket.get(key)).json();
      assert.equal(saved.state, expectedState, `release state at ${offsetMs} ms from deadline`);
      if (offsetMs < 0) {
        assert.equal(packageAssetDownloads, 0, "private package bytes must not be fetched for public publication before the deadline");
        assert.equal(saved.public_release_id, undefined);
      } else {
        assert.equal(saved.public_release_id, 901);
        assert.equal(packageAssetDownloads, 1, "eligible release bytes are fetched and verified exactly once");
        assert.equal(saved.public_published_at, now.toISOString());
        assert.deepEqual(saved.verified_assets, [{ name: "libxml2_amd64.deb", sha256: digest, r2_key: `staging/pilot/${digest}` }]);
      }
    }
  } finally { globalThis.fetch = originalFetch; }
});

test("zero-hour package publication is authenticated and completes synchronously", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "immediate-release-test", use: "sig", alg: "RS256" };
  const bytes = Buffer.from("public package bytes");
  const digest = createHash("sha256").update(bytes).digest();
  const release = {
    id: "pilot", state: "prepared", repository: "getpatched/packaging-libgit2", target_id: "ubuntu-jammy-amd64", tag: "getpatched/1.2.3",
    source_commit: "b".repeat(40), staging_run_id: 40210000000, staging_run_ids: [40210000000, 40210000001], sponsor_delay_hours: 0, release_checks_passed: true,
    required_assets: [{ name: "libgit2.deb", sha256: digest.toString("hex"), r2_key: `staging/pilot/${digest.toString("hex")}` }],
    source_assets: [{ name: "libgit2_1.2.3.dsc", sha256: createHash("sha256").update("source").digest("hex"), r2_key: `staging/pilot/source/${createHash("sha256").update("source").digest("hex")}` }],
  };
  const bucket = new MemoryAssetBucket(release);
  bucket.assets.set(release.required_assets[0].r2_key, {
    size: bytes.length,
    checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
    customMetadata: { releaseId: "pilot", assetName: "libgit2.deb" },
    httpMetadata: { contentType: "application/vnd.debian.binary-package" },
    bytes,
  });
  const sourceDigest = createHash("sha256").update("source").digest();
  bucket.assets.set(release.source_assets[0].r2_key, { size: 1, checksums: { sha256: sourceDigest.buffer.slice(sourceDigest.byteOffset, sourceDigest.byteOffset + sourceDigest.byteLength) }, customMetadata: { releaseId: "pilot", assetName: "libgit2_1.2.3.dsc", assetKind: "source" }, bytes: Buffer.from("source") });
  const publishedAssets = new Map();
  let jammyComparisons = 0;
  let publicationThrottle = false;
  let releaseLookupThrottle = false;
  let malformedDraftList = false;
  let binaryUploadThrottle = false;
  let brokenReadback = false;
  let sourceFinalized = false;
  let immutablePublications = true;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options = {}) => {
    const target = new URL(String(url));
    if (target.pathname === "/.well-known/jwks") return Response.json({ keys: [jwk] });
    if (target.pathname.endsWith("/rulesets")) return Response.json([{ id: 17, name: "Protect GetPatched source release tags", enforcement: "active" }]);
    if (target.pathname.endsWith("/rulesets/17")) return Response.json({
      target: "tag", enforcement: "active", bypass_actors: [],
      conditions: { ref_name: { include: ["refs/tags/getpatched-source/*", "refs/tags/getpatched-source/**/*"], exclude: [] } },
      rules: [{ type: "update" }, { type: "deletion" }],
    });
    if (target.pathname.endsWith("/git/ref/tags/getpatched-source/1.2.3")) {
      return Response.json({ ref: "refs/tags/getpatched-source/1.2.3", object: { type: "commit", sha: "b".repeat(40) } });
    }
    if (target.pathname.endsWith("/git/ref/tags/getpatched/1.2.3")) {
      if (publicationThrottle) return Response.json({}, { status: 429, headers: { "retry-after": "75" } });
      return Response.json({ ref: "refs/tags/getpatched/1.2.3", object: { type: "tag", sha: "d".repeat(40) } });
    }
    if (target.pathname === "/graphql") return Response.json({ data: { repository: { object: {
      __typename: "Tag", oid: "d".repeat(40), name: "getpatched/1.2.3",
      tagger: { email: "releases@getpatched.dev", user: { login: TEST_RELEASE_TAG_SIGNER } },
    } } } });
    if (target.pathname.includes("/git/tags/")) {
      return Response.json({ sha: "d".repeat(40), verification: { verified: true, reason: "valid" }, tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: "b".repeat(40) } });
    }
    if (target.pathname.includes("/compare/getpatched%2Fjammy...")) {
      jammyComparisons++;
      return Response.json({ merge_base_commit: { sha: "b".repeat(40) } });
    }
    if (target.pathname.endsWith("/releases/tags/getpatched%2F1.2.3")) return new Response("not found", { status: 404 });
    if (target.pathname.endsWith("/releases/tags/getpatched-source%2F1.2.3")) return new Response("not found", { status: 404 });
    if (releaseLookupThrottle && target.pathname.includes("/releases/tags/")) return Response.json({}, { status: 429, headers: { "retry-after": "60" } });
    if (target.pathname.includes("/releases/tags/")) return new Response("not found", { status: 404 });
    if (target.hostname === "uploads.github.com") {
      const name = target.searchParams.get("name");
      if (binaryUploadThrottle && name.endsWith(".deb")) return Response.json({}, { status: 429, headers: { "retry-after": "75" } });
      publishedAssets.set(name, Buffer.from(await new Response(options.body).arrayBuffer()));
      return Response.json({ id: fakeAssetId(name), name, state: "uploaded", url: `https://api.github.com/assets/${name}` }, { status: 201 });
    }
    const storedRelease = target.pathname.match(/\/releases\/(901|902)(\/assets)?$/);
    if (storedRelease) {
      const id = Number(storedRelease[1]);
      const source = id === 902;
      const assets = [...publishedAssets.keys()].filter(name => name.endsWith(source ? ".dsc" : ".deb"))
        .map(name => ({ id: fakeAssetId(name), name, state: "uploaded", url: `https://api.github.com/assets/${name}` }));
      if (storedRelease[2]) return Response.json(assets);
      if (source && options.method === "PATCH") sourceFinalized = true;
      const draft = assets.length === 0 || (source && !sourceFinalized);
      return Response.json({ id, tag_name: source ? "getpatched-source/1.2.3" : "getpatched/1.2.3",
        draft, immutable: !draft, assets, upload_url: `https://uploads.github.com/repos/getpatched/packaging-libgit2/releases/${id}/assets{?name,label}` });
    }
    if (target.pathname.startsWith("/assets/")) {
      const asset = publishedAssets.get(decodeURIComponent(target.pathname.slice("/assets/".length)));
      if (brokenReadback && target.pathname.endsWith(".dsc")) {
        return new Response(new ReadableStream({ start(controller) { controller.error(new Error("synthetic-sensitive-marker")); } }));
      }
      return asset ? new Response(asset) : new Response("missing", { status: 404 });
    }
    if (target.pathname.endsWith("/immutable-releases")) return Response.json({ enabled: immutablePublications });
    if (target.pathname.endsWith("/releases") && (!options.method || options.method === "GET")) {
      return malformedDraftList ? new Response("synthetic-sensitive-marker") : Response.json([]);
    }
    if (target.pathname.endsWith("/releases") && options.method === "POST") {
      const tag = JSON.parse(options.body).tag_name;
      const id = tag.startsWith("getpatched-source/") ? 902 : 901;
      return Response.json({
        id, tag_name: tag, draft: true, assets: [], owner: { login: "getpatched" }, name: "packaging-libgit2",
        upload_url: `https://uploads.github.com/repos/getpatched/packaging-libgit2/releases/${id}/assets{?name,label}`,
      });
    }
    return Response.json({});
  };
  try {
    const assets = { fetch: async () => Response.json({ targets: {
      "ubuntu-jammy-amd64": { sourceBranch: "getpatched/jammy" },
    } }) };
    const url = "https://getpatched.dev/internal/releases/pilot/publish-now";
    assert.equal((await gateway.fetch(new Request(url, { method: "POST" }), { RELEASES: bucket })).status, 401);
    const token = signedOidcToken(privateKey, {}, privateKey, "immediate-release-test");
    const replayToken = signedOidcToken(privateKey, { run_id: "40210000001" }, privateKey, "immediate-release-test");
    const requestPublication = (action, auth) => gateway.fetch(new Request(`https://getpatched.dev/internal/releases/pilot/${action}`, {
      method: "POST", headers: { authorization: `Bearer ${auth}` },
    }), { ASSETS: assets, RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER });
    publicationThrottle = true;
    const sourceThrottled = await requestPublication("publish-sources", replayToken);
    assert.equal(sourceThrottled.status, 429);
    assert.equal(sourceThrottled.headers.get("retry-after"), "75");
    assert.equal(publishedAssets.size, 0);
    publicationThrottle = false;
    releaseLookupThrottle = true;
    const lookupThrottle = await requestPublication("publish-sources", replayToken);
    assert.equal(lookupThrottle.status, 429);
    assert.equal(lookupThrottle.headers.get("retry-after"), "60");
    releaseLookupThrottle = false;
    malformedDraftList = true;
    const brokenDraftList = await requestPublication("publish-sources", replayToken);
    assert.equal(brokenDraftList.status, 503);
    assert.deepEqual(await brokenDraftList.json(), { error: "GitHub source publication check is temporarily unavailable" });
    malformedDraftList = false;
    brokenReadback = true;
    const readbackError = await requestPublication("publish-sources", replayToken);
    assert.equal(readbackError.status, 503);
    assert.deepEqual(await readbackError.json(), { error: "GitHub source publication check is temporarily unavailable" });
    brokenReadback = false;
    immutablePublications = false;
    const sourceBlocked = await requestPublication("publish-sources", replayToken);
    assert.equal(sourceBlocked.status, 412);
    assert.deepEqual(await sourceBlocked.json(), { error: "GitHub immutable releases must be enabled before publishing" });
    assert.equal(sourceFinalized, false);
    immutablePublications = true;
    const sourceResponse = await gateway.fetch(new Request("https://getpatched.dev/internal/releases/pilot/publish-sources", {
      method: "POST", headers: { authorization: `Bearer ${replayToken}` },
    }), { ASSETS: assets, RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER });
    assert.equal(sourceResponse.status, 200, await sourceResponse.clone().text());
    publicationThrottle = true;
    const binaryThrottled = await requestPublication("publish-now", token);
    assert.equal(binaryThrottled.status, 429);
    assert.equal(binaryThrottled.headers.get("retry-after"), "75");
    assert.equal(publishedAssets.has("libgit2.deb"), false);
    publicationThrottle = false;
    const lockKey = "release-reconciliation-lock/pilot.json";
    bucket.entries.set(lockKey, { value: { owner: "scheduled", expires_at: Date.now() + 60_000 }, etag: "busy" });
    const busy = await gateway.fetch(new Request(url, {
      method: "POST", headers: { authorization: `Bearer ${token}` },
    }), { ASSETS: assets, RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER });
    assert.equal(busy.status, 202);
    assert.equal((await busy.json()).publication_in_progress, true);
    bucket.entries.delete(lockKey);
    binaryUploadThrottle = true;
    const uploadThrottle = await requestPublication("publish-now", token);
    assert.equal(uploadThrottle.status, 429);
    assert.equal(uploadThrottle.headers.get("retry-after"), "75");
    assert.equal(publishedAssets.has("libgit2.deb"), false);
    binaryUploadThrottle = false;
    const response = await gateway.fetch(new Request(url, {
      method: "POST", headers: { authorization: `Bearer ${token}` },
    }), { ASSETS: assets, RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER });
    assert.equal(response.status, 200, await response.clone().text());
    const saved = await (await bucket.get("release-state/pilot.json")).json();
    assert.deepEqual(await response.json(), { id: "pilot", state: "public", source_release_tag: "getpatched-source/1.2.3", public_published_at: saved.public_published_at });
    assert.deepEqual(publishedAssets.get("libgit2.deb"), bytes);
    assert.equal(saved.state, "public");
    assert.equal(jammyComparisons, 7);
    await publishOne({ ASSETS: assets, RELEASES: bucket, GITHUB_API: "https://api.github.com",
      GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER },
      "release-state/pilot.json", new Date(saved.public_published_at));
    assert.equal(jammyComparisons, 8);


    const gatedRecord = { ...release, sponsor_delay_hours: 168, required_assets: [] };
    const gatedBucket = new MemoryAssetBucket(gatedRecord);
    const gatedResponse = await gateway.fetch(new Request("https://getpatched.dev/internal/releases/pilot/publish-now", {
      method: "POST", headers: { authorization: `Bearer ${token}` },
    }), { RELEASES: gatedBucket });
    assert.equal(gatedResponse.status, 409);
    assert.equal((await (await gatedBucket.get("release-state/pilot.json")).json()).state, "prepared");
  } finally { globalThis.fetch = originalFetch; }
});


test("large publication resumes verified batches and rejects asset replacement", async () => {
  const count = 40;
  let tampered = false;
  const remote = new Map();
  const staged = new MemoryAssetBucket({});
  const requiredAssets = [];
  for (let index = 0; index < count; index += 1) {
    const bytes = Buffer.from(`package-${index}`);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    const name = `package-${String(index).padStart(2, "0")}.deb`;
    const r2_key = `staging/pilot/${sha256}`;
    requiredAssets.push({ name, sha256, r2_key });
    staged.assets.set(r2_key, { bytes });
  }
  let externalRequests = 0;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options = {}) => {
    const target = new URL(String(url));
    externalRequests += target.pathname.startsWith("/assets/") ? 2 : 1;
    if (externalRequests > 50) throw new Error("external subrequest budget exceeded");
    if (target.pathname.includes("/releases/tags/")) return Response.json({
      id: 901, tag_name: "getpatched/1.2.3", draft: true, assets: [],
      upload_url: "https://uploads.github.com/repos/getpatched/packaging-poppler/releases/901/assets{?name,label}",
    });
    if (target.hostname === "uploads.github.com") {
      const name = target.searchParams.get("name");
      remote.set(name, Buffer.from(await new Response(options.body).arrayBuffer()));
      return Response.json({ id: fakeAssetId(name), name, state: "uploaded", url: `https://api.github.com/assets/${name}` }, { status: 201 });
    }
    if (target.pathname.endsWith("/releases/901/assets")) {
      return Response.json([...remote.keys()].map((name) => ({ id: fakeAssetId(name) + (tampered && name === "package-00.deb" ? 1 : 0), name, state: "uploaded", url: `https://api.github.com/assets/${name}` })));
    }
    if (target.pathname.startsWith("/assets/")) return new Response(remote.get(target.pathname.split("/").pop()));
    if (target.pathname.endsWith("/immutable-releases")) return Response.json({ enabled: true });
    if (target.pathname.endsWith("/releases/901") && options.method === "PATCH") return Response.json({ id: 901, immutable: true });
    throw new Error(`unexpected request: ${target}`);
  };
  try {
    const env = {
      GITHUB_API: "https://api.github.com",
      GITHUB_TOKEN: "test-only",
      RELEASES: staged,
    };
    const record = {
      id: "pilot", repository: "getpatched/packaging-poppler",
      tag: "getpatched/1.2.3",
      required_assets: requiredAssets,
    };
    assert.equal(await publishAssets(env, record), null);
    assert.equal(remote.size, 4);
    assert.ok(externalRequests <= 45);
    externalRequests = 0;
    tampered = true;
    await assert.rejects(publishAssets(env, record), /verified release asset package-00.deb changed/);
    tampered = false;
    for (let index = 1; index < count / 4; index += 1) {
      externalRequests = 0;
      const result = await publishAssets(env, record);
      assert.ok(externalRequests <= 45);
      if (index < count / 4 - 1) assert.equal(result, null);
      else assert.equal(result.immutable, true);
    }
    assert.equal(remote.size, count);
  } finally { globalThis.fetch = originalFetch; }
});


test("draft discovery paginates and reuses the oldest matching release", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const target = new URL(String(url));
    if (target.pathname.endsWith("/releases/3")) return Response.json({ id: 3, draft: true, tag_name: "getpatched/example" });
    if (target.searchParams.get("page") === "1") {
      return Response.json(Array.from({ length: 100 }, (_, id) => ({ id: id + 100, draft: true, tag_name: "other" })));
    }
    return Response.json([
      { id: 8, draft: true, tag_name: "getpatched/example" },
      { id: 3, draft: true, tag_name: "getpatched/example" },
    ]);
  };
  try {
    const draft = await findDraftRelease({ RELEASES: new MemoryBucket(), GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" },
      { id: "pilot", repository: "getpatched/packaging-poppler" }, "getpatched/example", "binary");
    assert.equal(draft.id, 3);
  } finally { globalThis.fetch = originalFetch; }
});


test("source release tag must resolve to the verified source commit", async () => {
  const originalFetch = globalThis.fetch;
  const record = { repository: "getpatched/packaging-poppler", tag: "getpatched/1.2.3", source_commit: "a".repeat(40) };
  try {
    globalThis.fetch = async () => Response.json({
      ref: "refs/tags/getpatched-source/1.2.3", object: { type: "commit", sha: "b".repeat(40) },
    });
    await assert.rejects(verifySourceReleaseTag({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" }, record, true), /does not point/);
    globalThis.fetch = async () => new Response("missing", { status: 404 });
    await verifySourceReleaseTag({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" }, record, false);
    await assert.rejects(verifySourceReleaseTag({ GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" }, record, true), /lookup returned 404/);
  } finally { globalThis.fetch = originalFetch; }
});


test("source tag protection rejects inactive, bypassable and incomplete rules", async () => {
  const originalFetch = globalThis.fetch;
  const env = { GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" };
  const expected = {
    target: "tag", enforcement: "active", bypass_actors: [],
    conditions: { ref_name: { include: ["refs/tags/getpatched-source/*", "refs/tags/getpatched-source/**/*"], exclude: [] } },
    rules: [{ type: "update" }, { type: "deletion" }],
  };
  let rule = expected;
  globalThis.fetch = async (url) => new URL(String(url)).pathname.endsWith("/rulesets/17")
    ? Response.json(rule)
    : Response.json([{ id: 17, name: "Protect GetPatched source release tags", enforcement: "active" }]);
  try {
    await requireSourceTagProtection(env, "getpatched/packaging-poppler");
    for (const invalid of [
      { ...expected, enforcement: "disabled" },
      { ...expected, bypass_actors: [{ actor_type: "RepositoryRole" }] },
      { ...expected, rules: [{ type: "deletion" }] },
      { ...expected, conditions: { ref_name: { include: ["refs/tags/getpatched-source/*"], exclude: [] } } },
    ]) {
      rule = invalid;
      await assert.rejects(requireSourceTagProtection(env, "getpatched/packaging-poppler"), /incomplete or allows bypass/);
    }
  } finally { globalThis.fetch = originalFetch; }
});

test("scheduled release reconciliation rotates records and separates sponsor requests", async () => {
  const bytes = Buffer.from("verified package");
  const digest = createHash("sha256").update(bytes).digest("hex");
  const asset = { name: "libxml2_amd64.deb", sha256: digest, r2_key: `staging/pilot/${digest}` };
  const common = {
    repository: "getpatched/packaging-libxml2", tag: "getpatched/2.9.10-getpatched1",
    source_commit: "b".repeat(40), release_checks_passed: true, sponsor_delay_hours: 168,
    source_release_id: 902, required_assets: [asset],
  };
  const entries = {};
  for (const id of ["a", "b", "c"]) {
    entries[`release-state/${id}.json`] = {
      ...common, id, state: "public", public_release_id: 901, verified_assets: [asset],
    };
  }
  entries["release-state/z.json"] = {
    ...common, id: "z", state: "sponsor-period", sponsor_publication_complete: true,
    public_after: "2026-01-01T00:00:00.000Z",
  };
  const bucket = new MemoryBucket(entries);
  const originalFetch = globalThis.fetch;
  const originalError = console.error;
  const errors = [];
  console.error = (...args) => errors.push(args);
  let externalRequests = 0;
  let sponsorRequests = 0;
  globalThis.fetch = async (url, options = {}) => {
    const target = new URL(String(url));
    externalRequests += target.pathname.startsWith("/assets/") ? 2 : 1;
    if (externalRequests > 50) throw new Error("external subrequest budget exceeded");
    if (target.pathname === "/graphql") {
      const query = JSON.parse(options.body).query;
      if (query.includes("GetPatchedSponsorReconciliation")) {
        sponsorRequests += 1;
        return Response.json({ data: { organization: {
          login: "getpatched", hasSponsorsListing: true,
          sponsorshipsAsMaintainer: { nodes: [], pageInfo: { hasNextPage: false, endCursor: null } },
        } } });
      }
      return Response.json({ data: { repository: { object: {
        __typename: "Tag", oid: "d".repeat(40), name: "getpatched/2.9.10-getpatched1",
        tagger: { email: "releases@getpatched.dev", user: { login: TEST_RELEASE_TAG_SIGNER } },
      } } } });
    }
    if (target.pathname.includes("/git/ref/tags/")) return Response.json({
      ref: "refs/tags/getpatched/2.9.10-getpatched1", object: { type: "tag", sha: "d".repeat(40) },
    });
    if (target.pathname.includes("/git/tags/")) return Response.json({
      sha: "d".repeat(40), verification: { verified: true, reason: "valid" },
      tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: "b".repeat(40) },
    });
    if (target.pathname.includes("/compare/")) return Response.json({ merge_base_commit: { sha: "b".repeat(40) } });
    if (target.pathname.includes("/releases/tags/") || target.pathname.endsWith("/releases/901")) {
      return Response.json({ id: 901, tag_name: common.tag, draft: false, immutable: true,
        assets: [{ id: fakeAssetId(asset.name), name: asset.name, state: "uploaded", url: `https://api.github.com/assets/${asset.name}` }] });
    }
    if (target.pathname.endsWith("/releases/901/assets")) {
      return Response.json([{ id: fakeAssetId(asset.name), name: asset.name, state: "uploaded", url: `https://api.github.com/assets/${asset.name}` }]);
    }
    if (target.pathname.startsWith("/assets/")) return new Response(bytes);
    throw new Error(`unexpected request: ${target}`);
  };
  const env = {
    RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only",
    GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER, SPONSOR_GRAPHQL_TOKEN: "test-only",
  };
  try {
    await gateway.scheduled({ cron: "* * * * *" }, env);
    assert.equal((await (await bucket.get("release-state/z.json")).json()).state, "public");
    assert.equal(sponsorRequests, 0);
    const audited = new Set();
    for (let index = 0; index < 10; index += 1) {
      externalRequests = 0;
      await gateway.scheduled({ cron: "* * * * *" }, env);
      const cursor = await (await bucket.get("release-reconciliation/cursor.json")).json();
      if (cursor.kind === "audit" && cursor.audit?.last) audited.add(cursor.audit.last);
      assert.ok(externalRequests <= 50);
    }
    assert.deepEqual(audited, new Set(["release-state/a.json", "release-state/b.json", "release-state/c.json", "release-state/z.json"]));
    externalRequests = 0;
    await gateway.scheduled({ cron: "*/15 * * * *" }, env);
    assert.equal(sponsorRequests, 1);
    assert.deepEqual(errors, []);
  } finally {
    globalThis.fetch = originalFetch;
    console.error = originalError;
  }
});

test("release reconciliation lease rejects overlapping publication and allows expired leases", async () => {
  const key = "release-state/pilot.json";
  const lockKey = "release-reconciliation-lock/pilot.json";
  const record = {
    id: "pilot", state: "prepared", repository: "getpatched/packaging-libxml2", tag: "getpatched/1.2.3",
    sponsor_delay_hours: 168, release_checks_passed: true,
    required_assets: [{ name: "libxml2.deb", sha256: "a".repeat(64), r2_key: "staging/pilot/asset" }],
  };
  const bucket = new MemoryBucket({ [key]: record, [lockKey]: { owner: "other", expires_at: Date.now() + 60_000 } });
  await assert.rejects(publishOne({ RELEASES: bucket }, key, new Date()), /already running/);
  const old = bucket.entries.get(lockKey);
  old.value.expires_at = Date.now() - 1;
  await assert.rejects(publishOne({ RELEASES: bucket }, key, new Date()), /verified Debian source assets are required/);
  assert.equal((await (await bucket.get(lockKey)).json()).expires_at, 0);
});

for (const [failure, invalidDeadline, expectedError, healthyDeadline, roundedMilliseconds] of [
  ["missing UTC offset", "2026-01-01T00:00:00", /valid UTC offset/, "2026-01-01t01:00:00.000123+01:00", 1],
  ["non-string deadline", ["2026-01-01T00:00:00.000Z"], /valid UTC offset/, "+002026-01-01T00:00:00Z", 0],
  ["invalid calendar date", "2025-02-29T00:00:00.000Z", /valid calendar date/, "2025-12-31T24:00:00Z", 0],
  ["unsupported clock range", "+275760-09-13T00:00:00.0001Z", /supported date range/, "2026-01T00:00Z", 0],
  ["invalid record JSON", null, SyntaxError, "2026-01-01T00:00:00Z", 0],
  ["unreadable record body", null, TypeError, "2026-01-01T00:00:00Z", 0],
  ["tag lookup failure", null, /500/, "2026-01-01 01:00+01:00", 0],
]) {
  test(`${failure} does not starve due releases or public audits`, async () => {
    const bytes = Buffer.from("verified package");
    const digest = createHash("sha256").update(bytes).digest("hex");
    const asset = { name: "libxml2_amd64.deb", sha256: digest, r2_key: `staging/pilot/${digest}` };
    const common = {
      repository: "getpatched/packaging-libxml2", source_commit: "b".repeat(40),
      release_checks_passed: true, sponsor_delay_hours: 168, source_release_id: 902, required_assets: [asset],
    };
    const due = { ...common, state: "sponsor-period", sponsor_publication_complete: true, public_after: healthyDeadline };
    const bucket = new MemoryBucket({
      "release-state/a.json": { ...due, id: "a", tag: "getpatched/bad",
        ...(invalidDeadline === null ? {} : { public_after: invalidDeadline }) },
      "release-state/b.json": { ...due, id: "b", tag: "getpatched/good" },
      "release-state/z.json": { ...common, id: "z", tag: "getpatched/good", state: "public", public_release_id: 901, verified_assets: [asset] },
    });
    const blocked = await (await bucket.get("release-state/a.json")).json();
    const unreadable = expectedError === SyntaxError || expectedError === TypeError;
    if (unreadable) {
      const get = bucket.get.bind(bucket);
      bucket.get = async (key) => {
        const object = await get(key);
        return key === "release-state/a.json" ? { ...object, json: async () => { throw new expectedError(failure); } } : object;
      };
    }
    const originalFetch = globalThis.fetch;
    const requests = [];
    globalThis.fetch = async (url, options = {}) => {
      const target = new URL(String(url));
      requests.push(target.pathname);
      if (target.pathname.includes("/git/ref/tags/getpatched/bad")) return new Response("failure", { status: 500 });
      if (target.pathname.includes("/git/ref/tags/")) return Response.json({
        ref: "refs/tags/getpatched/good", object: { type: "tag", sha: "d".repeat(40) },
      });
      if (target.pathname === "/graphql") return Response.json({ data: { repository: { object: {
        __typename: "Tag", oid: "d".repeat(40), name: "getpatched/good",
        tagger: { email: "releases@getpatched.dev", user: { login: TEST_RELEASE_TAG_SIGNER } },
      } } } });
      if (target.pathname.includes("/git/tags/")) return Response.json({
        sha: "d".repeat(40), verification: { verified: true, reason: "valid" },
        tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: "b".repeat(40) },
      });
      if (target.pathname.includes("/compare/")) return Response.json({ merge_base_commit: { sha: "b".repeat(40) } });
      if (target.pathname.includes("/releases/tags/") || target.pathname.endsWith("/releases/901")) return Response.json({
        id: 901, tag_name: "getpatched/good", draft: false, immutable: true,
        assets: [{ id: fakeAssetId(asset.name), name: asset.name, state: "uploaded", url: `https://api.github.com/assets/${asset.name}` }],
      });
      if (target.pathname.endsWith("/releases/901/assets")) return Response.json([{ id: fakeAssetId(asset.name), name: asset.name, state: "uploaded", url: `https://api.github.com/assets/${asset.name}` }]);
      if (target.pathname.startsWith("/assets/")) return new Response(bytes);
      throw new Error(`unexpected request: ${target}`);
    };
    try {
      const env = { RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER };
      const now = new Date(Date.UTC(2026, 0, 1, 0, 0, 0, roundedMilliseconds));
      if (invalidDeadline !== null) {
        await assert.rejects(publishOne(env, "release-state/a.json", now), expectedError);
        assert.deepEqual(requests, []);
      }
      await publishOne(env, "release-state/b.json", new Date(now.getTime() - 1));
      assert.equal((await (await bucket.get("release-state/b.json")).json()).state, "sponsor-period");
      requests.length = 0;
      await assert.rejects(reconcileScheduledRelease(env, now), expectedError);
      if (invalidDeadline !== null || unreadable) assert.deepEqual(requests, []);
      const cursor = await (await bucket.get("release-reconciliation/cursor.json")).json();
      assert.equal(cursor.due.last, "release-state/a.json");
      assert.equal(cursor.retries[0].key, "release-state/a.json");

      if (unreadable) await assert.rejects(reconcileScheduledRelease(env, now), expectedError);
      else await reconcileScheduledRelease(env, now);
      if (unreadable) {
        await reconcileScheduledRelease(env, now);
        requests.length = 0;
        await reconcileScheduledRelease(env, now);
      }
      assert.ok(requests.some((path) => path.endsWith("/releases/901")));
      assert.ok(requests.some((path) => path.startsWith("/assets/")));
      if (!unreadable) await reconcileScheduledRelease(env, now);
      assert.deepEqual(bucket.entries.get("release-state/a.json").value, blocked);
      assert.equal((await (await bucket.get("release-state/b.json")).json()).state, "public");
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
}

test("scheduled release failures reject the invocation and release the scheduler lease", async () => {
  const bucket = new MemoryBucket();
  const failure = new Error("release inventory temporarily unavailable");
  bucket.list = async () => { throw failure; };
  const scheduled = gateway.scheduled({ cron: "* * * * *" }, { RELEASES: bucket });
  await assert.rejects(scheduled, (error) => error === failure);
  const lease = await (await bucket.get("release-reconciliation-lock/scheduler.json")).json();
  assert.equal(lease.expires_at, 0);
});

test("scheduled publication waits for the GitHub retry window", async () => {
  const key = "release-state/pilot.json";
  const now = new Date();
  const bucket = new MemoryBucket({ [key]: {
    id: "pilot", state: "sponsor-period", repository: "getpatched/packaging-libxml2", tag: "getpatched/1.2.3",
    source_commit: "b".repeat(40), sponsor_delay_hours: 168, release_checks_passed: true,
    source_release_id: 902, public_after: new Date(now.getTime() - 1000).toISOString(),
    required_assets: [{ name: "libxml2.deb", sha256: "a".repeat(64), r2_key: "staging/pilot" }],
  } });
  const originalFetch = globalThis.fetch;
  const env = { RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER };
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    return Response.json({}, { status: 429, headers: { "retry-after": "600" } });
  };
  try {
    await assert.rejects(reconcileScheduledRelease(env, now), /GitHub API returned 429/);
    const cursor = await (await bucket.get("release-reconciliation/cursor.json")).json();
    assert.equal(cursor.retries[0].key, key);
    assert.ok(cursor.retries[0].after >= now.getTime() + 600_000);
    await reconcileScheduledRelease(env, new Date(now.getTime() + 120_000));
    await reconcileScheduledRelease(env, new Date(now.getTime() + 240_000));
    assert.equal(calls, 1);
    assert.equal((await (await bucket.get(key)).json()).state, "sponsor-period");
  } finally { globalThis.fetch = originalFetch; }
});

test("scheduled scan bounds R2 reads for a large release history", async () => {
  const entries = {};
  for (let index = 0; index < 1200; index += 1) {
    entries[`release-state/${String(index).padStart(4, "0")}.json`] = {
      id: `release-${index}`, state: "prepared", sponsor_delay_hours: 168,
      release_checks_passed: false,
    };
  }
  const bucket = new MemoryBucket(entries);
  let reads = 0;
  const get = bucket.get.bind(bucket);
  bucket.get = async (key) => { reads += 1; return get(key); };
  await gateway.scheduled({ cron: "* * * * *" }, { RELEASES: bucket });
  assert.ok(reads <= 30, `scheduled scan performed ${reads} reads`);
  const cursor = await (await bucket.get("release-reconciliation/cursor.json")).json();
  assert.equal(cursor.due.cursor, "25");
});

test("scheduled sponsor publication resumes an incomplete batch ahead of a large backlog", async () => {
  const requiredAssets = [];
  const staged = [];
  for (let index = 0; index < 14; index += 1) {
    const bytes = Buffer.from(`package-${index}`);
    const digest = createHash("sha256").update(bytes).digest("hex");
    const name = `package-${String(index).padStart(2, "0")}.deb`;
    const r2_key = `staging/pilot/${digest}`;
    requiredAssets.push({ name, sha256: digest, r2_key });
    staged.push({ r2_key, bytes });
  }
  const publishedAt = "2026-01-01T00:00:00.000Z";
  const publicAfter = "2026-01-08T00:00:00.000Z";
  const record = {
    id: "pilot", state: "sponsor-period", repository: "getpatched/packaging-libxml2",
    tag: "getpatched/2.9.10-getpatched1", source_commit: "b".repeat(40),
    sponsor_delay_hours: 168, release_checks_passed: true, source_release_id: 902,
    sponsor_publication_complete: true, sponsor_published_at: publishedAt, public_after: publicAfter,
    required_assets: requiredAssets,
  };
  const bucket = new MemoryAssetBucket(record);
  for (const { r2_key, bytes } of staged) bucket.assets.set(r2_key, { bytes });
  for (let index = 0; index < 26; index += 1) {
    const id = `z${String(index).padStart(2, "0")}`;
    bucket.entries.set(`release-state/${id}.json`, { value: { ...record, id }, etag: id });
  }
  const remote = new Map();
  const originalFetch = globalThis.fetch;
  const originalError = console.error;
  const errors = [];
  console.error = (...args) => errors.push(args);
  let externalRequests = 0;
  globalThis.fetch = async (url, options = {}) => {
    const target = new URL(String(url));
    externalRequests += target.pathname.startsWith("/assets/") ? 2 : 1;
    if (externalRequests > 50) throw new Error("external subrequest budget exceeded");
    if (target.pathname.includes("/git/ref/tags/")) return Response.json({
      ref: `refs/tags/${record.tag}`, object: { type: "tag", sha: "d".repeat(40) },
    });
    if (target.pathname === "/graphql") return Response.json({ data: { repository: { object: {
      __typename: "Tag", oid: "d".repeat(40), name: record.tag,
      tagger: { email: "releases@getpatched.dev", user: { login: TEST_RELEASE_TAG_SIGNER } },
    } } } });
    if (target.pathname.includes("/git/tags/")) return Response.json({
      sha: "d".repeat(40), verification: { verified: true, reason: "valid" },
      tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: "b".repeat(40) },
    });
    if (target.pathname.includes("/compare/")) return Response.json({ merge_base_commit: { sha: "b".repeat(40) } });
    if (target.pathname.includes("/releases/tags/")) return Response.json({
      id: 901, tag_name: record.tag, draft: true, assets: [],
      upload_url: "https://uploads.github.com/repos/getpatched/packaging-libxml2/releases/901/assets{?name,label}",
    });
    if (target.hostname === "uploads.github.com") {
      const name = target.searchParams.get("name");
      remote.set(name, Buffer.from(await new Response(options.body).arrayBuffer()));
      return Response.json({ id: fakeAssetId(name), name, state: "uploaded", url: `https://api.github.com/assets/${name}` }, { status: 201 });
    }
    if (target.pathname.endsWith("/releases/901/assets")) {
      return Response.json([...remote.keys()].map((name) => ({ id: fakeAssetId(name), name, state: "uploaded", url: `https://api.github.com/assets/${name}` })));
    }
    if (target.pathname.startsWith("/assets/")) return new Response(remote.get(target.pathname.split("/").pop()));
    if (target.pathname.endsWith("/immutable-releases")) return Response.json({ enabled: true });
    if (target.pathname.endsWith("/releases/901") && options.method === "PATCH") return Response.json({ id: 901, immutable: true });
    throw new Error(`unexpected request: ${target}`);
  };
  try {
    const env = { RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER };
    const start = Date.parse(publicAfter);
    for (let index = 0; index < 40; index += 1) {
      externalRequests = 0;
      await reconcileScheduledRelease(env, new Date(start + index * 60_000));
      assert.ok(externalRequests <= 50);
      if (index === 0) assert.equal(remote.size, 4);
      if ((await (await bucket.get("release-state/pilot.json")).json()).state === "public") break;
    }
    const saved = await (await bucket.get("release-state/pilot.json")).json();
    assert.equal(saved.state, "public", JSON.stringify({remote: remote.size, errors, cursor: bucket.entries.get("release-reconciliation/cursor.json")}));
    assert.equal(saved.sponsor_published_at, publishedAt);
    assert.equal(saved.public_after, publicAfter);
    assert.equal(remote.size, 14);
    assert.deepEqual(errors, []);
  } finally {
    globalThis.fetch = originalFetch;
    console.error = originalError;
  }
});

test("only an unchanged stale empty starter asset is removed during draft recovery", async () => {
  const bytes = Buffer.from("verified package");
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const name = "package.deb";
  const key = `staging/pilot/${sha256}`;
  const record = { id: "pilot", repository: "getpatched/packaging-poppler", tag: "getpatched/1.2.3",
    required_assets: [{ name, sha256, r2_key: key }] };
  const bucket = new MemoryAssetBucket(record);
  bucket.assets.set(key, { bytes });
  const originalFetch = globalThis.fetch;
  const starter = { id: 33, name, state: "starter", size: 0, created_at: new Date(Date.now() - 17 * 60_000).toISOString() };
  let remote = starter;
  let changed = false;
  let deletions = 0;
  globalThis.fetch = async (url, options = {}) => {
    const target = new URL(String(url));
    if (target.pathname.includes("/releases/tags/")) return Response.json({
      id: 901, tag_name: record.tag, draft: true, assets: [],
      upload_url: "https://uploads.github.com/repos/getpatched/packaging-poppler/releases/901/assets{?name,label}",
    });
    if (target.hostname === "uploads.github.com") {
      remote = { id: 34, name, state: "uploaded", url: "https://api.github.com/assets/package.deb" };
      return Response.json(remote, { status: 201 });
    }
    if (target.pathname.endsWith("/releases/901/assets")) return Response.json(remote ? [remote] : []);
    if (target.pathname.endsWith("/releases/assets/33")) {
      if (options.method === "DELETE") { deletions += 1; remote = null; return new Response(null, { status: 204 }); }
      return Response.json(changed ? { ...starter, state: "uploaded" } : starter);
    }
    if (target.pathname === "/assets/package.deb") return new Response(bytes);
    if (target.pathname.endsWith("/immutable-releases")) return Response.json({ enabled: true });
    if (target.pathname.endsWith("/releases/901") && options.method === "PATCH") return Response.json({ id: 901, immutable: true });
    throw new Error(`unexpected request: ${target}`);
  };
  try {
    const env = { RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" };
    changed = true;
    await assert.rejects(publishAssets(env, record), /starter asset changed/);
    assert.equal(deletions, 0);
    changed = false;
    assert.equal((await publishAssets(env, record)).immutable, true);
    assert.equal(deletions, 1);
  } finally { globalThis.fetch = originalFetch; }
});

test("draft discovery repeats an empty search after an interrupted creation", async () => {
  const bucket = new MemoryBucket();
  const env = { RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" };
  const record = { id: "pilot", repository: "getpatched/packaging-poppler" };
  const originalFetch = globalThis.fetch;
  let created = false;
  globalThis.fetch = async (url) => {
    const target = new URL(String(url));
    if (target.pathname.endsWith("/releases/17")) return Response.json({ id: 17, draft: true, tag_name: "getpatched/example" });
    return Response.json(created ? [{ id: 17, draft: true, tag_name: "getpatched/example" }] : []);
  };
  try {
    assert.equal(await findDraftRelease(env, record, "getpatched/example", "binary"), null);
    created = true;
    assert.equal((await findDraftRelease(env, record, "getpatched/example", "binary")).id, 17);
  } finally { globalThis.fetch = originalFetch; }
});

test("scheduled recovery starts the sponsor window only after source and staged binary are complete", async () => {
  const bytes = Buffer.from("private-package");
  const digest = createHash("sha256").update(bytes).digest();
  const sha256 = digest.toString("hex");
  const record = {
    id: "pilot", state: "prepared", repository: "getpatched/packaging-libxml2", tag: "getpatched/1.2.3",
    source_commit: "b".repeat(40), sponsor_delay_hours: 168, release_checks_passed: true,
    source_release_id: 902, required_assets: [{ name: "libxml2.deb", sha256, r2_key: `staging/pilot/${sha256}` }],
  };
  const bucket = new MemoryAssetBucket(record);
  const started = new Date("2026-10-25T16:00:00.000Z");
  await assert.rejects(reconcileScheduledRelease({ RELEASES: bucket }, started), /private sponsor publication is incomplete/);
  assert.equal((await (await bucket.get("release-state/pilot.json")).json()).state, "prepared");
  bucket.assets.set(record.required_assets[0].r2_key, {
    size: bytes.length, checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
    customMetadata: { releaseId: "pilot", assetName: "libxml2.deb" },
  });
  await reconcileScheduledRelease({ RELEASES: bucket }, new Date(started.getTime() + 60_000));
  await reconcileScheduledRelease({ RELEASES: bucket }, new Date(started.getTime() + 120_000));
  const pending = await (await bucket.get("release-state/pilot.json")).json();
  assert.equal(pending.sponsor_clock_pending, true);
  installHealthyEarlySnapshot(bucket);
  const before = Date.now();
  for (let tick = 3; tick < 10; tick += 1) {
    await reconcileScheduledRelease({ RELEASES: bucket }, new Date(started.getTime() + tick * 60_000));
    if (!(await (await bucket.get("release-state/pilot.json")).json()).sponsor_clock_pending) break;
  }
  const after = Date.now();
  const saved = await (await bucket.get("release-state/pilot.json")).json();
  assert.equal(saved.state, "sponsor-period");
  assert.ok(Date.parse(saved.sponsor_published_at) >= before && Date.parse(saved.sponsor_published_at) <= after);
  assert.equal(Date.parse(saved.public_after) - Date.parse(saved.sponsor_published_at), 168 * 60 * 60 * 1000);
});

test("source publication resumes hash-verified batches with protected source tags", async () => {
  const count = 16;
  const sourceAssets = [];
  const staged = [];
  for (let index = 0; index < count; index += 1) {
    const bytes = Buffer.from(`source-${index}`);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    const name = `source-${String(index).padStart(2, "0")}.tar.xz`;
    const r2_key = `staging/pilot/source/${sha256}`;
    sourceAssets.push({ name, sha256, r2_key });
    staged.push({ r2_key, bytes });
  }
  const record = { id: "pilot", repository: "getpatched/packaging-poppler", tag: "getpatched/1.2.3",
    source_commit: "b".repeat(40), source_assets: sourceAssets };
  const bucket = new MemoryAssetBucket(record);
  for (const { r2_key, bytes } of staged) bucket.assets.set(r2_key, { bytes });
  const remote = new Map();
  const originalFetch = globalThis.fetch;
  let externalRequests = 0;
  globalThis.fetch = async (url, options = {}) => {
    const target = new URL(String(url));
    externalRequests += target.pathname.startsWith("/assets/") ? 2 : 1;
    if (externalRequests > 50) throw new Error("external subrequest budget exceeded");
    if (target.pathname.endsWith("/rulesets")) return Response.json([{ id: 17, name: "Protect GetPatched source release tags", enforcement: "active" }]);
    if (target.pathname.endsWith("/rulesets/17")) return Response.json({
      target: "tag", enforcement: "active", bypass_actors: [],
      conditions: { ref_name: { include: ["refs/tags/getpatched-source/*", "refs/tags/getpatched-source/**/*"], exclude: [] } },
      rules: [{ type: "update" }, { type: "deletion" }],
    });
    if (target.pathname.includes("/git/ref/tags/")) return Response.json({
      ref: "refs/tags/getpatched-source/1.2.3", object: { type: "commit", sha: record.source_commit },
    });
    if (target.pathname.includes("/releases/tags/")) return Response.json({
      id: 902, tag_name: "getpatched-source/1.2.3", draft: true, assets: [],
      upload_url: "https://uploads.github.com/repos/getpatched/packaging-poppler/releases/902/assets{?name,label}",
    });
    if (target.hostname === "uploads.github.com") {
      const name = target.searchParams.get("name");
      remote.set(name, Buffer.from(await new Response(options.body).arrayBuffer()));
      return Response.json({ id: fakeAssetId(name), name, state: "uploaded", url: `https://api.github.com/assets/${name}` }, { status: 201 });
    }
    if (target.pathname.endsWith("/releases/902/assets")) return Response.json([...remote.keys()].map((name) => ({
      id: fakeAssetId(name), name, state: "uploaded", url: `https://api.github.com/assets/${name}`,
    })));
    if (target.pathname.startsWith("/assets/")) return new Response(remote.get(target.pathname.split("/").pop()));
    if (target.pathname.endsWith("/immutable-releases")) return Response.json({ enabled: true });
    if (target.pathname.endsWith("/releases/902") && options.method === "PATCH") return Response.json({ id: 902, immutable: true });
    throw new Error(`unexpected request: ${target}`);
  };
  try {
    const env = { RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" };
    for (let index = 0; index < count / 4; index += 1) {
      externalRequests = 0;
      const result = await publishSourceAssets(env, record);
      assert.ok(externalRequests <= 50);
      if (index < count / 4 - 1) assert.equal(result, null);
      else assert.equal(result.immutable, true);
    }
    assert.equal(remote.size, count);
  } finally { globalThis.fetch = originalFetch; }
});

test("immutable release audits resume across batches and restart after completion", async () => {
  const count = 40;
  const bytesByName = new Map();
  const assets = [];
  for (let index = 0; index < count; index += 1) {
    const name = `package-${String(index).padStart(2, "0")}.deb`;
    const bytes = Buffer.from(name);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    bytesByName.set(name, bytes);
    assets.push({ name, sha256, r2_key: `staging/pilot/${sha256}` });
  }
  const record = {
    id: "pilot", state: "public", repository: "getpatched/packaging-poppler", tag: "getpatched/1.2.3",
    source_commit: "b".repeat(40), sponsor_delay_hours: 0, release_checks_passed: true,
    public_release_id: 901, required_assets: assets, verified_assets: assets,
  };
  const bucket = new MemoryBucket({ "release-state/pilot.json": record });
  const originalFetch = globalThis.fetch;
  let externalRequests = 0;
  let downloads = 0;
  globalThis.fetch = async (url) => {
    const target = new URL(String(url));
    externalRequests += target.pathname.startsWith("/assets/") ? 2 : 1;
    if (externalRequests > 50) throw new Error("external subrequest budget exceeded");
    if (target.pathname.includes("/git/ref/tags/")) return Response.json({
      ref: "refs/tags/getpatched/1.2.3", object: { type: "tag", sha: "d".repeat(40) },
    });
    if (target.pathname === "/graphql") return Response.json({ data: { repository: { object: {
      __typename: "Tag", oid: "d".repeat(40), name: "getpatched/1.2.3",
      tagger: { email: "releases@getpatched.dev", user: { login: TEST_RELEASE_TAG_SIGNER } },
    } } } });
    if (target.pathname.includes("/git/tags/")) return Response.json({
      sha: "d".repeat(40), verification: { verified: true, reason: "valid" },
      tagger: { email: "releases@getpatched.dev" }, object: { type: "commit", sha: "b".repeat(40) },
    });
    if (target.pathname.includes("/compare/")) return Response.json({ merge_base_commit: { sha: "b".repeat(40) } });
    if (target.pathname.endsWith("/releases/901")) return Response.json({ id: 901, tag_name: record.tag, draft: false, immutable: true });
    if (target.pathname.endsWith("/releases/901/assets")) return Response.json([...bytesByName.keys()].map((name) => ({
      id: fakeAssetId(name), name, state: "uploaded", url: `https://api.github.com/assets/${name}`,
    })));
    if (target.pathname.startsWith("/assets/")) { downloads += 1; return new Response(bytesByName.get(target.pathname.split("/").pop())); }
    throw new Error(`unexpected request: ${target}`);
  };
  try {
    const env = { RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only", GETPATCHED_RELEASE_TAG_SIGNER: TEST_RELEASE_TAG_SIGNER };
    for (let index = 0; index < count / 4; index += 1) {
      externalRequests = 0;
      const result = await publishOne(env, "release-state/pilot.json", new Date());
      if (index < count / 4 - 1) assert.equal(result, false);
      assert.ok(externalRequests <= 50);
    }
    assert.equal(downloads, count);
    externalRequests = 0;
    assert.equal(await publishOne(env, "release-state/pilot.json", new Date()), false);
    assert.equal(downloads, count + 4);
  } finally { globalThis.fetch = originalFetch; }
});

test("sponsor clock is recorded after availability and recovers interrupted clock finalization", async () => {
  const bytes = Buffer.from("private-package");
  const digest = createHash("sha256").update(bytes).digest();
  const sha256 = digest.toString("hex");
  const record = {
    id: "pilot", state: "prepared", repository: "getpatched/packaging-libxml2", tag: "getpatched/1.2.3",
    source_commit: "b".repeat(40), sponsor_delay_hours: 168, release_checks_passed: true,
    source_release_id: 902, required_assets: [{ name: "libxml2.deb", sha256, r2_key: `staging/pilot/${sha256}` }],
  };
  const bucket = new MemoryAssetBucket(record);
  bucket.assets.set(record.required_assets[0].r2_key, {
    size: bytes.length, checksums: { sha256: digest.buffer.slice(digest.byteOffset, digest.byteOffset + digest.byteLength) },
    customMetadata: { releaseId: "pilot", assetName: "libxml2.deb" },
  });
  const put = bucket.put.bind(bucket);
  let availableAt;
  let interrupt = true;
  bucket.put = async (key, body, options) => {
    const value = typeof body === "string" ? JSON.parse(body) : null;
    if (key === "release-state/pilot.json" && value?.sponsor_clock_pending === false && interrupt) throw new Error("interrupted");
    const result = await put(key, body, options);
    if (key === "release-state/pilot.json" && value?.sponsor_clock_pending === true) availableAt = Date.now();
    return result;
  };
  const env = { RELEASES: bucket, RELEASE_ADMIN_TOKEN: "admin-secret" };
  const request = () => new Request("https://worker.test/internal/releases/pilot/publish-sponsor", {
    method: "POST", headers: { authorization: "Bearer admin-secret" },
  });
  const first = await beginSponsorPublication(request(), env, "pilot");
  assert.equal(first.status, 200);
  installHealthyEarlySnapshot(bucket);
  const interrupted = await beginSponsorPublication(request(), env, "pilot");
  assert.equal(interrupted.status, 409);
  const pending = await (await bucket.get("release-state/pilot.json")).json();
  assert.equal(pending.sponsor_clock_pending, true);
  assert.equal(pending.public_after, "9999-12-31T23:59:59.999Z");
  interrupt = false;
  const recovered = await beginSponsorPublication(request(), env, "pilot");
  assert.equal(recovered.status, 201);
  const saved = await (await bucket.get("release-state/pilot.json")).json();
  assert.ok(Date.parse(saved.sponsor_published_at) >= availableAt);
  assert.equal(Date.parse(saved.public_after) - Date.parse(saved.sponsor_published_at), 168 * 60 * 60 * 1000);
});

test("draft discovery checkpoints long release history and resumes without creating duplicates", async () => {
  const bucket = new MemoryBucket();
  const env = { RELEASES: bucket, GITHUB_API: "https://api.github.com", GITHUB_TOKEN: "test-only" };
  const record = { id: "pilot", repository: "getpatched/packaging-poppler" };
  const originalFetch = globalThis.fetch;
  let requests = 0;
  globalThis.fetch = async (url) => {
    requests += 1;
    const target = new URL(String(url));
    if (target.pathname.endsWith("/releases/17")) return Response.json({ id: 17, draft: true, tag_name: "getpatched/example" });
    const page = Number(target.searchParams.get("page"));
    if (page <= 5) return Response.json(Array.from({ length: 100 }, (_, id) => ({ id: page * 1000 + id, draft: true, tag_name: "other" })));
    return Response.json([{ id: 17, draft: true, tag_name: "getpatched/example" }]);
  };
  try {
    assert.equal(await findDraftRelease(env, record, "getpatched/example", "binary"), undefined);
    assert.equal(requests, 5);
    assert.equal((await findDraftRelease(env, record, "getpatched/example", "binary")).id, 17);
    assert.equal(requests, 7);
    assert.equal((await findDraftRelease(env, record, "getpatched/example", "binary")).id, 17);
    assert.equal(requests, 8);
  } finally { globalThis.fetch = originalFetch; }
});

test("only the public directory workflow updates website data and cannot sign or stage", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const kid = "directory-1";
  const jwk = { ...publicKey.export({ format: "jwk" }), kid, use: "sig", alg: "RS256" };
  const old = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ keys: [jwk] });
  try {
    const env = {
      RELEASES: new MemoryBucket(),
      ASSETS: { fetch: async req => Response.json(JSON.parse(readFileSync(new URL("../../site" + new URL(req.url).pathname, import.meta.url)))) },
    };
    const claims = { workflow_ref: "getpatched/platform/.github/workflows/recipe-directory.yml@refs/heads/main",
      environment: "getpatched-index-build", event_name: "schedule" };
    const get = path => gateway.fetch(new Request("https://getpatched.dev/" + path), env);
    const assets = env.ASSETS.fetch;
    const original = readFileSync(new URL("../../packages.json", import.meta.url), "utf8");
    let policyBytes = original;
    env.ASSETS.fetch = req => req.url.endsWith("/packages.json") ? new Response(policyBytes) : assets(req);
    const policy = createHash("sha256").update(policyBytes).digest("hex");
    const rows = await (await get("recipes.json")).json();
    const catalogue = await (await get("catalogue.json")).json();
    const target = "ubuntu-focal-amd64";
    const xml = data => data.packages.find(pkg => pkg.source === "libxml2").targets[target];
    const config = JSON.parse(original);
    const checks = Object.entries(config.packages).flatMap(([source, pkg]) => Object.entries(pkg.targets)
      .filter(([id]) => config.targets[id].repository.enabled)
      .map(([id, t]) => ({ source, target: id, version: t.packageVersion, listed: true, inRelease: "a".repeat(64) })));
    const req = (overrides = {}, payload = { rows, checks }) => new Request("https://getpatched.dev/internal/recipe-directory", {
      method: "POST", body: JSON.stringify({ ...payload, policy }),
      headers: { authorization: "Bearer " + signedOidcToken(privateKey, { ...claims, ...overrides }, privateKey, kid) },
    });
    const post = (...args) => gateway.fetch(req(...args), env);
    assert.equal(await githubActionsIdentity(req(), env), null);
    for (const bad of [{ event_name: "pull_request" }, { environment: "getpatched-signing" },
      { ref: "refs/heads/dev" }, { repository_id: "1" }, { workflow_ref: "other" }]) {
      assert.equal((await post(bad)).status, 401);
    }
    assert.equal((await post({}, { rows: [], checks })).status, 400);
    const pending = checks.map(c => c.target === "debian-bookworm-amd64" ? { ...c, listed: null, inRelease: null } : c);
    const first = pending.find(c => c.listed === null);
    assert.ok(first);
    for (const bad of [pending.map(c => c === first ? { ...c, listed: false } : c),
      pending.map(c => c.target === target ? { ...c, listed: null, inRelease: null } : c)]) {
      assert.equal((await post({}, { rows, checks: bad })).status, 400);
    }
    const initial = { run_id: "40209999999" };
    assert.equal((await post(initial, { rows, checks: pending })).status, 200);
    const provisional = await (await get("catalogue.json")).json();
    assert.equal(xml(provisional).publicIndex.listed, true);
    assert.equal(provisional.packages.find(p => p.source === "tiff").targets[first.target].publicIndex, undefined);
    for (const kind of ["current", "history"]) {
      const pointer = "repository-" + kind + "/public/bookworm/amd64.json";
      env.RELEASES.entries.set(pointer, { value: { id: "exists" }, etag: "active" });
      assert.equal((await post({}, { rows, checks: pending })).status, 409);
      assert.equal((await get("recipes.json")).headers.get("x-getpatched-directory-run"), null);
      env.RELEASES.entries.delete(pointer);
    }
    assert.equal((await post()).status, 200);
    assert.equal((await post({ run_attempt: 2 }, { rows, checks: pending })).status, 409);
    assert.equal((await post()).status, 409);
    assert.equal((await post({ run_attempt: 2 }, { rows: rows.slice(1), checks })).status, 409);
    assert.deepEqual([...env.RELEASES.entries.keys()], ["website/recipe-directory-v1.json"]);
    assert.equal((await get("recipes.json")).headers.get("x-getpatched-directory-run"), "40210000000");
    for (const path of ["recipes.json", "catalogue.json"]) {
      const head = await gateway.fetch(new Request("https://getpatched.dev/" + path, { method: "HEAD" }), env);
      assert.deepEqual([...head.headers], [...(await get(path)).headers]);
      assert.equal(head.body, null);
    }
    const stored = env.RELEASES.entries.get("website/recipe-directory-v1.json").value;
    const key = "website/recipe-directory-v1.json";
    const originalEntry = env.RELEASES.entries.get(key);
    for (const bad of [{}, { ...stored, run: undefined }, { ...stored, attempt: 0 }, { ...stored, rows: undefined }]) {
      const broken = { value: bad, etag: "prior" };
      env.RELEASES.entries.set(key, broken);
      assert.equal((await post({ run_attempt: 2 })).status, 409);
      assert.equal(env.RELEASES.entries.get(key), broken);
      assert.equal(env.RELEASES.entries.get(key).etag, "prior");
    }
    env.RELEASES.entries.set(key, originalEntry);
    const saved = stored.checks;
    delete stored.checks;
    assert.equal((await get("recipes.json")).headers.get("x-getpatched-directory-run"), null);
    assert.deepEqual(await (await get("catalogue.json")).json(), catalogue);
    for (const incomplete of [saved.slice(1), [...saved, { ...saved[0], listed: false }],
      [{ ...saved[0], inRelease: "b".repeat(64) }, ...saved.slice(1)]]) {
      stored.checks = saved;
      assert.equal((await post({ run_attempt: 2 }, { rows, checks: incomplete })).status, 409);
      assert.equal(env.RELEASES.entries.get(key), originalEntry);
      stored.checks = incomplete;
      assert.deepEqual(await (await get("catalogue.json")).json(), catalogue);
    }
    stored.checks = saved;
    stored.rows = rows.slice(1);
    assert.equal((await get("recipes.json")).headers.get("x-getpatched-directory-run"), null);
    stored.rows = rows;
    const maintained = rows.find(row => row.branch === config.targets[row.target]?.sourceBranch && row.target);
    const reverted = rows.map(row => row === maintained ? { ...row, branch: "main" } : row);
    assert.equal((await post({ run_attempt: 2 }, { rows: reverted, checks })).status, 409);
    for (const bad of ["1-", "1:bad", "1invalid:bad", "bad/version"]) {
      const malformed = structuredClone(rows);
      Object.assign(malformed[0], { baseVersion: bad, version: bad + "+getpatched1" });
      assert.equal((await post({ run_attempt: 2 }, { rows: malformed, checks })).status, 400);
      stored.rows = malformed;
      assert.equal((await get("recipes.json")).headers.get("x-getpatched-directory-run"), null);
      assert.equal((await post({ run_attempt: 2 })).status, 409);
      stored.rows = rows;
    }
    const observed = xml(await (await get("catalogue.json")).json());
    assert.equal(observed.releaseStatus, xml(catalogue).releaseStatus);
    assert.equal(observed.publicIndex.listed, true);
    const baseline = rows.find(row => row.state === "baseline");
    for (const bad of [{ ...baseline, state: "retired" }, { ...baseline, baseVersion: { toString: "bad" } }]) {
      assert.equal((await post({ run_attempt: 2 }, { rows: [bad], checks })).status, 400);
      assert.deepEqual(await (await get("recipes.json")).json(), rows);
    }
    const bundled = env.ASSETS.fetch;
    assert.equal((await post({ run_attempt: 2 }, { rows: [...rows, { ...baseline, target: "unknown" }], checks })).status, 409);
    env.ASSETS.fetch = req => req.url.endsWith("/catalogue.json") ? Response.json({ targets: {} }) : bundled(req);
    assert.equal((await get("recipes.json")).headers.get("x-getpatched-directory-run"), null);
    env.ASSETS.fetch = async req => {
      if (req.url.endsWith("/packages.json")) throw new Error("policy unavailable");
      return bundled(req);
    };
    assert.deepEqual(await (await get("catalogue.json")).json(), catalogue);
    env.ASSETS.fetch = req => req.url.endsWith("/recipe-removals.json")
      ? Response.json([rows[0].source + "/" + rows[0].target]) : bundled(req);
    assert.equal((await post({ run_attempt: 2 }, { rows: rows.slice(1), checks })).status, 200);
    policyBytes = "changed";
    assert.deepEqual(xml(await (await get("catalogue.json")).json()), xml(catalogue));
    policyBytes = original;
    checks[0].version += "1";
    assert.equal((await post({ run_attempt: 3 })).status, 409);
    env.RELEASES.get = async () => { throw new Error("offline"); };
    assert.deepEqual(await (await get("recipes.json")).json(), rows);
  } finally { globalThis.fetch = old; }
});

test("dynamic catalogue keeps JSON errors and bodyless HEAD responses on asset failures", async () => {
  for (const [status, type, expected] of [[404, "text/html", 404], [200, "text/html", 404], [200, "application/json", 503]]) {
    for (const method of ["GET", "HEAD"]) {
      const env = { ASSETS: { fetch: async () => new Response("<html>", { status, headers: { "content-type": type } }) } };
      const response = await gateway.fetch(new Request("https://getpatched.dev/catalogue.json", { method }), env);
      assert.equal(response.status, expected);
      assert.match(response.headers.get("content-type"), /application\/json/);
      if (method === "HEAD") assert.equal(response.body, null);
      else assert.ok((await response.json()).error);
    }
  }
});

test("community evidence requires the exact active release and never returns private assets", async () => {
  const get = path => gateway.fetch(new Request("https://getpatched.dev/" + path), env);
  const proof = async () => (await (await get("api/community-evidence")).json()).releases;
  const policyFile = readFileSync(new URL("../../packages.json", import.meta.url));
  const policy = createHash("sha256").update(policyFile).digest("hex");
  const config = JSON.parse(policyFile);
  const rows = JSON.parse(readFileSync(new URL("../../site/recipes.json", import.meta.url)));
  const target = "ubuntu-focal-amd64";
  const version = config.packages.libxml2.targets[target].packageVersion;
  const commit = "b".repeat(40);
  const start = Date.now() - 60000;
  const until = new Date(start + 168 * 3600000).toISOString();
  const record = { id: "pilot", state: "sponsor-period", repository: "getpatched/packaging-libxml2",
    source_release_id: 321, source_release_tag: "getpatched-source/" + target + "/" + version,
    source_assets: [{name:"libxml2.dsc", sha256:"a".repeat(64), r2_key:"staging/private/source"}],
    target_id: target, tag: "getpatched/" + target + "/" + version, platform_policy_sha256: policy,
    verification: { run_id: 123, head_sha: "f".repeat(40), platform_policy_sha256: policy },
    release_checks_passed: true, source_commit: commit, sponsor_delay_hours: 168, sponsor_publication_complete: true,
    sponsor_published_at: new Date(start).toISOString(), public_after: until,
    required_assets: ["libxml2","libxml2-utils"].map(name => ({
      name: name+"_"+version+"_amd64.deb", r2_key:"staging/private", sha256:"a".repeat(64) })) };
  const bucket = new MemoryAssetBucket(record);
  const env = { RELEASES: bucket, ASSETS: { fetch: req => req.url.endsWith("/packages.json")
    ? new Response(policyFile) : new Response(readFileSync(new URL("../../site" + new URL(req.url).pathname, import.meta.url))) } };
  assert.equal((await get("packages")).headers.get("location"), "https://getpatched.dev/releases#catalogue");
  assert.equal((await get("packages?q=libgit2")).headers.get("location"), "https://getpatched.dev/releases?q=libgit2#catalogue");
  assert.equal((await get("api/public-releases")).status, 503);
  assert.equal((await get("api/community-evidence")).status, 503);
  const updated = new Date().toISOString();
  function directory(listed, hash = "a".repeat(64), sources = null, pendingDebian = false) {
    const checks = Object.entries(config.packages).flatMap(([source, pkg]) => Object.entries(pkg.targets)
      .filter(([id]) => config.targets[id].repository.enabled)
      .map(([id,t]) => pendingDebian && id.startsWith("debian-")
        ? {source, target:id, version:t.packageVersion, listed:null, inRelease:null}
        : {source, target:id, version:t.packageVersion, listed: listed && id === target && (!sources || sources.includes(source)), inRelease:hash}));
    const checksum = createHash("sha256").update(JSON.stringify([10,1,updated,rows,checks,policy])).digest("hex");
    bucket.entries.set("website/recipe-directory-v1.json", { value: { run:10, attempt:1, updated, rows, checks, policy, checksum } });
  }
  directory(false);
  assert.deepEqual(await proof(), []);
  const id = installHealthyEarlySnapshot(bucket);
  assert.deepEqual(await proof(), []);
  const complete = async () => (await (await get("api/community-evidence")).json()).sponsorComplete;
  assert.equal(await complete(), false);
  const earlyPointer = bucket.entries.get("repository-current/early.json").value;
  earlyPointer.inventory_pending = true;
  assert.equal(await complete(), false);
  delete earlyPointer.inventory_pending;
  bucket.assets.set("staging/private", { size: 23, checksums: {sha256:new Uint8Array(32).fill(0xbb).buffer} });
  assert.deepEqual(await proof(), []);
  bucket.assets.get("staging/private").checksums.sha256 = new Uint8Array(32).fill(0xaa).buffer;
  const result = await proof();
  assert.equal(result.length, 1);
  assert.equal(await complete(), true);
  const expected = { source:"libxml2", version, target, commit, run:123, checked:updated, binaries:["libxml2","libxml2-utils"],
    policySha256:policy, platformCommit:"f".repeat(40),
    advisoryPackages: Object.fromEntries(config.packages.libxml2.targets[target].targetCves.map(cve =>
      [cve, ["libxml2","libxml2-utils"]])) };
  assert.deepEqual(result[0], { ...expected, channel:"early", until });
  assert.deepEqual(await (await get("api/public-releases")).json(), { releases: [] });
  const kits = async () => (await (await get("api/media")).json()).items;
  assert.deepEqual(await kits(), []);
  assert.equal((await get("packages/libxml2/social/dark/x.png")).status, 404);
  for (const change of [{source_release_id:0}, {source_release_tag:"wrong"}, {source_assets:[]}, {tag:"getpatched/wrong"}, {sponsor_clock_pending:true}, {release_checks_passed:false},
    {public_after:new Date(start).toISOString()}, {verification:undefined}, {platform_policy_sha256:"c".repeat(64)}, {required_assets:record.required_assets.slice(1)}]) {
    bucket.entries.get("release-state/pilot.json").value = { ...record, ...change };
    assert.deepEqual(await proof(), []);
  }
  const pointer = "focal-20261025T120000-r1-public";
  const manifest = bucket.entries.get("repository-snapshots/early/" + id + ".json").value;
  bucket.entries.set("repository-current/public.json", { etag:"public", value:{ id:pointer } });
  bucket.entries.set("repository-snapshots/public/" + pointer + ".json", { value:{ ...manifest, id:pointer, channel:"public" } });
  const published = { ...record, state:"public", public_release_id:456, verified_assets:record.required_assets,
    sponsor_published_at:new Date(start - 169 * 3600000).toISOString(),
    public_after:new Date(start - 3600000).toISOString() };
  bucket.entries.get("release-state/pilot.json").value = published;
  directory(true);
  assert.deepEqual(await proof(), []);
  directory(true, manifest.files.find(f=>f.path.endsWith("/InRelease")).sha256);
  for (const change of [{public_release_id:0}, {verified_assets:undefined}, {verified_assets:[]},
    {verified_assets:record.required_assets.map(a => ({...a, sha256:"b".repeat(64)}))}, {public_after:until}]) {
    bucket.entries.get("release-state/pilot.json").value = { ...published, ...change };
    assert.deepEqual(await proof(), []);
  }
  bucket.entries.get("release-state/pilot.json").value = published;
  assert.deepEqual(await proof(), [{ ...expected, channel:"public" }]);
  // A listed build with no matching active release cannot silently lower the totals.
  assert.equal((await get("api/public-releases")).status, 503);
  const indexHash = manifest.files.find(f=>f.path.endsWith("/InRelease")).sha256;
  // The target's first public snapshot is active before the next directory refresh.
  directory(false, "b".repeat(64));
  assert.equal((await get("api/public-releases")).status, 503);
  directory(true, indexHash, ["libxml2"]);
  const publishedAt = new Date(start - 1000).toISOString();
  bucket.entries.get("release-state/pilot.json").value = { ...published, public_published_at: publishedAt };
  const expectedPublic = { releases: [{
    source: "libxml2", target, version, publishedAt, distribution: "Ubuntu", releaseVersion: "20.04",
    architecture: "amd64", cves: config.packages.libxml2.targets[target].targetCves,
  }] };
  assert.deepEqual(await (await get("api/public-releases")).json(), expectedPublic);
  directory(true, indexHash, ["libxml2"], true);
  assert.deepEqual(await (await get("api/public-releases")).json(), expectedPublic);
  // The snapshot is oldest first. Both builds share the same directory refresh time.
  const archive = config.packages.libarchive.targets[target];
  const assets = archive.binaryPackages.map(name => ({
    ...record.required_assets[0], name: name + "_" + archive.packageVersion + "_amd64.deb",
  }));
  const snapshot = bucket.entries.get("repository-snapshots/public/" + pointer + ".json").value;
  snapshot.release_ids = ["pilot", "archive"];
  bucket.entries.set("release-state/archive.json", { value: {
    ...published, id: "archive", repository: "getpatched/packaging-libarchive", sponsor_delay_hours: 0,
    tag: "getpatched/" + target + "/" + archive.packageVersion, public_published_at: new Date(start).toISOString(),
    source_release_tag: "getpatched-source/" + target + "/" + archive.packageVersion,
    required_assets: assets, verified_assets: assets, public_release_id: 457,
  } });
  directory(true, indexHash, ["libxml2", "libarchive"]);
  const feed = await (await get("api/public-releases")).json();
  assert.deepEqual(feed.releases.map(build => build.source), ["libarchive", "libxml2"]);
  // The multiversion index keeps older revisions even after the policy advances.
  const previous = "3.4.0-2ubuntu1.4+getpatched1";
  const previousAssets = assets.map(asset => ({ ...asset, name: asset.name.replace(archive.packageVersion, previous) }));
  bucket.entries.set("release-state/previous.json", { value: {
    ...bucket.entries.get("release-state/archive.json").value, id: "previous", public_release_id: 458,
    tag: "getpatched/" + target + "/" + previous, source_release_tag: "getpatched-source/" + target + "/" + previous,
    required_assets: previousAssets, verified_assets: previousAssets, public_published_at: new Date(start - 2000).toISOString(),
  } });
  snapshot.release_ids.push("previous");
  const revisions = (await (await get("api/public-releases")).json()).releases;
  assert.deepEqual(revisions.map(build => build.version), [archive.packageVersion, version, previous]);
  assert.equal(revisions[2].cves, null);
  snapshot.release_ids = ["previous"];
  assert.equal((await get("api/public-releases")).status, 503);
  directory(false, indexHash);
  assert.deepEqual((await (await get("api/public-releases")).json()).releases, [revisions[2]]);
  snapshot.release_ids = ["pilot"];
  directory(true, indexHash, ["libxml2"]);
  bucket.entries.get("release-state/pilot.json").value = published;
  assert.equal((await get("api/public-releases")).status, 503);
  directory(true, manifest.files.find(f=>f.path.endsWith("/InRelease")).sha256);
  assert.deepEqual(await kits(), []);
  const media = (await (await get("api/media?render=1")).json()).candidates;
  assert.ok(media.every(item => !item.captions));
  assert.equal(media.length, 5);
  assert.ok(media.every(item => item.builds[0].commit === commit && !item.themes.length));
  assert.ok(!JSON.stringify(media).includes("staging/private"));
  const cve = media.find(item => item.path === "/vulnerabilities/cve-2025-49794");
  const url = "https://getpatched.dev/internal/media/" + cve.key + "/dark";
  const send = auth => new Request(url, { method: "PUT", headers: { authorization: auth }, body: "{}" });
  assert.equal((await gateway.fetch(send("Bearer admin"), { ...env, RELEASE_ADMIN_TOKEN: "admin" })).status, 401);
  const old = globalThis.fetch;
  try {
    const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const kid = "art-only";
    globalThis.fetch = async () => Response.json({ keys: [{ ...publicKey.export({format:"jwk"}), kid, use:"sig" }] });
    const claims = { workflow_ref: "getpatched/platform/.github/workflows/social-media.yml@refs/heads/main",
      environment: "getpatched-index-build", event_name: "workflow_dispatch", aud: "getpatched-social-media" };
    const token = change => "Bearer " + signedOidcToken(privateKey, { ...claims, ...change }, privateKey, kid);
    const auth = token({});
    assert.equal(await githubActionsIdentity(send(auth), env), null);
    assert.equal(await githubActionsIdentity(send(auth), env, true), null);
    for (const change of [{aud:"getpatched-release-gateway"}, {environment:"getpatched-signing"}, {event_name:"pull_request"},
      {ref:"refs/heads/other"}, {workflow_ref:"getpatched/platform/.github/workflows/recipe-directory.yml@refs/heads/main"}])
      assert.equal((await gateway.fetch(send(token(change)), env)).status, 401);
    assert.equal((await gateway.fetch(send(auth), env)).status, 400);
    bucket.entries.get("release-state/pilot.json").value = { ...published, public_after: until };
    assert.equal((await gateway.fetch(send(auth), env)).status, 409);
    bucket.entries.get("release-state/pilot.json").value = published;
  } finally { globalThis.fetch = old; }
  for (const item of media) {
    const path = item.path.slice(1);
    if (item.scope !== "vulnerability") assert.equal((await get(path)).status, 404);
    const pending = await (await get(path)).text();
    assert.doesNotMatch(pending, /og:image/);
    if (item.scope === "vulnerability") assert.match(pending, /Published in the public signed APT repository/);
    const key = "website/media/v1/" + item.key + "/dark.zip";
    bucket.entries.set(key, {etag:"test"});
    bucket.assets.set(key, {etag:"test",size:5, bytes:Buffer.from("image"), customMetadata:{ranges:'{"x":{"offset":0,"length":5}}'}});
    const html = await (await get(path + "?theme=dark")).text();
    assert.match(html, /og:image.*social\/dark\/facebook.png/);
    if (item.scope === "vulnerability") {
      assert.match(html, /Published in the public signed APT repository/);
      assert.match(html, /platform\/actions\/runs\/123"/);
      assert.doesNotMatch(html, /Sponsor window started/);
      const light = await (await get(path + "?theme=light")).text();
      assert.match(light, /Published in the public signed APT repository/);
      assert.doesNotMatch(light, /og:image|Sponsor window started/);
    }
    if (item.scope === "package") assert.doesNotMatch(html, /href="\/packages\/libxml2\/patches/);
    assert.equal((await get(path + "/social/light/x.png")).status, 404);
    assert.equal((await get(path + "/social/other/x.png")).status, 404);
    assert.equal((await get(path + "/social/dark/other.png")).status, 404);
    assert.equal((await get(path + "/social/dark/kit.zip")).headers.get("content-type"), "application/zip");
    assert.equal(await (await get(path + "/social/dark/x.png")).text(), "image");
    for (const file of ["x.png", "kit.zip"]) {
      const mediaPath = path + "/social/dark/" + file;
      assert.equal((await get(mediaPath + "?v=" + item.key)).status, 200);
      assert.equal((await get(mediaPath + "?v=" + "0".repeat(64))).status, 404);
      assert.equal((await get(mediaPath + "?v=" + item.key + "&v=old")).status, 404);
    }
    const head = await gateway.fetch(new Request("https://getpatched.dev/" + path + "/social/dark/x.png", {method:"HEAD"}), env);
    assert.equal(head.status,200);
    assert.equal(head.body,null);
  }
  assert.equal((await kits()).length, media.length);
  assert.match(await (await get("packages/libxml2")).text(), /href="\/packages\/libxml2\/patches/);
  assert.equal((await get("vulnerabilities/CVE-2025-49794/social/dark/x.png")).status,200);
  assert.match(await (await get("patches/cve-2025-49794-49796?theme=dark")).text(),/twitter:image/);
  const legacy = { ...published, platform_policy_sha256:undefined,
    verification:{run_id:47762757510, head_sha:"16d2562cdd2dfdb56ed46100a8af1b5a4d960e67"} };
  bucket.entries.get("release-state/pilot.json").value = legacy;
  assert.deepEqual(await proof(), [{ ...expected, channel:"public", run:47762757510,
    platformCommit:legacy.verification.head_sha, policySha256:"3af2b25f972965fddfe2b0f91d2a6f925a314f9a36a6428a553a8cd6b11a0f5b" }]);
  for (const change of [{platform_policy_sha256:policy}, {verification:{...legacy.verification, head_sha:"e".repeat(40)}},
    {verification:{...legacy.verification,platform_policy_sha256:policy}},
    {platform_policy_sha256:policy,verification:{...legacy.verification,platform_policy_sha256:policy}}]) {
    bucket.entries.get("release-state/pilot.json").value = { ...legacy, ...change };
    assert.deepEqual(await proof(), []);
  }
  bucket.entries.get("release-state/pilot.json").value = published;
  bucket.entries.get("repository-current/public.json").value.inventory_pending = { state:"public" };
  assert.deepEqual(await proof(), []);
  const pendingPlan = await (await get("api/media?render=1")).json();
  assert.ok(pendingPlan.rejected.some(r => r.source === "libxml2" && r.target === target));
  assert.deepEqual(pendingPlan.candidates, []);
  assert.equal((await get("packages/libxml2/social/dark/kit.zip")).status, 404);
});
