import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import gateway from "../src/index.js";

const ORIGIN = "https://getpatched.dev";
const hash = (value) => createHash("sha256").update(value).digest("hex");
const future = () => new Date(Date.now() + 3_600_000).toISOString();

function environment({ failWrites = false } = {}) {
  const digest = hash("private-package");
  const records = {
    [`apt-sessions/${hash("session")}.json`]: { github_user_id: 17, github_login: "example", expires_at: future() },
    [`apt-device-tokens/${hash(`getpatched_${"a".repeat(64)}`)}.json`]: { github_user_id: 17, expires_at: future() },
    "sponsor-entitlements/current.json": {
      organization: "getpatched", authority: "github-sponsors-graphql-active-only",
      sponsors: [{ github_user_id: 17 }], reconciled_at: new Date().toISOString(), valid_until: future(),
    },
    "release-state/pilot.json": {
      id: "pilot", state: "sponsor-period", sponsor_delay_hours: 168, sponsor_publication_complete: true,
      public_after: future(), required_assets: [{ name: "libxml2.deb", sha256: digest, r2_key: `staging/pilot/${digest}` }],
    },
  };
  return {
    PUBLIC_ORIGIN: ORIGIN, GITHUB_OAUTH_CLIENT_ID: "client", GITHUB_OAUTH_CLIENT_SECRET: "test-only",
    SPONSOR_WEBHOOK_SECRET: "test-only",
    RELEASES: {
      get: async (key) => records[key] ? { etag: key, json: async () => structuredClone(records[key]) } : null,
      head: async () => ({ size: 15, checksums: { sha256: Uint8Array.from(Buffer.from(digest, "hex")).buffer } }),
      put: async () => {
        if (failWrites) throw new Error("internal storage detail");
        return { etag: "saved" };
      },
    },
  };
}

test("storage outages return retryable errors without internal details", async () => {
  const env = environment({ failWrites: true });
  const login = await gateway.fetch(new Request(`${ORIGIN}/auth/github`), env);
  assert.equal(login.status, 503);
  assert.doesNotMatch(await login.text(), /internal storage detail/);

  const body = JSON.stringify({ action: "created", sponsorship: { sponsor: { id: 42 } } });
  const webhook = await gateway.fetch(new Request(`${ORIGIN}/webhooks/github/sponsorship`, {
    method: "POST", body, headers: {
      "x-github-event": "sponsorship", "x-github-delivery": "12345678-1234-1234-1234-123456789abc",
      "x-hub-signature-256": `sha256=${createHmac("sha256", env.SPONSOR_WEBHOOK_SECRET).update(body).digest("hex")}`,
    },
  }), env);
  assert.equal(webhook.status, 503);
  assert.match((await webhook.json()).error, /retry delivery/);
});

test("JSON bodies that are not objects are client errors", async () => {
  for (const body of ["null", "1", "[]", "{}", "invalid"]) {
    const response = await gateway.fetch(new Request(`${ORIGIN}/api/device-tokens`, {
      method: "POST", body, headers: { cookie: "getpatched_session=session", origin: ORIGIN },
    }), environment());
    assert.equal(response.status, 400, body);
    assert.doesNotMatch(await response.text(), /Cannot read/, body);
  }
});

test("HEAD ignores Range and reports the complete early asset", async () => {
  for (const range of ["bytes=0-3", "bytes=999-"]) {
    const response = await gateway.fetch(new Request(`${ORIGIN}/early/releases/pilot/assets/libxml2.deb`, {
      method: "HEAD", headers: { range, authorization: `Basic ${btoa(`apt:getpatched_${"a".repeat(64)}`)}` },
    }), environment());
    assert.equal(response.status, 200, range);
    assert.equal(response.headers.get("content-length"), "15", range);
    assert.equal(response.headers.get("content-range"), null, range);
  }
});

test("unsupported methods on public pages list the allowed ones", async () => {
  for (const path of ["/api/media", "/packages/libxml2"]) {
    const response = await gateway.fetch(new Request(ORIGIN + path, { method: "POST", body: "{}" }), environment());
    assert.equal(response.status, 405, path);
    assert.equal(response.headers.get("allow"), "GET, HEAD", path);
    assert.equal(response.headers.get("cache-control"), "no-store", path);
  }
});
