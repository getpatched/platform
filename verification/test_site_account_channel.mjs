import assert from "node:assert/strict";
import test from "node:test";
import { bootAccountUi } from "./account_ui_harness.mjs";

test("legacy devices need replacement and do not count as active", async () => {
  const pending = [];
  let loaded = false;
  await bootAccountUi(async path => {
    if (path === "/api/me") return Response.json({ github_login: "alice", sponsorship: "eligible" });
    if (path.endsWith("/revoke")) return Response.json({ revoked: true });
    assert.equal(path, "/api/device-tokens");
    if (loaded) return new Promise(resolve => pending.push(resolve));
    loaded = true;
    return Response.json({ channel_terms_sha256: "b1ae5a6d5114850bc45070b3b0013e3703680979b2bc3dbdd996e8b10989f5a5", devices: [true, false].map(replacement_required => ({
      id: replacement_required ? "a".repeat(64) : "b".repeat(64), label: "machine", created_at: new Date().toISOString(), replacement_required,
      expires_at: new Date(Date.now() + 86400000).toISOString(),
    })) });
  }, doc => doc.querySelector("#device-list").children.length === 2, async doc => {
    assert.equal(doc.querySelector("#device-count").textContent, "1 active / 2 total");
    assert.equal(doc.querySelector("#device-form").hidden, false);
    assert.equal(doc.querySelector("#transition-terms").hidden, true);
    assert.equal(doc.querySelector("#legacy-terms").hidden, true);
    assert.equal(doc.querySelector("#channel-terms").hidden, false);
    const [old, current] = doc.querySelector("#device-list").children;
    assert.match(old.children[1].textContent, /REPLACE/);
    assert.equal(current.children[1].textContent, "ACTIVE");
    const calls = doc.querySelector("#device-list").children.map(row => row.children[2].listeners.get("click")());
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(pending.length, 2);
    pending[1](Response.json({ channel_terms_sha256: null, next_channel_terms_sha256:
      "b1ae5a6d5114850bc45070b3b0013e3703680979b2bc3dbdd996e8b10989f5a5", devices: [] }));
    await calls[1];
    doc.querySelector("#accept-early-license").checked = true;
    pending[0](Response.json({ channel_terms_sha256:
      "b1ae5a6d5114850bc45070b3b0013e3703680979b2bc3dbdd996e8b10989f5a5", devices: [] }));
    await calls[0];
    assert.equal(doc.querySelector("#legacy-terms").hidden, false);
    assert.equal(doc.querySelector("#transition-terms").hidden, false);
    assert.equal(doc.querySelector("#accept-transition").checked, false);
    assert.equal(doc.querySelector("#channel-terms").hidden, true);
  });

});
