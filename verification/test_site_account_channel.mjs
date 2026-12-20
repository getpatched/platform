import assert from "node:assert/strict";
import test from "node:test";
import { bootAccountUi } from "./account_ui_harness.mjs";

test("legacy devices need replacement and do not count as active", async () => {
  const ui = await bootAccountUi(async path => {
    if (path === "/api/me") return Response.json({ github_login: "alice", sponsorship: "eligible" });
    assert.equal(path, "/api/device-tokens");
    return Response.json({ channel_terms_sha256: "b1ae5a6d5114850bc45070b3b0013e3703680979b2bc3dbdd996e8b10989f5a5", devices: [true, false].map(replacement_required => ({
      label: "machine", created_at: new Date().toISOString(), replacement_required,
      expires_at: new Date(Date.now() + 86400000).toISOString(),
    })) });
  }, doc => doc.querySelector("#device-list").children.length === 2);
  assert.equal(ui.querySelector("#device-count").textContent, "1 active / 2 total");
  assert.equal(ui.querySelector("#legacy-terms").hidden, true);
  assert.equal(ui.querySelector("#channel-terms").hidden, false);
  const [old, current] = ui.querySelector("#device-list").children;
  assert.match(old.children[1].textContent, /REPLACE/);
  assert.equal(current.children[1].textContent, "ACTIVE");
});
