import assert from "node:assert/strict";
import test from "node:test";
import { bootAccountUi } from "./account_ui_harness.mjs";

test("unknown terms hide creation without blocking device management", async () => {
  const ui = await bootAccountUi(async path => path === "/api/me"
    ? Response.json({ github_login: "alice", sponsorship: "eligible" })
    : Response.json({ channel_terms_sha256: "unknown", devices: [] }),
    doc => !doc.querySelector("#device-error").hidden);
  assert.equal(ui.querySelector("#device-form").hidden, true);
  assert.match(ui.querySelector("#device-error").textContent, /verify/);
  assert.equal(ui.querySelector("#signed-in").hidden, false);
});
