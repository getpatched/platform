import assert from "node:assert/strict";
import test from "node:test";
import { bootAccountUi } from "./account_ui_harness.mjs";

test("device-list failure does not erase an authenticated account state", async () => {
  const authenticatedWithDeviceError = await bootAccountUi(async (path) => {
    if (path === "/api/me") {
      return Response.json({ github_login: "alice", sponsorship: "eligible" });
    }
    return Response.json({ error: "device service unavailable" }, { status: 503 });
  }, (document) => !document.querySelector("#device-error").hidden);
  assert.equal(authenticatedWithDeviceError.querySelector("#signed-in").hidden, false);
  assert.equal(authenticatedWithDeviceError.querySelector("#signed-out").hidden, true);
  assert.equal(authenticatedWithDeviceError.querySelector("#device-error").hidden, false);
  assert.equal(authenticatedWithDeviceError.querySelector("#github-login").textContent, "@alice");
});

const device = { id: "one", label: "builder", created_at: "2026-12-01T00:00:00Z", expires_at: "2999-01-01T00:00:00Z", revoked_at: null };

// Account server whose device list can stop working after the first load.
function accountServer({ listStatus = 200, postStatus = 200, sponsorship = "eligible" } = {}) {
  let lists = 0;
  return async (path, options = {}) => {
    if (path === "/api/me") return Response.json({ github_login: "alice", sponsorship });
    if (options.method === "POST") return Response.json(postStatus === 200 ? { token: "secret" } : { error: "sign-in required" }, { status: postStatus });
    lists += 1;
    if (lists > 1 && listStatus !== 200) return Response.json({ error: "device service unavailable" }, { status: listStatus });
    return Response.json({ devices: [device] });
  };
}
const listed = (document) => document.querySelector("#device-list").children.length > 0;
const revoke = (document) => document.querySelector("#device-list").children[0].children[2].emit("click");
const create = (document) => document.querySelector("#device-form").emit("submit");

test("a completed revocation is reported even when the list cannot refresh", async () => {
  let focused;
  const page = await bootAccountUi(accountServer({ listStatus: 503 }), listed, {
    act: async (document) => { await revoke(document); focused = document.activeElement; },
  });
  assert.equal(page.querySelector("#account-message").textContent, "Credential for builder was revoked.");
  const row = page.querySelector("#device-list").children[0];
  assert.match(row.children[1].textContent, /^REVOKED/);
  assert.equal(row.children.length, 2);
  assert.match(page.querySelector("#device-error").textContent, /could not be refreshed/);
  assert.equal(focused, page.querySelector("#devices-title"));
});

test("a created credential keeps its store-it-now message when the list cannot refresh", async () => {
  let focused;
  const page = await bootAccountUi(accountServer({ listStatus: 503 }), listed, {
    act: async (document) => { await create(document); focused = document.activeElement; },
  });
  assert.match(page.querySelector("#account-message").textContent, /Copy and store it now/);
  assert.equal(page.querySelector("#one-time-token").hidden, false);
  assert.equal(focused, page.querySelector("#one-time-token"));
});

test("a session that ends after creation never hides the new credential", async () => {
  const page = await bootAccountUi(accountServer({ listStatus: 401 }), listed, { act: create });
  assert.equal(page.querySelector("#one-time-token").hidden, false);
  assert.match(page.querySelector("#auth-line").textContent, /password secret$/);
  assert.equal(page.querySelector("#signed-in").hidden, false);
  assert.match(page.querySelector("#device-error").textContent, /Store the new credential above/);
});

test("an expired session returns to the sign-in panel", async () => {
  for (const act of [create, revoke]) {
    const page = await bootAccountUi(accountServer({ postStatus: 401 }), listed, { act });
    assert.equal(page.querySelector("#signed-in").hidden, true);
    assert.equal(page.querySelector("#signed-out").hidden, false);
    assert.match(page.querySelector("#account-message").textContent, /session has ended/);
  }
});

test("eligibility is shown before the device list responds", async () => {
  const server = accountServer({ sponsorship: "not-eligible" });
  const page = await bootAccountUi((path, options) => path === "/api/me" ? server(path, options) : new Promise(() => {}),
    (document) => !document.querySelector("#not-eligible-panel").hidden);
  assert.equal(page.querySelector("#device-form").hidden, true);
  assert.match(page.querySelector("#sponsor-status").textContent, /No active GitHub Sponsors/);
});

test("a failed first load does not leave the count loading", async () => {
  const page = await bootAccountUi(async (path) => path === "/api/me"
    ? Response.json({ github_login: "alice", sponsorship: "eligible" }) : Response.json({}, { status: 503 }),
  (document) => !document.querySelector("#device-error").hidden);
  assert.equal(page.querySelector("#device-count").textContent, "Unavailable");
});

test("a returned sign-in problem is explained next to the sign-in link", async () => {
  for (const [reason, text] of [["cancelled", /was cancelled/], ["expired", /expired or was already used/], ["<b>", /You are signed out/]]) {
    const page = await bootAccountUi(async () => Response.json({ error: "sign-in required" }, { status: 401 }),
      (document) => !document.querySelector("#signed-out").hidden, { search: `?signin=${encodeURIComponent(reason)}` });
    assert.match(page.querySelector("#account-message").textContent, text);
  }
});
