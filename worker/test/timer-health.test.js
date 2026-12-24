import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, verify } from "node:crypto";
import { installationToken } from "../../site-timer/auth.mjs";
import { githubClient, inspect, report } from "../../site-timer/health.mjs";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const env = { TIMER_KEY: privateKey.export({format:"der",type:"pkcs8"}).toString("base64"),
  TIMER_APP_ID: "12", TIMER_INSTALLATION_ID: "34", CF_TOKEN: "fixture", CF_ACCOUNT: "1".repeat(32) };
const now = Date.now();
const grant = () => Response.json({token:"short", permissions:{actions:"write"},
  expires_at: new Date(now + 3600000).toISOString()});

test("each invocation signs a fresh, scoped App exchange and rejects redirects", async () => {
  for (const time of [now, now + 60000]) {
    const token = await installationToken(env, time, async (url, opts) => {
      assert.equal(url, "https://api.github.com/app/installations/34/access_tokens");
      assert.equal(opts.redirect, "manual");
      const [header, claims, sig] = opts.headers.Authorization.slice(7).split(".");
      assert.ok(verify("sha256", Buffer.from(header+"."+claims), publicKey, Buffer.from(sig,"base64url")));
      const seconds = Math.floor(time / 1000);
      assert.deepEqual(JSON.parse(Buffer.from(claims,"base64url")), {iat:seconds-60,exp:seconds+480,iss:"12"});
      assert.deepEqual(JSON.parse(opts.body), {repository_ids:[1433070541], permissions:{actions:"write"}});
      return grant();
    });
    assert.equal(token, "short");
  }
  await assert.rejects(installationToken(env, now, async()=>Response.redirect("https://example.invalid")), /302/);
  await assert.rejects(installationToken(env, now, async()=>Response.json({token:"wrong"})), /Invalid/);
});

test("independent health probes detect stale runs, failed credentials and skipped verification", async () => {
  const runs = async path => path.endsWith("/jobs") ? {jobs:[{name:"verify", conclusion:"success"}]} :
    {workflow_runs:[{id:1, actor:{login:"getpatched-site-timer[bot]"}, conclusion:"success",
      created_at:new Date(now).toISOString()}]};
  const api = async url => url.startsWith("https://api.github.com/") ? grant() : Response.json({success:true});
  assert.deepEqual(await inspect(env,now,runs,api), []);
  assert.equal((await inspect(env,now,async path => ({workflow_runs:(await runs(path)).workflow_runs.map(r=>({...r, created_at:new Date(now-151*60000).toISOString()}))}),api)).length,2);
  assert.equal((await inspect(env,now,async path => path.endsWith("/jobs") ? {jobs:[]} : runs(path),api)).length,1);
  const errors = await inspect(env, now, async()=>({workflow_runs:[]}), async()=>{throw Error("secret")});
  assert.equal(errors.length,4);
  const history = list => async path => path.includes("site-timer.yml") ? {workflow_runs:list} : runs(path);
  assert.deepEqual(await inspect(env,now,history([]),api), []);
  assert.equal((await inspect(env,now,history([{conclusion:"failure"}]),api)).length,1);
  assert.ok(!JSON.stringify(errors).includes("secret"));
});

test("reports open once, ignore impostors, update and close on recovery", async () => {
  const rows = [], writes = [];
  const github = async (path, body, method) => {
    if (!method) return rows;
    writes.push([path,method,body.state]);
    if (method === "POST") {
      rows.push({...body,number:8,user:{login:"other"}}, {...body,number:9,user:{login:"github-actions[bot]"}});
    }
  };
  await report(github,[],1);
  await report(github,["App failed"],2);
  await report(github,["Still failing"],3);
  await report(github,[],4);
  assert.deepEqual(writes,[["/issues","POST",undefined],["/issues/9","PATCH","open"],["/issues/9","PATCH","closed"]]);
});

test("scheduled handler mints, requests a strict refresh, then reports contact", async t => {
  const {default:timer} = await import("../../site-timer/index.mjs");
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, opts) => {
    calls.push(url);
    assert.equal(opts.redirect, "manual");
    if (calls.length === 1) return grant();
    assert.equal(opts.headers.Authorization, "Bearer short");
    if (calls.length === 2) return Response.json({workflow_runs:[]});
    assert.equal(opts.method, "POST");
    const payload = JSON.parse(opts.body);
    assert.equal(payload.ref, "main");
    if (calls.length === 3) assert.equal(payload.inputs.refresh_only, true);
    return new Response(null,{status:204});
  });
  await timer.scheduled({},env);
  assert.equal(calls.length,4);
  assert.match(calls[2], /worker-deploy.yml\/dispatches$/);
  assert.match(calls[3], /site-health.yml\/dispatches$/);
});

test("GitHub reads survive a short outage, and writes are never repeated", async () => {
  const run = async (statuses, ...call) => {
    let requests = 0;
    const github = githubClient("token", async () => Response.json({ ok: true }, { status: statuses[requests++] }), async () => {});
    const result = await github(...call).then(() => "ok", error => error.message);
    return [result, requests];
  };
  assert.deepEqual(await run([503, 200], "/issues"), ["ok", 2]);
  assert.deepEqual(await run([503, 503, 503], "/issues"), ["Health API HTTP 503", 3]);
  assert.deepEqual(await run([403], "/issues"), ["Health API HTTP 403", 1]);
  assert.deepEqual(await run([503], "/issues", {}, "POST"), ["Health API HTTP 503", 1]);
  assert.deepEqual(await run([503], "/issues/9", {}, "PATCH"), ["Health API HTTP 503", 1]);
});
