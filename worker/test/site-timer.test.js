import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { refresh } from "../../site-timer/index.mjs";

const now = Date.now();
const run = (minutes, status = "completed", conclusion = "success") => ({
  id: 123, created_at: new Date(now - minutes * 60000).toISOString(), status, conclusion,
});

async function check(history, verification = "success") {
  let sent = false;
  const result = await refresh("fixture", now, async (url, options) => {
    assert.equal(options.redirect, "manual");
    const base = "https://api.github.com/repos/getpatched/platform/actions";
    if (url === base + "/workflows/worker-deploy.yml/runs?branch=main&per_page=30")
      return Response.json({ workflow_runs: history });
    if (url === base + "/runs/123/jobs")
      return Response.json({ jobs: [{ name: "verify", conclusion: verification }] });
    assert.equal(url, base + "/workflows/worker-deploy.yml/dispatches");
    assert.equal(options.method, "POST");
    assert.deepEqual(JSON.parse(options.body), {
      ref: "main", inputs: { confirm_production: true, refresh_only: true, allow_live_fallback: false },
    });
    assert.equal(sent, false);
    sent = true;
    return new Response(null, { status: 204 });
  });
  assert.equal(sent, result === "dispatched");
  return result;
}

test("timer yields to native checks and avoids overlapping runs", async () => {
  assert.equal(await check([run(74)]), "fresh");
  assert.equal(await check([run(80, "queued")]), "active");
  assert.equal(await check([run(3, "completed", "failure")]), "cooldown");
  assert.equal(await check([run(20, "completed", "failure"), run(45)]), "fresh");
});

test("timer recovers overdue or skipped checks and stops on API errors", async () => {
  assert.equal(await check([run(75)]), "dispatched");
  assert.equal(await check([run(30)], "skipped"), "dispatched");
  await assert.rejects(refresh("", now), /Missing/);
  await assert.rejects(refresh("fixture", now, async () => new Response(null, {status: 403})), /403/);
});

test("directory events and timer dispatches use the strict snapshot path", async () => {
  const yaml = await readFile(new URL("../../.github/workflows/worker-deploy.yml", import.meta.url), "utf8");
  assert.match(yaml, /group: getpatched-worker-production-deploy\s+(?:#.*\s+)?queue: max/);
  assert.match(yaml, /workflows: \[Refresh public recipe directory\]\s+types: \[completed\]\s+branches: \[main\]/);
  assert.match(yaml, /workflow_run.conclusion == 'success' &&\s+github.event.workflow_run.head_repository.full_name == 'getpatched\/platform'/);
  assert.match(yaml, /id: snapshot\s+if: .*'schedule'.*'workflow_run'.*inputs.refresh_only == true/);
  assert.match(yaml, /!= 'schedule' && github.event_name != 'workflow_run' && inputs.refresh_only != true\) \|\| needs.verify.outputs.changed == 'true'/);
  assert.match(yaml, /= workflow_run .*REFRESH_ONLY.*= true .*then\s+node scripts\/static-site.mjs\s+elif/);
});

test("fallback checks once per hour, separately from the production site", async () => {
  const config = JSON.parse(await readFile(new URL("../../site-timer/wrangler.jsonc", import.meta.url), "utf8"));
  assert.deepEqual(config.triggers.crons, ["47 * * * *"]);
  assert.equal(config.name, "getpatched-site-timer");
  assert.equal(config.workers_dev, false);
  assert.equal(config.preview_urls, false);
  const yaml = await readFile(new URL("../../.github/workflows/site-timer.yml", import.meta.url), "utf8");
  assert.match(yaml, /on:\s+workflow_dispatch:\s+permissions:/);
  assert.match(yaml, /github.ref == 'refs\/heads\/main' && github.ref_protected/);
  assert.match(yaml, /workingDirectory: site-timer/);
  assert.match(yaml, /apiToken: \$\{\{ secrets\.SITE_TIMER_CLOUDFLARE_API_TOKEN \}\}/);
  assert.doesNotMatch(yaml, /secrets\.CLOUDFLARE_API_TOKEN/);
  assert.match(yaml, /command: deploy .*--secrets-file /);
  assert.doesNotMatch(yaml, /secrets: SITE_REFRESH_TOKEN/);
  assert.match(yaml, /if: always\(\).*steps.credential.outputs.path/);
  assert.match(yaml, /test -n "\$SITE_REFRESH_TOKEN"/);
});

test("GitHub redirects stop both history checks and dispatches", async () => {
  for (const method of ["GET", "POST"]) {
    const calls = [];
    await assert.rejects(refresh("fixture", now, async (_, options) => {
      calls.push(options.method);
      assert.equal(options.redirect, "manual");
      if (options.method === method) return Response.redirect("https://example.invalid/", 307);
      return Response.json({ workflow_runs: [] });
    }), /GitHub HTTP 307/);
    assert.deepEqual(calls, method === "GET" ? ["GET"] : ["GET", "POST"]);
  }
});
