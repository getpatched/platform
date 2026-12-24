import { installationToken } from "./auth.mjs";
import { pathToFileURL } from "node:url";

const repo = "https://api.github.com/repos/getpatched/platform";
const marker = "<!-- getpatched-site-timer-health -->";
const title = "Site refresh timer needs attention";
const minute = 60_000;

export async function inspect(env, now, github, request = fetch) {
  const failures = [];
  async function check(message, probe) {
    try {
      if (await probe()) return;
    } catch { /* Never publish credentials, response bodies or raw exceptions. */ }
    failures.push(message);
  }
  await check("GitHub App authentication failed", () => installationToken(env, now, request));
  await check("Cloudflare timer credential or Worker unavailable", async () => {
    if (!/^[a-f0-9]{32}$/.test(env.CF_ACCOUNT) || !env.CF_TOKEN) return false;
    const url = `https://api.cloudflare.com/client/v4/accounts/${env.CF_ACCOUNT}/workers/scripts/getpatched-site-timer/versions`;
    const res = await request(url, { headers: { Authorization: `Bearer ${env.CF_TOKEN}` },
      redirect: "manual", signal: AbortSignal.timeout(10000) });
    return res.ok && (await res.json()).success === true;
  });
  const runs = async (file, query = "") => (await github(
    `/actions/workflows/${file}.yml/runs?branch=main&per_page=100${query}`)).workflow_runs;
  const recent = (run, minutes) => now - Date.parse(run.created_at) <= minutes * minute;
  await check("No successful timer contact in 90 minutes", async () =>
    (await runs("site-health", "&event=workflow_dispatch")).some(run =>
      run.actor?.login === "getpatched-site-timer[bot]" && recent(run, 90)));
  await check("No verified site refresh in 150 minutes", async () => {
    for (const run of await runs("worker-deploy")) {
      if (!recent(run, 150) || run.conclusion !== "success") continue;
      const { jobs } = await github(`/actions/runs/${run.id}/jobs`);
      if (jobs.some(job => job.name === "verify" && job.conclusion === "success")) return true;
    }
    return false;
  });
  await check("Timer deployment failed or history query unavailable", async () => {
    const history = await runs("site-timer", "&status=completed");
    const latest = history.find(run => run.conclusion !== "skipped");
    // Manual deployments may outlive Actions retention. Rely on current probes then.
    return !latest || latest.conclusion === "success";
  });
  return failures;
}

export async function report(github, failures, runId) {
  let issue;
  for (let page = 1; !issue; page++) {
    const rows = await github(`/issues?state=open&per_page=100&page=${page}`);
    issue = rows.find(row => !row.pull_request && row.user?.login === "github-actions[bot]" &&
      row.title === title && row.body?.startsWith(marker));
    if (rows.length < 100) break;
  }
  if (!failures.length && !issue) return;
  const body = [marker, ...failures.map(message => "- " + message),
    failures.length ? "Check the site timer runbook before changing credentials." : "All site timer checks recovered.",
    `[Health check](https://github.com/getpatched/platform/actions/runs/${runId})`,
    "[Runbook](https://github.com/getpatched/platform/blob/main/docs/operations-runbook.md#static-site-refresh)"].join("\n\n");
  if (issue) await github("/issues/" + issue.number, {body, state: failures.length ? "open" : "closed"}, "PATCH");
  else await github("/issues", {title, body}, "POST");
}

export function githubClient(token, request = fetch, wait = ms => new Promise(done => setTimeout(done, ms))) {
  return async (path, body, method = "GET") => {
    // Only reads repeat. A repeated write could open a second issue.
    for (let attempt = 1; ; attempt++) {
      const res = await request(repo + path, { method, redirect: "manual", signal: AbortSignal.timeout(15000),
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: body && JSON.stringify(body) });
      if (res.ok) return res.json();
      if (method !== "GET" || res.status < 500 || attempt === 3) throw new Error(`Health API HTTP ${res.status}`);
      await wait(attempt * 2000);
    }
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const github = githubClient(process.env.GH_TOKEN);
  const failures = await inspect(process.env, Date.now(), github);
  console.log(failures.length ? failures : "All timer checks passed");
  await report(github, failures, process.env.GITHUB_RUN_ID);
  if (failures.length) process.exitCode = 1;
}
