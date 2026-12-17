import { installationToken } from "./auth.mjs";
const actions = "https://api.github.com/repos/getpatched/platform/actions";
const workflow = "/workflows/worker-deploy.yml";
const minute = 60_000;

export async function refresh(token, now, request = fetch) {
  if (!token) throw new Error("Missing installation grant");
  async function github(path, body) {
    const response = await request(actions + path, {
      method: body ? "POST" : "GET",
      headers: {
        Authorization: `Bearer ${token}`,
        "User-Agent": "getpatched-site-timer",
        "Content-Type": "application/json",
      },
      redirect: "manual", // Reject 3xx below without forwarding the Authorization header.
      signal: AbortSignal.timeout(10000),
      body: body && JSON.stringify(body),
    });
    if (!response.ok) throw new Error(`Site timer GitHub HTTP ${response.status}`);
    if (!body) return response.json();
  }

  const { workflow_runs: runs } = await github(workflow + "/runs?branch=main&per_page=30");
  for (const run of runs) {
    if (run.status !== "completed") return "active";
    const age = now - Date.parse(run.created_at);
    if (!Number.isFinite(age)) throw new Error("Invalid workflow timestamp");
    if (age < 10 * minute) return "cooldown";
    if (age >= 75 * minute || run.conclusion !== "success") continue;
    // A dispatch without production confirmation can finish with every job skipped.
    const { jobs } = await github(`/runs/${run.id}/jobs`);
    if (jobs.some(job => job.name === "verify" && job.conclusion === "success")) return "fresh";
  }
  await github(workflow + "/dispatches", {
    ref: "main",
    inputs: { confirm_production: true, refresh_only: true, allow_live_fallback: false },
  });
  return "dispatched";
}

export default {
  async scheduled(_event, env) {
    const now = Date.now();
    const token = await installationToken(env, now);
    const outcome = await refresh(token, now);
    console.log("Site timer", outcome);
    const heartbeat = await fetch(actions + "/workflows/site-health.yml/dispatches", {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(10000),
      headers: { Authorization: `Bearer ${token}`, "User-Agent": "getpatched-site-timer",
        "Content-Type": "application/json" },
      body: JSON.stringify({ ref: "main" }),
    });
    if (!heartbeat.ok) throw new Error(`Health dispatch HTTP ${heartbeat.status}`);
  },
};
