const issueRoot = "https://github.com/getpatched/requests/issues/";
const stages = ["requested", "investigating", "accepted", "in progress", "testing", "sponsor early access", "available", "declined", "superseded", "closed"];
const roadmap = document.querySelector(".community").dataset.page === "roadmap";
const planned = ["accepted", "in progress", "testing", "sponsor early access"];
const kinds = { package: "New package", patch: "Security patch", target: "OS or architecture" };
const el = id => document.getElementById(id);
const label = value => value[0].toUpperCase() + value.slice(1);
const time = value => new Date(value).toISOString().slice(0,16).replace("T", " ") + " UTC";
const day = 86400000;
const releases = {
  ubuntu: { xenial: "16.04", bionic: "18.04", focal: "20.04", jammy: "22.04", noble: "24.04", resolute: "26.04" },
  debian: { stretch: "9", buster: "10", bullseye: "11", bookworm: "12", trixie: "13" },
};
function targetName(target) {
  const [distro, release, arch] = target.split("-");
  const version = Object.hasOwn(releases[distro], release) ? releases[distro][release] + " (" + release + ")" : release;
  return label(distro) + " " + version + " · " + arch;
}
let items = [];
let updated;

function node(tag, text, href) {
  const element = document.createElement(tag);
  element.textContent = text;
  if (href) element.href = href;
  return element;
}

function status(item, now) {
  const age = now - Date.parse(item.checked);
  if (["available", "sponsor early access"].includes(item.status) && (!(age >= 0 && age < day) ||
      (item.status === "sponsor early access" && !(Date.parse(item.until) > now)))) return "awaiting refresh";
  return item.status;
}

function requestRow(item) {
  const issue = issueRoot + item.number;
  const row = node("article", "");
  row.className = "queue-row";
  row.dataset.status = item.status;
  const title = node("h2", "");
  title.append(node("a", item.package + " #" + item.number, issue));
  title.append(node("small", [targetName(item.target), item.cve].filter(Boolean).join(" · ")));
  const state = node("div", "");
  state.append(node("strong", label(item.status)), node("small", kinds[item.kind]));
  if (item.status === "available") state.append(node("small", "APT checked " + time(item.checked)));
  if (item.status === "sponsor early access") state.append(node("small", "Public eligibility " + time(item.until)));
  const vote = node("a", item.votes + (item.votes === 1 ? " vote" : " votes") + " · Vote ↗", issue);
  vote.className = "vote";
  row.append(title, state, vote);
  const links = node("nav", "");
  links.className = "queue-links";
  links.setAttribute("aria-label", "Related links for issue " + item.number);
  for (const related of item.related) links.append(node("a", "Similar #" + related, issueRoot + related));
  if (item.source) {
    const repo = "https://github.com/getpatched/packaging-" + encodeURIComponent(item.source);
    links.append(node("span", item.version), node("a", "Recipe ↗", repo + "/tree/" + item.commit),
      node("a", "Patches ↗", repo + "/tree/" + item.commit + "/patches"),
      node("a", "Verification ↗", "https://github.com/getpatched/platform/actions/runs/" + item.run));
    if (item.status === "available") links.append(node("a", "Release ↗", repo + "/releases/tag/getpatched/" + item.target + "/" + encodeURIComponent(item.version)));
    if (item.status === "sponsor early access") links.append(node("a", "Sponsor access", "/account"));
  }
  if (links.childElementCount) row.append(links);
  return row;
}

function render() {
  const now = Date.now();
  const query = el("query").value.trim().toLowerCase();
  const current = items.map(item => ({ ...item, status: status(item, now) }))
    .filter(item => !roadmap || planned.includes(item.status));
  const results = current.filter(item => (!el("stage").value || el("stage").value === item.status) &&
    [item.package, item.target, targetName(item.target), item.cve, item.source, "#" + item.number].join(" ").toLowerCase().includes(query));
  results.sort((a,b) => (el("order").value === "votes" && b.votes - a.votes) || b.number - a.number);
  el("count").textContent = results.length + (results.length === 1 ? " request" : " requests") + " · Updated " + time(updated);
  el("freshness").hidden = now - Date.parse(updated) < day && !items.some(i => status(i,now) === "awaiting refresh");
  el("freshness").textContent = "Some observations are out of date. Check GitHub for the latest progress.";
  const empty = current.length ? "No requests match these filters." : roadmap ?
    "No accepted requests are on the roadmap yet." : "No requests yet. Choose a request form above to open the first one.";
  el("results").replaceChildren(...(results.length ? results.map(requestRow) : [node("p", empty)]));
}

async function start() {
  const response = await fetch("https://getpatched.github.io/requests/requests.json",
    { credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error("Missing feed");
  const feed = await response.json();
  if (!Number.isFinite(Date.parse(feed.updated)) || !Array.isArray(feed.requests)) throw new Error("Invalid feed");
  updated = feed.updated;
  items = feed.requests;
  const id = n => Number.isSafeInteger(n) && n > 0;
  for (const item of items) {
    if (!id(item.number) || !item.related.every(id) || !stages.includes(item.status) ||
        !Object.hasOwn(kinds,item.kind) || !/^[a-z0-9][a-z0-9.+-]+$/.test(item.package) ||
        !/^(ubuntu|debian)-[a-z0-9.]+-[a-z0-9]+$/.test(item.target) ||
        (item.source && (!/^[a-z0-9][a-z0-9.+-]+$/.test(item.source) || !/^[a-f0-9]{40}$/.test(item.commit) ||
          !id(item.run) || !/^[0-9][a-zA-Z0-9.+:~-]*\+getpatched[1-9][0-9]*$/.test(item.version)))) throw new Error("Invalid request");
  }
  for (const stage of roadmap ? planned : [...stages, "awaiting refresh"]) el("stage").add(new Option(label(stage), stage));
  for (const name of ["query", "stage", "order"]) el(name).addEventListener("input", render);
  render();
  // Only rebuild the list when an observation expires, preserving keyboard focus otherwise.
  const deadlines = [Date.parse(updated) + day, ...items.flatMap(i => [Date.parse(i.checked) + day, Date.parse(i.until)])]
    .filter(t => t > Date.now()).sort((a,b) => a-b);
  function nextExpiry() {
    while (deadlines.length && deadlines[0] <= Date.now()) deadlines.shift();
    if (deadlines.length) setTimeout(() => { render(); nextExpiry(); }, Math.min(day, deadlines[0] - Date.now() + 50));
  }
  nextExpiry();
}

start().catch(() => {
  el("count").textContent = "Request list unavailable.";
  for (const name of ["query", "stage", "order"]) el(name).disabled = true;
  el("results").replaceChildren(node("p", "Use the GitHub issues link above to browse requests and vote."));
});
