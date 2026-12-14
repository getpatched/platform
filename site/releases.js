const list = document.querySelector(".release-list");
const status = list.querySelector("[data-feed-status]");
const recent = list.id === "recent";
const dateFormat = new Intl.DateTimeFormat("en-GB", {
  day: "numeric", month: "short", year: "numeric", timeZone: "UTC",
});

function showStats(builds) {
  const distributions = new Set(builds.map(build => build.distribution));
  const versions = new Set(builds.map(build => build.distribution + "/" + build.releaseVersion));
  document.querySelector("#builds").textContent = builds.length;
  document.querySelector("#cves").textContent = new Set(builds.flatMap(build => build.cves ?? [])).size;
  if (builds.some(build => build.cves === null)) {
    document.querySelector("#cve-label").textContent = "CVEs in current builds";
  }
  document.querySelector("#distros").textContent = versions.size;
  if (distributions.size === 1) document.querySelector("#scope").textContent = builds[0].distribution + " releases";
  document.querySelector(".stats").hidden = false;
}

function renderTable(builds) {
  const table = document.createElement("table");
  table.setAttribute("aria-label", "Public builds by publication time");
  const heading = table.createTHead().insertRow();
  const body = table.createTBody();
  const sameDay = recent && builds.every(build => build.publishedAt.slice(0, 10) === builds[0].publishedAt.slice(0, 10));
  if (sameDay) {
    document.querySelector("#release-date").textContent = dateFormat.format(new Date(builds[0].publishedAt)) + " · UTC";
  }
  const labels = [sameDay ? "Time" : "Published", "Package", "Distribution", "Arch", "Fixes", "Release"];
  for (const label of labels) {
    const th = document.createElement("th");
    th.scope = "col";
    th.textContent = label;
    heading.append(th);
  }
  for (const build of builds) {
    const { source, target, version, architecture, distribution, releaseVersion, publishedAt, cves } = build;
    const row = body.insertRow();
    const time = document.createElement("time");
    time.dateTime = publishedAt;
    const clock = publishedAt.slice(11, 16);
    time.textContent = sameDay ? clock : dateFormat.format(new Date(publishedAt)) + " " + clock + " UTC";
    row.insertCell().append(time);
    const name = document.createElement("th");
    name.scope = "row";
    name.textContent = source;
    if (!recent || cves === null) {
      const code = document.createElement("code");
      code.textContent = version;
      name.append(code);
    }
    row.append(name);
    const distro = distribution + " " + releaseVersion;
    row.insertCell().textContent = distro;
    row.insertCell().textContent = architecture;
    row.insertCell().textContent = cves === null ? "See release" : cves.length + (cves.length === 1 ? " CVE" : " CVEs");
    const link = document.createElement("a");
    link.href = "https://github.com/getpatched/packaging-" + encodeURIComponent(source) +
      "/releases/tag/getpatched/" + encodeURIComponent(target) + "/" + encodeURIComponent(version);
    link.textContent = "Details ↗";
    link.setAttribute("aria-label", "Details for " + source + " " + version + " on " + distro + " " + architecture);
    row.insertCell().append(link);
  }
  list.querySelector("[data-release-table]").replaceChildren(table);
}

async function loadReleases() {
  try {
    const response = await fetch("/api/public-releases");
    if (!response.ok) throw Error("No public inventory");
    const { releases } = await response.json();
    if (!Array.isArray(releases)) throw Error("Invalid inventory");
    if (releases.length) {
      renderTable(recent ? releases.slice(0, 3) : releases);
      status.hidden = true;
    } else {
      status.textContent = "No public builds are listed yet.";
    }
    if (recent) showStats(releases);
  } catch {
    status.textContent = "Public release data is temporarily unavailable. The package catalogue is still available.";
  }
}

loadReleases();
