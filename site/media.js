const byId = id => document.getElementById(id);
const query = new URLSearchParams(location.search);
const scope = byId("scope"), record = byId("record"), format = byId("format");
const radios = [...document.querySelectorAll('input[name="theme"]')];
const image = byId("image"), caption = byId("caption");
let items = [], current;

function draft() {
  const name = byId("network").value;
  caption.value = name === "alt" ? current.alt : current.captions[radios.find(r => r.checked).value][name];
  byId("copy-text").textContent = "Copy text";
}

function render() {
  current = items.find(item => item.path === record.value);
  for (const radio of radios) radio.disabled = !current.themes.includes(radio.value);
  if (!radios.some(r => r.checked && !r.disabled)) radios.find(r => !r.disabled).checked = true;
  const theme = radios.find(r => r.checked).value;
  const base = current.path + "/social/" + theme + "/";
  const filename = format.value + ".png";
  image.alt = current.alt;
  byId("feedback").textContent = "";
  byId("missing").hidden = true;
  image.hidden = false;
  image.src = base + filename + "?v=" + current.key;
  byId("png").href = image.src;
  const parts = current.path.split("/").slice(2);
  byId("png").download = [parts[0], ...parts.slice(2), theme, filename].join("-");
  byId("page").href = current.path + "?theme=" + theme;
  byId("kit").href = base + "kit.zip?v=" + current.key;
  byId("network").value = ({instagram:"instagram",square:"instagram",facebook:"linkedin"})[format.value] || "x";
  draft();
  history.replaceState(null, "", "?" + new URLSearchParams({record:current.path, theme, format:format.value}));
}

function populate(path) {
  const rows = items.filter(item => item.scope === scope.value);
  record.replaceChildren(...rows.map(item => {
    const source = item.scope === "vulnerability" ? item.name : item.path.slice("/packages/".length)
      .split("/").filter((_, index) => index !== 1).join(" / ");
    return new Option(source, item.path);
  }));
  if (rows.some(item => item.path === path)) record.value = path;
  render();
}

async function start() {
  const response = await fetch("/api/media");
  if (!response.ok) throw Error();
  items = (await response.json()).items.filter(item => item.themes.length);
  if (!items.length) {
    byId("status").textContent = "No public release kits are ready yet. Brand artwork is available above.";
    return;
  }
  for (const option of scope.options) option.disabled = !items.some(item => item.scope === option.value);
  const selected = items.find(item => item.path === query.get("record"));
  scope.value = selected?.scope || [...scope.options].find(o => !o.disabled).value;
  if (query.get("record") && !selected) byId("status").textContent = "That kit is unavailable. Showing another public record.";
  else byId("status").hidden = true;
  if ([...format.options].some(o => o.value === query.get("format"))) format.value = query.get("format");
  if (query.get("theme") === "dark") radios[1].checked = true;
  populate(selected?.path);
  byId("workspace").hidden = byId("drafts").hidden = false;
}

scope.onchange = () => populate();
record.onchange = format.onchange = render;
for (const radio of radios) radio.onchange = render;
byId("network").onchange = draft;
image.onerror = () => { image.hidden = true; byId("missing").hidden = false; };
byId("copy").onclick = async () => {
  const url = image.src;
  try {
    await navigator.clipboard.writeText(url);
    byId("feedback").textContent = "Image URL copied.";
  } catch { byId("feedback").textContent = url; }
};
byId("copy-text").onclick = async () => {
  try {
    await navigator.clipboard.writeText(caption.value);
    byId("copy-text").textContent = "Copied";
  } catch { caption.select(); }
};
start().catch(() => { byId("status").textContent = "Could not load the media library. Please retry in a few minutes."; });
