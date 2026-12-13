import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const code = readFileSync(new URL("../site/community.js", import.meta.url), "utf8");
const sample = { number: 2, kind: "patch", package: "libgit2", target: "ubuntu-jammy-amd64",
  cve: "CVE-2026-53584", votes: 4, related: [1], status: "accepted" };

async function boot(requests, page="requests") {
  const elements = {};
  const create = tag => ({
    tag, value:"", children:[], dataset:{page}, setAttribute(){}, add(){},
    append(...children) { this.children.push(...children); this.childElementCount=this.children.length; },
    replaceChildren(...children) { this.children=children; },
    addEventListener(name,fn){ this[name]=fn; },
  });
  const el = key => elements[key] ??= create(key);
  const document = { querySelector:el, getElementById:el, createElement:create };
  const fetch = async (url,options) => {
    assert.equal(url,"https://getpatched.github.io/requests/requests.json");
    assert.equal(options.credentials,"omit");
    return {ok:!!requests,json:async()=>({requests, updated:new Date().toISOString()})};
  };
  await vm.runInNewContext(code,{document,fetch,AbortSignal,Option:class {},setTimeout(){}});
  return elements;
}

test("filters and links use structured fields and fixed GitHub destinations", async () => {
  const ui=await boot([sample,{...sample,number:3,votes:6,status:"requested",related:[]}]);
  const first = () => ui.results.children[0].children[0].children[0].href;
  assert.equal(first(),"https://github.com/getpatched/requests/issues/3");
  ui.stage.value="accepted";
  ui.stage.input();
  assert.equal(first(),"https://github.com/getpatched/requests/issues/2");
  assert.equal(ui.results.children[0].children[3].children[0].href,"https://github.com/getpatched/requests/issues/1");
  ui.query.value="ubuntu 22.04";
  ui.query.input();
  assert.equal(ui.results.children[0].tag,"article");
  ui.query.value="arm64";
  ui.query.input();
  assert.match(ui.results.children[0].textContent,/No requests match/);
});

test("roadmap hides proposals, completed work and expired sponsor windows", async () => {
  const checked = new Date().toISOString();
  const ui=await boot([sample,{...sample,status:"requested"},{...sample,status:"available",checked},
    {...sample,status:"sponsor early access",checked,until:"2000-01-01T00:00:00Z"}],"roadmap");
  assert.equal(ui.results.children.length,1);
  assert.equal(ui.results.children[0].dataset.status,"accepted");
  assert.equal(ui.freshness.hidden,false);
});

test("empty, malformed, stale and failed responses are distinct", async () => {
  assert.match((await boot([])).results.children[0].textContent,/No requests yet/);
  for(const rows of [null,[{...sample,number:"javascript:"}],[{...sample,package:"<b>bad"}]]) {
    assert.match((await boot(rows)).count.textContent,/unavailable/);
  }
  const old=await boot([{...sample,status:"available",checked:"2000-01-01T00:00:00Z"}]);
  assert.equal(old.results.children[0].dataset.status,"awaiting refresh");
});

test("version aliases do not cross distribution boundaries", async () => {
  const older=await boot([{...sample,target:"ubuntu-bionic-amd64"}]);
  assert.match(older.results.children[0].children[0].children[1].textContent,/^Ubuntu 18.04 \(bionic\) · amd64/);
  const ui=await boot([{...sample,target:"debian-jammy-amd64"}]);
  assert.match(ui.results.children[0].children[0].children[1].textContent,/^Debian jammy · amd64/);
});
