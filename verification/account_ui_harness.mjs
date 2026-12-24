import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

class Element {
  constructor() {
    this.hidden = false;
    this.dataset = {};
    this.listeners = new Map();
    this.children = [];
    this.textContent = "";
    this.value = "";
  }

  addEventListener(type, listener) { this.listeners.set(type, listener); }
  setAttribute() {}
  focus() { globalThis.document.activeElement = this; }
  emit(type) { return this.listeners.get(type)({ preventDefault() {}, currentTarget: this }); }
  replaceChildren(...children) { this.children = children; }
  append(...children) { this.children.push(...children); }
}

function makeDocument() {
  const elements = new Map();
  for (const selector of [
    "#signed-out", "#signed-in", "#eligible-panel", "#not-eligible-panel",
    "#device-error", "#one-time-token",
  ]) {
    const element = new Element();
    element.hidden = true;
    elements.set(selector, element);
  }
  elements.set("#account-message", Object.assign(new Element(), { textContent: "Checking your sign-in…" }));
  elements.set("#device-count", Object.assign(new Element(), { textContent: "Loading…" }));
  return {
    activeElement: null,
    createElement: () => new Element(),
    querySelector(selector) {
      if (!elements.has(selector)) elements.set(selector, new Element());
      return elements.get(selector);
    },
  };
}

let boots = 0;

export async function bootAccountUi(fetchImpl, isSettled, { act, search = "" } = {}) {
  const document = makeDocument();
  const previous = {
    document: globalThis.document,
    fetch: globalThis.fetch,
    window: globalThis.window,
  };
  globalThis.document = document;
  globalThis.fetch = fetchImpl;
  globalThis.window = { confirm: () => true, location: { href: `https://getpatched.dev/account${search}`, reload() {} }, history: { replaceState() {} } };
  try {
    // Node caches scripts by path, so give every boot its own copy.
    const source = await readFile("site/account.js", "utf8");
    await import(`data:text/javascript,${encodeURIComponent(`${source}\n// boot ${boots += 1}`)}`);
    const deadline = Date.now() + 1000;
    while (!isSettled(document) && Date.now() < deadline) {
      await new Promise((resolvePromise) => setTimeout(resolvePromise, 5));
    }
    assert.ok(isSettled(document), "account UI reached the expected settled state");
    await act?.(document);
  } finally {
    globalThis.document = previous.document;
    globalThis.fetch = previous.fetch;
    globalThis.window = previous.window;
  }
  return document;
}
