import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const read = (path) => readFile(new URL(`../${path}`, import.meta.url), "utf8");

test("pages that need JavaScript say so and offer the static directory", async () => {
  for (const page of ["releases", "account"]) {
    assert.match(await read(`site/${page}.html`), /<noscript><p[^>]*>Enable JavaScript[^<]*<a href="\/directory">/, page);
  }
});

test("unknown addresses use the site's own 404 page", async () => {
  assert.match(await read("worker/wrangler.jsonc"), /"not_found_handling": "404-page"/);
  const page = await read("site/404.html");
  assert.match(page, /<h1>Page not found<\/h1>/);
  assert.match(page, /name="robots" content="noindex"/);
});

test("the search shortcut leaves modified keys and form controls alone", async () => {
  const source = await read("site/catalogue.js");
  const start = source.indexOf('document.addEventListener("keydown"');
  const listener = source.slice(start, source.indexOf("\n});", start) + 4);
  const press = (event, tagName = "BODY") => {
    let handler, focused = false;
    const document = { activeElement: { tagName }, addEventListener: (_, callback) => { handler = callback; } };
    new Function("document", "search", "render", listener)(document, { focus() { focused = true; } }, () => {});
    handler({ key: "/", preventDefault() {}, ...event });
    return focused;
  };
  assert.equal(press({}), true);
  for (const key of ["ctrlKey", "altKey", "metaKey"]) assert.equal(press({ [key]: true }), false, key);
  for (const tag of ["INPUT", "SELECT", "TEXTAREA"]) assert.equal(press({}, tag), false, tag);
});
