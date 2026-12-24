import test from "node:test";
import assert from "node:assert/strict";
import worker from "../src/preview-apt.js";

function makeEnv(objects = {}) {
  const requested = [];
  return {
    requested,
    PREVIEW: {
      async get(key) {
        requested.push(key);
        const body = objects[key];
        return body === undefined ? null : {
          body: new TextEncoder().encode(body),
          size: new TextEncoder().encode(body).byteLength,
          etag: "test-etag",
          uploaded: new Date("2026-11-19T00:00:00Z"),
        };
      },
    },
  };
}

test("serves the four preview distributions and the shared smoke package namespace", async () => {
  const repositoryRoot = "/runs/321/2";
  const suites = ["focal", "jammy", "bookworm", "trixie"];
  const metadata = ["InRelease", "Release", "Release.gpg", "main/binary-amd64/Packages.gz", "main/source/Sources.xz"];
  const allowed = [
    ...suites.flatMap((suite) => metadata.map((path) => `/dists/${suite}/${path}`)),
    "/pool/main/g/getpatched-preview-smoke/getpatched-preview-smoke_0.1.0+preview1_all.deb",
    "/pool/main/g/getpatched-preview-smoke/getpatched-preview-smoke_0.1.0+preview1.dsc",
    "/pool/main/g/getpatched-preview-smoke/getpatched-preview-smoke_0.1.0+preview1.tar.xz",
    "/getpatched-preview-archive-keyring.asc",
  ];
  const objects = Object.fromEntries(allowed.map((path) => [`runs/321/2${path}`, "preview object"]));
  const env = makeEnv(objects);
  for (const path of allowed) {
    const response = await worker.fetch(new Request(`https://preview.getpatched.dev${repositoryRoot}${path}`), env);
    assert.notEqual(response.status, 404, path);
  }
  assert.equal(env.requested.length, allowed.length);
  assert.deepEqual(env.requested, allowed.map((path) => `runs/321/2${path}`));
});

test("normalizes an encoded plus in Debian package versions without allowing other escapes", async () => {
  const key = "runs/321/2/pool/main/g/getpatched-preview-smoke/getpatched-preview-smoke_0.1.0+preview1_all.deb";
  const env = makeEnv({ [key]: "preview binary" });
  const response = await worker.fetch(new Request("https://preview.getpatched.dev/runs/321/2/pool/main/g/getpatched-preview-smoke/getpatched-preview-smoke_0.1.0%2Bpreview1_all.deb"), env);
  assert.equal(response.status, 200);
  assert.equal(await response.text(), "preview binary");
  assert.deepEqual(env.requested, [key]);

  const encodedSlash = await worker.fetch(new Request("https://preview.getpatched.dev/runs/321/2/pool%2Fmain/g/getpatched-preview-smoke/getpatched-preview-smoke_0.1.0+preview1_all.deb"), env);
  assert.equal(encodedSlash.status, 404);
});

test("rejects other hosts, paths, encoded paths, and write methods without reading storage", async () => {
  const env = makeEnv({ "runs/321/2/dists/focal/InRelease": "signed-release" });
  for (const request of [
    new Request("https://repo.getpatched.dev/dists/focal/InRelease"),
    new Request("https://preview.getpatched.dev/dists/jammy/InRelease"),
    new Request("https://preview.getpatched.dev/runs/321/2/dists/sid/InRelease"),
    new Request("https://preview.getpatched.dev/runs/321/2/dists/trixie/main/binary-arm64/Packages.gz"),
    new Request("https://preview.getpatched.dev/internal/repository-snapshots/public"),
    new Request("https://preview.getpatched.dev/pool/main/g/getpatched-preview-smoke/other.deb"),
    new Request("https://preview.getpatched.dev/runs/0/1/dists/focal/InRelease"),
    new Request("https://preview.getpatched.dev/runs/321/02/dists/focal/InRelease"),
    new Request("https://preview.getpatched.dev/%2e%2e/internal"),
    new Request("https://preview.getpatched.dev/runs/321/2/dists/focal/InRelease", { method: "PUT" }),
  ]) {
    const response = await worker.fetch(request, env);
    assert.ok(response.status === 404 || response.status === 405, `${request.url}: ${response.status}`);
  }
  assert.deepEqual(env.requested, []);
});

test("supports HEAD and serves metadata without cache while package files are immutable", async () => {
  const metadata = "runs/321/2/dists/focal/InRelease";
  const packageFile = "runs/321/2/pool/main/g/getpatched-preview-smoke/getpatched-preview-smoke_1.0_all.deb";
  const env = makeEnv({ [metadata]: "signed-release", [packageFile]: "package" });
  for (const [path, cache] of [
    [metadata, "no-cache, max-age=0, must-revalidate"],
    [packageFile, "public, max-age=31536000, immutable"],
  ]) {
    const url = `https://preview.getpatched.dev/${path}`;
    const head = await worker.fetch(new Request(url, { method: "HEAD" }), env);
    assert.equal(head.status, 200);
    assert.equal(head.headers.get("cache-control"), cache);
    assert.equal(await head.text(), "");

    for (const validator of ['"test-etag"', 'W/"test-etag"', '"other", "test-etag"', "*"]) {
      const cached = await worker.fetch(new Request(url, { headers: { "if-none-match": validator } }), env);
      assert.equal(cached.status, 304, validator);
      assert.equal(cached.headers.get("etag"), '"test-etag"');
      assert.equal(cached.headers.get("content-length"), null);
      assert.equal(await cached.text(), "");
    }
    const changed = await worker.fetch(new Request(url, { headers: { "if-none-match": '"other"' } }), env);
    assert.equal(changed.status, 200);
  }

  for (const method of ["GET", "HEAD"]) {
    const health = await worker.fetch(new Request("https://preview.getpatched.dev/healthz", { method }), env);
    assert.equal(health.status, 200, method);
    const body = await health.text();
    if (method === "GET") assert.equal(JSON.parse(body).readOnly, true);
    else assert.equal(body, "");
  }
});
