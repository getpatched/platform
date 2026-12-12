import assert from "node:assert/strict";
import test from "node:test";
import { compareDebianVersions } from "../src/debian-versions.js";

test("Debian releases compare epochs, revisions, tildes, and numeric segments", () => {
  for (const [earlier, later] of [
    ["1.0~rc1-1", "1.0-1"],
    ["1.0-2", "1.0-10"],
    ["1.0-1+deb12u5", "1.0-1+deb12u5+getpatched1"],
    ["1.0-1+b9", "1.0-1+b10"],
    ["23.10-7", "1:1.0-1"],
    ["1.0a", "1.0+"],
  ]) {
    assert.equal(compareDebianVersions(earlier, later), -1);
    assert.equal(compareDebianVersions(later, earlier), 1);
  }
  assert.equal(compareDebianVersions("0:1.01-0", "1.1"), 0);
  assert.throws(() => compareDebianVersions("1.0-1", "(none)"), /invalid/);
});
