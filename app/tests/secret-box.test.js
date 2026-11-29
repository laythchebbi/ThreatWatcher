require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { seal, open } = require("../src/lib/secret-box");

test("a sealed value opens with the same purpose", () => {
  const box = seal("s3cr3t-value~x", "m365");
  assert.equal(open(box, "m365"), "s3cr3t-value~x");
  assert.match(box, /^v1\.[\w-]+\.[\w-]+\.[\w-]+$/);
  assert.ok(!box.includes("s3cr3t"));
});

test("two seals of one value differ", () => {
  assert.notEqual(seal("same", "m365"), seal("same", "m365"));
});

test("another purpose or a tampered box does not open", () => {
  const box = seal("value", "m365");
  assert.throws(() => open(box, "other"));
  const parts = box.split(".");
  const ct = Buffer.from(parts[3], "base64url");
  ct[0] ^= 1;
  parts[3] = ct.toString("base64url");
  assert.throws(() => open(parts.join("."), "m365"));
  assert.throws(() => open("garbage", "m365"));
});
