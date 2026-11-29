require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");
const { zip } = require("../src/services/evidence/zip");
const { unzip } = require("./helpers/unzip");

const at = new Date(Date.UTC(2026, 10, 29, 17, 4, 6));

test("files round-trip with names, sizes and CRCs intact", () => {
  const random = crypto.randomBytes(5000); // does not compress: stored
  const text = Buffer.from("hello evidence\n".repeat(200)); // compresses: deflated
  const out = zip([
    { name: "a/text.txt", data: text, mtime: at },
    { name: "a/random.bin", data: random, mtime: at },
    { name: "empty.txt", data: Buffer.alloc(0), mtime: at },
    { name: "résumé-é.txt", data: Buffer.from("é"), mtime: at },
  ]);
  const files = unzip(out);
  assert.deepEqual([...files.keys()], ["a/text.txt", "a/random.bin", "empty.txt", "résumé-é.txt"]);
  assert.deepEqual(files.get("a/text.txt").data, text);
  assert.equal(files.get("a/text.txt").method, 8);
  assert.deepEqual(files.get("a/random.bin").data, random);
  assert.equal(files.get("a/random.bin").method, 0);
  assert.equal(files.get("empty.txt").data.length, 0);
  assert.equal(files.get("résumé-é.txt").utf8, true);
});

test("DOS time carries the UTC wall clock", () => {
  const f = unzip(zip([{ name: "x", data: Buffer.from("x"), mtime: at }])).get("x");
  assert.equal(f.date, ((2026 - 1980) << 9) | (11 << 5) | 29);
  assert.equal(f.time, (17 << 11) | (4 << 5) | 3); // two-second resolution
});

test("same input gives the same bytes", () => {
  const files = [{ name: "x.txt", data: Buffer.from("same"), mtime: at }];
  assert.deepEqual(zip(files), zip(files));
});

test("duplicate or unsafe names are refused", () => {
  const d = Buffer.from("x");
  assert.throws(
    () =>
      zip([
        { name: "a", data: d, mtime: at },
        { name: "a", data: d, mtime: at },
      ]),
    /duplicate/
  );
  for (const bad of ["../x", "/abs", "a\\b", "a//b", ""])
    assert.throws(() => zip([{ name: bad, data: d, mtime: at }]), /name/);
});

function hasUnzip() {
  try {
    execFileSync("unzip", ["-v"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("Info-ZIP accepts the archive", { skip: !hasUnzip() && "no unzip" }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tw-zip-"));
  try {
    const file = path.join(dir, "t.zip");
    fs.writeFileSync(
      file,
      zip([
        { name: "d/one.txt", data: Buffer.from("one\n".repeat(100)), mtime: at },
        { name: "two.bin", data: crypto.randomBytes(100), mtime: at },
      ])
    );
    const out = execFileSync("unzip", ["-t", file], { encoding: "utf8" });
    assert.match(out, /No errors detected/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
