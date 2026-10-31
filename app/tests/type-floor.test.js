// Spec 6.1: no text under 12 px. The stylesheet was raised in Task 2; this keeps inline
// styles in the views from slipping back under the floor.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

function files(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? files(p) : e.name.endsWith(".ejs") ? [p] : [];
  });
}

test("no view sets a font size under 12 px", () => {
  const views = path.join(__dirname, "../src/views");
  for (const f of files(views)) {
    const m = fs.readFileSync(f, "utf8").match(/font-size:\s*(?:[0-9]|1[01])(?:\.\d+)?px/);
    assert.equal(m, null, `${path.relative(views, f)}: ${m && m[0]}`);
  }
});
