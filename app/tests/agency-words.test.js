// The look borrows from films, never from real agencies (spec 2 and 5):
// no agency name, insignia wording or classification marking in anything a customer sees.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const SRC = path.join(__dirname, "../src");
const BANNED =
  /\b(FBI|CIA|NSA|Bureau|Agency|Federal|Department of|TOP SECRET|CLASSIFIED|NOFORN|seal of)\b|SECRET\/\//i;

function files(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) return files(p);
    return /\.(ejs|css|js|svg|md)$/.test(e.name) ? [p] : [];
  });
}

test("no agency names or classification markings in views, assets or view helpers", () => {
  const checked = [
    ...files(path.join(SRC, "views")),
    ...files(path.join(SRC, "public")),
    path.join(SRC, "lib/view-helpers.js"),
  ];
  assert.ok(checked.length > 15, "scanned the views and assets");
  for (const f of checked) {
    const m = fs.readFileSync(f, "utf8").match(BANNED);
    assert.equal(m, null, `${path.relative(SRC, f)} contains "${m && m[0]}"`);
  }
});

test("PRODUCT.md describes the film ops room and one dark theme", () => {
  const doc = fs.readFileSync(path.join(__dirname, "../PRODUCT.md"), "utf8");
  assert.match(doc, /film ops room/i);
  assert.doesNotMatch(doc, /dark or light/i);
});
