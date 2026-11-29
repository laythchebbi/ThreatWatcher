require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { brandingBody, brandFor, accentProblem, SURFACES } = require("../src/lib/brand");

test("the surfaces the accent is checked against match styles.css", () => {
  const css = fs.readFileSync(path.join(__dirname, "../src/public/css/styles.css"), "utf8");
  const token = (name) =>
    css.match(new RegExp(`--tw-${name}:\\s*(#[0-9a-fA-F]{6})`))[1].toLowerCase();
  assert.equal(SURFACES.bg0, token("bg-0"));
  assert.equal(SURFACES.bg1, token("bg-1"));
  assert.equal(SURFACES.accentFg, token("accent-fg"));
  assert.equal(accentProblem(token("accent")), null, "the default accent passes its own check");
});

test("dark or unreadable accents are refused, readable ones pass", () => {
  assert.match(accentProblem("#222222"), /too dark/);
  assert.match(accentProblem("#1f4fbf"), /too dark/);
  assert.equal(accentProblem("#e8b04f"), null);
  const bad = brandingBody.safeParse({ productName: "X Watch", accent: "#000000" });
  assert.equal(bad.success, false);
  assert.match(bad.error.issues[0].message, /contrast/);
  assert.equal(brandingBody.safeParse({ productName: "X Watch", accent: "red" }).success, false);
});

test("branding body: name length, optional fields, normalised values", () => {
  assert.equal(brandingBody.safeParse({ productName: "X" }).success, false);
  assert.equal(brandingBody.safeParse({ productName: "x".repeat(41) }).success, false);
  const ok = brandingBody.parse({
    productName: " Northside Watch ",
    accent: "#E8B04F",
    supportEmail: "",
  });
  assert.deepEqual(ok, {
    productName: "Northside Watch",
    accent: "#e8b04f",
    supportEmail: undefined,
  });
  assert.equal(brandingBody.safeParse({ productName: "Ok", supportEmail: "nope" }).success, false);
});

test("brandFor falls back to the defaults and never passes a bad accent to the page", () => {
  assert.deepEqual(brandFor(null), {
    productName: "Threat Watcher",
    accent: null,
    accentSoft: null,
    supportEmail: null,
  });
  const injected = brandFor({ branding: { accent: "red;}</style><script>x()</script>" } });
  assert.equal(injected.accent, null);
  const good = brandFor({ branding: { productName: "N", accent: "#e8b04f" } });
  assert.equal(good.accentSoft, "rgba(232, 176, 79, 0.14)");
});
