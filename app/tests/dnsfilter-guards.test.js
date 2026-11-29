require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const g = require("../src/services/dnsfilter/guards");

test("normaliseHost lowercases, drops a trailing dot and refuses what is not a host", () => {
  assert.equal(g.normaliseHost(" Acme-Login.COM. "), "acme-login.com");
  for (const bad of ["", "localhost", "1.2.3.4", "-a.com", "a-.com", "a..com", "a_b.com", 7, null])
    assert.equal(g.normaliseHost(/** @type {any} */ (bad)), null, String(bad));
  assert.equal(g.normaliseHost(`${"a".repeat(64)}.com`), null);
  assert.equal(g.normaliseHost("xn--acm-bla.com"), "xn--acm-bla.com");
});

test("isUnder matches the name itself and its subdomains only", () => {
  assert.ok(g.isUnder("acme.com", "acme.com"));
  assert.ok(g.isUnder("mail.acme.com", "acme.com"));
  assert.ok(!g.isUnder("notacme.com", "acme.com"));
  assert.ok(!g.isUnder("acme.com", "mail.acme.com"));
});

test("checkHost refuses own and partner domains in both directions", () => {
  const lists = { own: ["acme.com"], partners: ["northwind.example"] };
  assert.deepEqual(g.checkHost("acme-login.com", lists), { ok: true });
  assert.equal(g.checkHost("acme.com", lists).reason, "own_domain");
  assert.equal(g.checkHost("sso.acme.com", lists).reason, "own_domain");
  assert.equal(g.checkHost("com", lists).reason, "invalid_host");
  assert.equal(g.checkHost("pay.northwind.example", lists).reason, "partner_domain");
  // Blocking the parent of a protected name would block the protected name too.
  assert.equal(g.checkHost("example", { own: [], partners: [] }).reason, "invalid_host");
  assert.equal(g.checkHost("co.uk", { own: ["acme.co.uk"], partners: [] }).reason, "public_suffix");
  assert.equal(
    g.checkHost("acme.example", { own: ["mail.acme.example"], partners: [] }).reason,
    "own_domain"
  );
});

test("checkHost refuses shared platforms and public suffixes", () => {
  const none = { own: [], partners: [] };
  assert.equal(g.checkHost("acme.onmicrosoft.com", none).reason, "shared_platform");
  assert.equal(g.checkHost("acme-login.pages.dev", none).reason, "shared_platform");
  assert.equal(g.checkHost("github.io", none).reason, "shared_platform");
  assert.equal(g.checkHost("com.au", none).reason, "public_suffix");
  assert.equal(g.checkHost("1.2.3.4", none).reason, "invalid_host");
  for (const r of Object.keys(g.REASONS)) assert.equal(typeof g.REASONS[r], "string");
});

test("validDays takes 1 to 90 and validWarnHours 0 to 72, whole numbers only", () => {
  assert.equal(g.validDays("30"), 30);
  assert.equal(g.validDays(90), 90);
  for (const bad of [0, 91, "1.5", "x", -1, "", null]) assert.equal(g.validDays(bad), null);
  assert.equal(g.validWarnHours("0"), 0);
  assert.equal(g.validWarnHours(72), 72);
  for (const bad of [73, -1, "2h", 1.5]) assert.equal(g.validWarnHours(bad), null);
});

test("expiryFrom adds whole days and never goes past 90 days", () => {
  const now = new Date("2026-11-29T00:00:00Z");
  assert.equal(g.expiryFrom(now, 30).toISOString(), "2026-12-29T00:00:00.000Z");
  assert.throws(() => g.expiryFrom(now, 91), /days/);
});
