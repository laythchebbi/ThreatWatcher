require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const g = require("../src/services/blocking/guards");

const own = ["acme-corp.com", "mail.northwind.com"];
const partners = ["fabrikam.com"];

test("normaliseHost lowercases, trims the root dot and refuses junk", () => {
  assert.equal(g.normaliseHost(" ACME-C0RP.com. "), "acme-c0rp.com");
  assert.equal(g.normaliseHost("xn--acm-4la.com"), "xn--acm-4la.com");
  for (const bad of ["", "localhost", "a..b.com", "-a.com", "a_b.com", "1.2.3.4", "acme.com/x"])
    assert.equal(g.normaliseHost(bad), null, bad);
  assert.equal(g.normaliseHost("a".repeat(64) + ".com"), null);
});

test("a real lookalike passes", () => {
  assert.deepEqual(g.checkHost("acme-c0rp.com", { own, partners }), { ok: true });
  assert.deepEqual(g.checkHost("login.acme-corp.com.evil.net", { own, partners }), { ok: true });
});

test("own domains, their subdomains and their parents are refused", () => {
  assert.equal(g.checkHost("acme-corp.com", { own, partners }).reason, "own_domain");
  assert.equal(g.checkHost("vpn.acme-corp.com", { own, partners }).reason, "own_domain");
  // blocking northwind.com would also hit mail.northwind.com
  assert.equal(g.checkHost("northwind.com", { own, partners }).reason, "own_domain");
});

test("partner domains and their subdomains are refused", () => {
  assert.equal(g.checkHost("fabrikam.com", { own, partners }).reason, "partner_domain");
  assert.equal(g.checkHost("billing.fabrikam.com", { own, partners }).reason, "partner_domain");
});

test("shared platforms and bare suffixes are refused", () => {
  for (const h of ["onmicrosoft.com", "sharepoint.com", "github.io", "co.uk", "com"])
    assert.equal(g.checkHost(h, { own, partners }).ok, false, h);
  // a tenant on a shared platform is refused too: we cannot tell whose it is
  assert.equal(
    g.checkHost("acme-corp.onmicrosoft.com", { own, partners }).reason,
    "shared_platform"
  );
  assert.equal(g.checkHost("acme.azurewebsites.net", { own, partners }).reason, "shared_platform");
});

test("expiry is 1 to 90 days and warning is 1 to 72 hours", () => {
  assert.equal(g.validDays(30), 30);
  assert.equal(g.validDays("7"), 7);
  for (const bad of [0, 91, 1.5, "x", -1]) assert.equal(g.validDays(bad), null, String(bad));
  assert.equal(g.validWarnHours(0), null, "there is always a warning period");
  assert.equal(g.validWarnHours(1), 1);
  assert.equal(g.validWarnHours(72), 72);
  assert.equal(g.validWarnHours(73), null);
});

test("a page URL must sit on the lookalike host and fit the TABL limits", () => {
  assert.equal(
    g.checkUrl("https://acme-c0rp.com/login?x=1", "acme-c0rp.com"),
    "https://acme-c0rp.com/login?x=1"
  );
  assert.equal(
    g.checkUrl("https://sso.acme-c0rp.com/a", "acme-c0rp.com"),
    "https://sso.acme-c0rp.com/a"
  );
  assert.equal(g.checkUrl("https://acme-corp.com/login", "acme-c0rp.com"), null);
  assert.equal(g.checkUrl("https://user:pw@acme-c0rp.com/", "acme-c0rp.com"), null);
  assert.equal(g.checkUrl("https://acme-c0rp.com:8443/", "acme-c0rp.com"), null);
  assert.equal(g.checkUrl("ftp://acme-c0rp.com/", "acme-c0rp.com"), null);
  assert.equal(g.checkUrl("https://acme-c0rp.com/" + "a".repeat(260), "acme-c0rp.com"), null);
});

test("isUnder matches the domain itself and its subdomains only", () => {
  assert.equal(g.isUnder("a.b.com", "b.com"), true);
  assert.equal(g.isUnder("b.com", "b.com"), true);
  assert.equal(g.isUnder("ab.com", "b.com"), false);
});
