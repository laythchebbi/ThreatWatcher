require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { forumsFor, tldOf } = require("../src/services/dossier/forum");
const { POLICIES, CHECKED_ON } = require("../src/services/dossier/policies");

const ids = (r) => r.options.map((o) => o.policy);

test("tldOf takes the last label, lower-cased, and ignores a trailing dot", () => {
  assert.equal(tldOf("Acme-Corp.COM."), "com");
  assert.equal(tldOf("acme.co.uk"), "uk");
});

test(".com and .net: UDRP only, no URS", () => {
  for (const name of ["acme-c0rp.com", "acme-corp.net"]) {
    const r = forumsFor(name);
    assert.equal(r.kind, "gtld_legacy");
    assert.deepEqual(ids(r), ["udrp"]);
  }
});

test("a 2012-round new gTLD offers UDRP and URS", () => {
  const r = forumsFor("acme-corp.shop");
  assert.equal(r.kind, "gtld_new");
  assert.deepEqual(ids(r), ["udrp", "urs"]);
});

test("legacy gTLDs that took URS on renewal offer it too", () => {
  for (const tld of ["org", "info", "biz", "asia", "mobi", "pro", "cat", "tel", "travel", "jobs"]) {
    assert.deepEqual(ids(forumsFor(`acme.${tld}`)), ["udrp", "urs"], tld);
  }
});

test(".ca goes to the CIRA CDRP and never to UDRP", () => {
  const r = forumsFor("acme-corp.ca");
  assert.equal(r.kind, "cctld_ca");
  assert.deepEqual(ids(r), ["cdrp"]);
});

test("legacy gTLDs whose agreement was not read: UDRP, URS left open", () => {
  const r = forumsFor("acme.museum");
  assert.equal(r.kind, "gtld_legacy_unchecked");
  assert.deepEqual(ids(r), ["udrp"]);
});

test("country codes with a confirmed policy name it; .co uses the UDRP", () => {
  assert.deepEqual(ids(forumsFor("acme.co.uk")), ["uk_drs"]);
  assert.deepEqual(ids(forumsFor("acme.eu")), ["eu_adr"]);
  assert.deepEqual(ids(forumsFor("acme.fr")), ["fr_afnic"]);
  assert.deepEqual(ids(forumsFor("acme.us")), ["us_drp"]);
  assert.deepEqual(ids(forumsFor("acme.io")), ["io_drp"]);
  const co = forumsFor("acme.co");
  assert.equal(co.kind, "cctld_udrp");
  assert.deepEqual(ids(co), ["udrp"]);
  assert.equal(forumsFor("acme.eu").kind, "cctld_policy");
});

test("other country codes: say to check the registry's policy", () => {
  const r = forumsFor("acme-corp.zz");
  assert.equal(r.kind, "cctld");
  assert.deepEqual(ids(r), []);
  assert.equal(r.checkRegistry, true);
});

test("an IDN top-level label is not guessed", () => {
  const r = forumsFor("acme.xn--p1ai");
  assert.equal(r.kind, "unknown");
  assert.equal(r.checkRegistry, true);
});

test("every policy names its source, and every figure carries a date", () => {
  assert.match(CHECKED_ON, /^\d{4}-\d{2}-\d{2}$/);
  for (const [id, p] of Object.entries(POLICIES)) {
    assert.ok(p.url && /^https:\/\//.test(p.url), `${id} url`);
    assert.ok(Array.isArray(p.providers) && p.providers.length, `${id} providers`);
    for (const pr of p.providers) {
      assert.ok(/^https:\/\//.test(pr.url), `${id}/${pr.id} url`);
      for (const fee of pr.fees || []) {
        assert.ok(fee.amount > 0 && /^[A-Z]{3}$/.test(fee.currency), `${id}/${pr.id} fee`);
        assert.match(fee.asOf, /^\d{4}-\d{2}-\d{2}$/, `${id}/${pr.id} fee date`);
        assert.ok(/^https:\/\//.test(fee.source), `${id}/${pr.id} fee source`);
      }
    }
  }
});
