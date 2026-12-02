require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { registrableBase } = require("../src/services/watch/integrity/base");
const { fetchDomainRdap, parseRdap } = require("../src/services/watch/integrity/rdap");
const { checkRegistrable } = require("../src/services/watch/integrity/registrable");
const { createBucket } = require("../src/services/watch/providers");
const fixture = require("./fixtures/rdap-own-acme-corp.json");

const buckets = { rdap: createBucket({ perMinute: 1000 }) };
const ok = (body) => ({ ok: true, status: 200, json: async () => body });
const status = (n) => ({ ok: false, status: n, json: async () => ({}) });
const nxdomain = () => Object.assign(new Error("queryNs ENOTFOUND"), { code: "ENOTFOUND" });

test("registrable base: last two labels, three under known second-level suffixes", () => {
  assert.equal(registrableBase("mail.acme-corp.com"), "acme-corp.com");
  assert.equal(registrableBase("a.b.spf.example.net."), "example.net");
  assert.equal(registrableBase("MX1.Acme.CO.UK"), "acme.co.uk");
  assert.equal(registrableBase("smtp.shop.com.au"), "shop.com.au");
  assert.equal(registrableBase("ns.ville.qc.ca"), "ville.qc.ca");
  assert.equal(registrableBase("example.com"), "example.com");
  assert.equal(registrableBase("localhost"), null);
  assert.equal(registrableBase("co.uk"), null);
  assert.equal(registrableBase(""), null);
});

test("parses expiry, statuses, registrar, name servers and DNSSEC", () => {
  const facts = parseRdap(fixture);
  assert.equal(facts.expiresAt.toISOString(), "2026-12-10T10:00:00.000Z");
  assert.equal(facts.registeredAt.toISOString(), "2009-03-02T10:00:00.000Z");
  assert.equal(facts.registrar, "GoDaddy.com, LLC");
  assert.deepEqual(facts.ns, ["ns1.acme-dns.net", "ns2.acme-dns.net"]);
  assert.deepEqual(facts.statuses, ["client transfer prohibited", "client update prohibited"]);
  assert.equal(facts.dnssec, true);
});

test("DNSSEC is null when the registry says nothing", () => {
  const { secureDNS: _drop, ...rest } = fixture;
  assert.equal(parseRdap(rest).dnssec, null);
  assert.equal(parseRdap({ ...rest, secureDNS: { delegationSigned: false } }).dnssec, false);
});

test("fetch tells found, missing and error apart", async () => {
  let url;
  const found = await fetchDomainRdap("acme-corp.com", {
    fetchImpl: async (u) => ((url = String(u)), ok(fixture)),
    buckets,
  });
  assert.equal(url, "https://rdap.org/domain/acme-corp.com");
  assert.equal(found.status, "found");
  assert.equal(found.facts.registrar, "GoDaddy.com, LLC");
  const missing = await fetchDomainRdap("free.example", {
    fetchImpl: async () => status(404),
    buckets,
  });
  assert.deepEqual(missing, { status: "missing", facts: null });
  const broken = await fetchDomainRdap("x.example", {
    fetchImpl: async () => status(503),
    buckets,
  });
  assert.equal(broken.status, "error");
  const thrown = await fetchDomainRdap("x.example", {
    fetchImpl: async () => {
      throw new Error("boom");
    },
    buckets,
  });
  assert.equal(thrown.status, "error");
});

test("free only when RDAP says missing and the NS lookup says NXDOMAIN", async () => {
  const missing = async () => status(404);
  const nsNx = { resolveNs: async () => Promise.reject(nxdomain()) };
  const nsOk = { resolveNs: async () => ["ns1.registry.example"] };
  const nsTimeout = {
    resolveNs: async () => Promise.reject(Object.assign(new Error("t"), { code: "ETIMEOUT" })),
  };
  const opts = (fetchImpl, resolver) => ({ fetchImpl, resolver, buckets });
  assert.equal((await checkRegistrable("gone.example", opts(missing, nsNx))).state, "free");
  assert.equal((await checkRegistrable("gone.example", opts(missing, nsOk))).state, "unknown");
  assert.equal((await checkRegistrable("gone.example", opts(missing, nsTimeout))).state, "unknown");
  const reg = await checkRegistrable(
    "acme-corp.com",
    opts(async () => ok(fixture), nsNx)
  );
  assert.equal(reg.state, "registered");
  assert.equal(reg.registrar, "GoDaddy.com, LLC");
  assert.equal(reg.registeredAt.toISOString(), "2009-03-02T10:00:00.000Z");
  const err = await checkRegistrable(
    "x.example",
    opts(async () => status(500), nsNx)
  );
  assert.equal(err.state, "unknown");
});
