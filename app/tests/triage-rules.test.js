const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  parseRule,
  matchRule,
  listIndex,
  matchList,
  firstMatch,
} = require("../src/services/triage/rules");
const { normDomain, parseDomainList } = require("../src/services/triage/import");

const sighting = {
  lookalike: "login.acme-c0rp.com",
  dns: {
    resolves: true,
    a: ["203.0.113.7"],
    mx: ["mx1.mail.protection.example."],
    ns: ["ada.ns.cloudflare.com"],
  },
  rdap: { registrar: "GoDaddy.com, LLC", ns: ["NS2.OURDNS.NET"] },
};

test("parseRule normalises each field and refuses bad values", () => {
  assert.deepEqual(parseRule({ field: "registrar", value: "  GoDaddy.com, LLC " }).rule, {
    field: "registrar",
    value: "godaddy com llc",
    display: "GoDaddy.com, LLC",
    domainId: null,
    note: "",
  });
  assert.equal(
    parseRule({ field: "nameserver", value: "*.Cloudflare.com." }).rule.value,
    "cloudflare.com"
  );
  assert.equal(parseRule({ field: "ip", value: "203.0.113.0/24" }).rule.value, "203.0.113.0/24");
  assert.equal(parseRule({ field: "ip", value: "2001:db8::1" }).rule.value, "2001:db8::1");
  for (const bad of [
    { field: "registrar", value: "x" },
    { field: "nameserver", value: "not a host" },
    { field: "mx", value: "" },
    { field: "ip", value: "203.0.113.0/40" },
    { field: "ip", value: "999.1.1.1" },
    { field: "lookalike", value: "acme.com" },
  ])
    assert.equal(parseRule(bad).ok, false, JSON.stringify(bad));
});

test("matchRule: registrar compares normalised names", () => {
  const r = parseRule({ field: "registrar", value: "godaddy.com llc" }).rule;
  assert.equal(matchRule(r, sighting), true);
  assert.equal(matchRule(r, { rdap: { registrar: "Namecheap, Inc." } }), false);
  assert.equal(matchRule(r, {}), false);
});

test("matchRule: name servers from DNS or RDAP, the value or anything under it", () => {
  const cf = parseRule({ field: "nameserver", value: "cloudflare.com" }).rule;
  assert.equal(matchRule(cf, sighting), true);
  const own = parseRule({ field: "nameserver", value: "ns2.ourdns.net" }).rule;
  assert.equal(matchRule(own, sighting), true);
  // A suffix of a label is not a parent domain.
  const flare = parseRule({ field: "nameserver", value: "flare.com" }).rule;
  assert.equal(matchRule(flare, sighting), false);
});

test("matchRule: MX and IP", () => {
  assert.equal(
    matchRule(parseRule({ field: "mx", value: "protection.example" }).rule, sighting),
    true
  );
  assert.equal(matchRule(parseRule({ field: "mx", value: "other.example" }).rule, sighting), false);
  assert.equal(matchRule(parseRule({ field: "ip", value: "203.0.113.0/24" }).rule, sighting), true);
  assert.equal(matchRule(parseRule({ field: "ip", value: "203.0.113.8" }).rule, sighting), false);
  assert.equal(matchRule(parseRule({ field: "ip", value: "2001:db8::/32" }).rule, sighting), false);
});

test("matchList finds a listed name or a parent of the lookalike", () => {
  const idx = listIndex([
    { name: "acme-c0rp.com", kind: "partner" },
    { name: "acme.de", kind: "owned" },
  ]);
  assert.equal(matchList(idx, "login.acme-c0rp.com").kind, "partner");
  assert.equal(matchList(idx, "acme.de").kind, "owned");
  assert.equal(matchList(idx, "notacme.de"), null);
  assert.equal(matchList(idx, "acme.de.evil.com"), null);
});

test("firstMatch prefers the lists, then rules in scope for the domain", () => {
  const d1 = "64b000000000000000000001";
  const d2 = "64b000000000000000000002";
  const scoped = {
    _id: "r1",
    ...parseRule({ field: "nameserver", value: "cloudflare.com" }).rule,
    domainId: d2,
  };
  const global = {
    _id: "r2",
    ...parseRule({ field: "registrar", value: "GoDaddy.com, LLC" }).rule,
  };
  const rules = [scoped, global];
  assert.deepEqual(firstMatch({ rules, list: listIndex([]) }, sighting, d1), {
    by: "rule",
    ruleId: "r2",
    value: "GoDaddy.com, LLC",
  });
  assert.equal(firstMatch({ rules, list: listIndex([]) }, sighting, d2).ruleId, "r1");
  const list = listIndex([{ name: "acme-c0rp.com", kind: "owned" }]);
  assert.deepEqual(firstMatch({ rules, list }, sighting, d1), {
    by: "owned",
    value: "acme-c0rp.com",
  });
  assert.equal(firstMatch({ rules: [], list: listIndex([]) }, sighting, d1), null);
});

test("normDomain cleans what people paste", () => {
  assert.equal(normDomain("https://WWW.Partner.com/login?x=1"), "www.partner.com");
  assert.equal(normDomain("*.acme.de."), "acme.de");
  assert.equal(normDomain("bob@partner.co.uk"), "partner.co.uk");
  assert.equal(normDomain("partner.com:8443"), "partner.com");
  assert.equal(normDomain("bücher.de"), "xn--bcher-kva.de");
  assert.equal(normDomain("203.0.113.44"), null);
  assert.equal(normDomain("localhost"), null);
  assert.equal(normDomain("not a domain"), null);
});

test("parseDomainList reads plain lines and CSV, skips comments and headers", () => {
  const text = [
    "domain,kind",
    "# our sites",
    "acme.de",
    "acme-partner.com, partner",
    '"supplier.example";Supplier',
    "",
    "acme.de",
    "not a domain",
    "PARTNER,  acme.fr",
  ].join("\r\n");
  const out = parseDomainList(text, "owned");
  assert.deepEqual(out.entries, [
    { name: "acme.de", kind: "owned" },
    { name: "acme-partner.com", kind: "partner" },
    { name: "supplier.example", kind: "partner" },
    { name: "acme.fr", kind: "partner" },
  ]);
  assert.equal(out.duplicates, 1);
  assert.deepEqual(out.invalid, [{ line: 8, text: "not a domain" }]);
  assert.equal(out.truncated, false);
});

test("parseDomainList uses the default kind and caps the size", () => {
  const many = Array.from({ length: 5005 }, (_, i) => `d${i}.example`).join("\n");
  const out = parseDomainList(many, "partner");
  assert.equal(out.entries.length, 5000);
  assert.equal(out.entries[0].kind, "partner");
  assert.equal(out.truncated, true);
});
