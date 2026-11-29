require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const crtsh = require("./fixtures/crtsh-brand-subdomain.json");
const { certCandidates } = require("../src/services/watch/certs");
const {
  brandForms,
  splitHost,
  isSaasTenant,
  scoreWords,
  findBrandSubdomains,
  detectBrandSubdomains,
  applyBrandSubdomains,
} = require("../src/services/watch/brand-subdomain");

const BRAND = ["acmecorp", "acme corp"];
const OWN = ["acmecorp.com", "acme-partner.com"];
const fixtureNames = crtsh.flatMap((r) =>
  r.name_value.split("\n").map((n) => n.trim().toLowerCase().replace(/^\*\./, ""))
);

// ---- building blocks

test("brandForms gives joined and hyphenated DNS forms, like termRegex treats spaces", () => {
  assert.deepEqual(brandForms(["Acme Corp", "acme--corp", " acmecorp "]).sort(), [
    "acme-corp",
    "acmecorp",
  ]);
  assert.deepEqual(brandForms(["a", ""]), [], "terms shorter than 3 are dropped");
});

test("splitHost uses the ICANN public suffix list", () => {
  assert.deepEqual(splitHost("acmecorp.sso.co.uk"), {
    registered: "sso.co.uk",
    registeredLabel: "sso",
    suffix: "co.uk",
    subLabels: ["acmecorp"],
  });
  assert.equal(splitHost("acmecorp-login.azurewebsites.net").registered, "azurewebsites.net");
  assert.equal(splitHost("acmecorp.com").subLabels.length, 0);
  assert.equal(splitHost("10.0.0.1"), null, "IP addresses are not hosts");
  assert.equal(splitHost("localhost"), null);
});

test("isSaasTenant matches the registered domain or a dotted suffix", () => {
  assert.equal(isSaasTenant("acmecorp.okta.com"), true);
  assert.equal(isSaasTenant("acmecorp.my.salesforce.com"), true);
  assert.equal(isSaasTenant("acmecorp.lightning.force.com"), true);
  assert.equal(isSaasTenant("acmecorp.okta.guide"), false);
  assert.equal(isSaasTenant("acmecorp.notokta.com"), false);
  assert.equal(isSaasTenant("acmecorp.azurewebsites.net"), false, "free hosting is not a tenant");
});

test("scoreWords: identity beats support, more categories add 0.1, nothing gives 0.3", () => {
  assert.deepEqual(scoreWords(["sso"]), { words: ["sso"], categories: ["identity"], score: 0.9 });
  assert.equal(scoreWords(["support-desk"]).score, 0.7);
  assert.equal(scoreWords(["login", "support-desk"]).score, 1);
  assert.equal(scoreWords(["randomshop"]).score, 0.3);
  assert.deepEqual(scoreWords(["ssoportal"]).words.sort(), ["portal", "sso"]);
  assert.deepEqual(scoreWords(["mysso"]).words, ["sso"], "3-letter words at the token edge");
  assert.deepEqual(scoreWords(["edit"]).words, [], "'it' only matches as a whole token");
  assert.deepEqual(scoreWords(["it-help"]).words.sort(), ["help", "it"]);
  assert.deepEqual(scoreWords(["xwebx"]).words, [], "short words never match mid-token");
  assert.deepEqual(scoreWords(["o365-portal"]).words.sort(), ["o365", "portal"]);
  assert.deepEqual(scoreWords(["fa"]).words, [], "'2fa' needs its digit");
});

// ---- detection

test("brand subdomains in the CT fixture, with exclusions", () => {
  const certs = certCandidates("acmecorp.com", crtsh.map(crtshRow));
  const found = findBrandSubdomains([...certs.keys()], { brandTerms: BRAND, ownDomains: OWN });
  assert.deepEqual([...found.keys()].sort(), [
    "acmecorp-login.azurewebsites.net",
    "acmecorp.it-help.support",
    "acmecorp.okta.guide",
    "acmecorp.randomshop.com",
    "acmecorp.sso.co.uk",
    "acmecorp.sso.guide",
    "acmecorp.wild-host.net",
    "login.acmecorp.support-desk.net",
    "www.acmecorp.okta.guide",
  ]);
  assert.deepEqual(found.get("acmecorp.sso.guide"), {
    registered: "sso.guide",
    label: "acmecorp",
    words: ["sso"],
    categories: ["identity"],
    score: 0.9,
  });
  assert.equal(found.get("login.acmecorp.support-desk.net").score, 1);
  assert.equal(found.get("acmecorp-login.azurewebsites.net").label, "acmecorp-login");
  assert.deepEqual(found.get("acmecorp-login.azurewebsites.net").categories.sort(), [
    "hosting",
    "identity",
  ]);
  assert.equal(found.get("acmecorp.randomshop.com").score, 0.3);
  assert.deepEqual(found.get("acmecorp.it-help.support").words.sort(), ["help", "it", "support"]);
});

test("not brand subdomains: own, tenant, brand in the registered label, bare substring", () => {
  const found = findBrandSubdomains(fixtureNames, { brandTerms: BRAND, ownDomains: OWN });
  for (const name of [
    "www.acmecorp.com", // own
    "acmecorp.acme-partner.com", // another of the owner's domains
    "acmecorp.okta.com", // SaaS tenant
    "acmecorp.my.salesforce.com", // SaaS tenant
    "acmecorp.acmecorp-sso.com", // brand in the registered label: ordinary lookalike
    "acmecorp-login.com", // ordinary lookalike
    "acmecorptools.example.com", // bare substring
  ]) {
    assert.equal(found.has(name), false, name);
  }
});

test("customer terms match in their hyphenated form", () => {
  const found = findBrandSubdomains(fixtureNames, { brandTerms: BRAND, ownDomains: OWN });
  const hit = found.get("acme-corp.helpdesk.example.org");
  assert.ok(hit);
  assert.equal(hit.registered, "example.org");
  assert.deepEqual(hit.words, ["helpdesk"]);
});

test("label matching: whole tokens or joined brand plus a known word", () => {
  const f = (name) => findBrandSubdomains([name], { brandTerms: BRAND, ownDomains: [] }).has(name);
  assert.equal(f("my-acmecorp.sso.guide"), true);
  assert.equal(f("acmecorplogin.sso.guide"), true);
  assert.equal(f("ssoacmecorp.example.net"), true);
  assert.equal(f("acmecorpx.sso.guide"), false);
  assert.equal(f("xacmecorp.sso.guide"), false);
  assert.equal(f("acme.sso.guide"), false, "a shorter brand is not the brand");
});

test("tenant and own hosts are reported so the cycle can drop them", () => {
  const { tenants, own } = detectBrandSubdomains(fixtureNames, {
    brandTerms: BRAND,
    ownDomains: OWN,
  });
  assert.deepEqual([...tenants].sort(), ["acmecorp.my.salesforce.com", "acmecorp.okta.com"]);
  assert.deepEqual([...own].sort(), [
    "acmecorp.acme-partner.com",
    "acmecorp.com",
    "www.acmecorp.com",
  ]);
});

// ---- sightings and events

const FACTS = {
  registered: "sso.guide",
  label: "acmecorp",
  words: ["sso"],
  categories: ["identity"],
  score: 0.9,
};

function upsert(over = {}) {
  return {
    lookalike: "acmecorp.sso.guide",
    dns: { resolves: false, a: [], mx: [], ns: [] },
    state: "open",
    severity: "low",
    ...over,
  };
}

test("first attach: field set, one high event for an identity word, sighting raised", () => {
  const u = upsert();
  const events = [];
  applyBrandSubdomains({
    upserts: [u],
    events,
    previous: [],
    found: new Map([[u.lookalike, FACTS]]),
    baseline: false,
  });
  assert.deepEqual(u.brandSubdomain, FACTS);
  assert.equal(u.severity, "high");
  assert.deepEqual(events, [
    {
      lookalike: "acmecorp.sso.guide",
      kind: "brand_subdomain",
      severity: "high",
      payload: { lookalike: "acmecorp.sso.guide", registered: "sso.guide", words: ["sso"] },
    },
  ]);
});

test("severity table: <0.5 low, >=0.5 medium, >=0.8 high, +1 when resolving, cap high", () => {
  const sev = (score, resolves = false) => {
    const u = upsert({ dns: { resolves, a: [], mx: [], ns: [] } });
    const events = [];
    applyBrandSubdomains({
      upserts: [u],
      events,
      previous: [],
      found: new Map([[u.lookalike, { ...FACTS, score }]]),
      baseline: false,
    });
    return events[0].severity;
  };
  assert.equal(sev(0.3), "low");
  assert.equal(sev(0.5), "medium");
  assert.equal(sev(0.8), "high");
  assert.equal(sev(0.3, true), "medium");
  assert.equal(sev(0.9, true), "high");
});

test("no second event once the sighting carries the field; the field is refreshed", () => {
  const u = upsert({ brandSubdomain: { ...FACTS, words: [] }, severity: "high" });
  const events = [];
  applyBrandSubdomains({
    upserts: [u],
    events,
    previous: [{ lookalike: u.lookalike, brandSubdomain: { ...FACTS, words: [] } }],
    found: new Map([[u.lookalike, FACTS]]),
    baseline: false,
  });
  assert.equal(events.length, 0);
  assert.deepEqual(u.brandSubdomain.words, ["sso"]);
});

test("baseline cycles tag the payload", () => {
  const u = upsert();
  const events = [];
  applyBrandSubdomains({
    upserts: [u],
    events,
    previous: [],
    found: new Map([[u.lookalike, FACTS]]),
    baseline: true,
  });
  assert.equal(events[0].payload.baseline, true);
});

test("ignored sightings stay silent; dismissed ones reopen only above their level", () => {
  const ignored = upsert({ state: "ignored" });
  const e1 = [];
  applyBrandSubdomains({
    upserts: [ignored],
    events: e1,
    previous: [],
    found: new Map([[ignored.lookalike, FACTS]]),
    baseline: false,
  });
  assert.equal(e1.length, 0);
  assert.equal(ignored.severity, "low");
  assert.deepEqual(ignored.brandSubdomain, FACTS, "facts are still stored");

  const quiet = upsert({ state: "dismissed", dismissedAtSeverity: "high" });
  const e2 = [];
  applyBrandSubdomains({
    upserts: [quiet],
    events: e2,
    previous: [{ lookalike: quiet.lookalike, dismissedAtSeverity: "high" }],
    found: new Map([[quiet.lookalike, FACTS]]),
    baseline: false,
  });
  assert.equal(e2.length, 0);
  assert.equal(quiet.state, "dismissed");

  const loud = upsert({ state: "dismissed", dismissedAtSeverity: "low" });
  const e3 = [];
  applyBrandSubdomains({
    upserts: [loud],
    events: e3,
    previous: [{ lookalike: loud.lookalike, dismissedAtSeverity: "low" }],
    found: new Map([[loud.lookalike, FACTS]]),
    baseline: false,
  });
  assert.equal(e3.length, 1);
  assert.equal(loud.state, "open");
});

test("upserts not in the found map are untouched", () => {
  const u = upsert({ lookalike: "acmecorp-login.com" });
  const events = [];
  applyBrandSubdomains({ upserts: [u], events, previous: [], found: new Map(), baseline: false });
  assert.equal(u.brandSubdomain, undefined);
  assert.equal(events.length, 0);
});

function crtshRow(r) {
  return {
    names: r.name_value.split("\n").map((n) => n.trim().toLowerCase()),
    notBefore: new Date(r.not_before),
    issuer: r.issuer_name,
    tbs: String(r.id),
  };
}
