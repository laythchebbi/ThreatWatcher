require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { mapEvidence } = require("../src/services/dossier/elements");

const DAY = 24 * 3600_000;
const reg = new Date("2026-11-01T10:00:00Z");

const domain = { name: "acme-corp.com", terms: ["acme bank"] };

/** A lookalike that has everything: login clone, MX, early certificate. */
function phishing(over = {}) {
  return {
    _id: "s1",
    lookalike: "acme-c0rp.com",
    similarity: 0.92,
    punycode: false,
    substring: false,
    firstSeenAt: new Date("2026-11-02T00:00:00Z"),
    dns: { resolves: true, a: ["203.0.113.7"], mx: ["mx.acme-c0rp.com"], ns: ["ns1.host.example"] },
    infra: { parked: false, cdn: false },
    rdap: { registeredAt: reg, registrar: "Example Registrar", defensive: false },
    cert: { firstIssuedAt: new Date(reg.getTime() + 2 * DAY), issuer: "Example CA" },
    http: {
      status: 200,
      title: "Acme Corp sign in",
      hasPasswordForm: true,
      brandTermFound: true,
      similarity: 0.81,
      fetchedAt: new Date("2026-11-03T00:00:00Z"),
    },
    ...over,
  };
}

const codes = (el) => el.evidence.map((e) => e.code);
const gapCodes = (el) => el.gaps.map((g) => g.code);

test("three elements in a fixed order", () => {
  const { elements } = mapEvidence({ domain, sighting: phishing(), events: [], mentions: [] });
  assert.deepEqual(
    elements.map((e) => e.id),
    ["similar", "no_interest", "bad_faith"]
  );
});

test("element 1 uses similarity, homograph and brand-in-name evidence", () => {
  const idn = phishing({ lookalike: "xn--acm-corp-d1a.com", punycode: true, substring: false });
  const { elements } = mapEvidence({ domain, sighting: idn, events: [], mentions: [] });
  const el = elements[0];
  assert.ok(codes(el).includes("similarity_score"));
  assert.ok(codes(el).includes("idn_homograph"));
  const homo = el.evidence.find((e) => e.code === "idn_homograph");
  assert.ok(homo.vars.unicode && homo.vars.unicode !== idn.lookalike);
  // the app holds a domain name, never a trademark: the mark is always a gap
  assert.ok(gapCodes(el).includes("mark_registration"));

  const sub = phishing({ lookalike: "acme-corp-login.com", substring: true });
  const e2 = mapEvidence({ domain, sighting: sub, events: [], mentions: [] }).elements[0];
  const contains = e2.evidence.find((e) => e.code === "contains_brand");
  assert.equal(contains.vars.label, "acme-corp");
});

test("element 2 cites the login clone and always asks for the licence statement", () => {
  const { elements } = mapEvidence({ domain, sighting: phishing(), events: [], mentions: [] });
  const el = elements[1];
  assert.ok(codes(el).includes("login_clone"));
  assert.ok(codes(el).includes("page_copy"));
  assert.ok(gapCodes(el).includes("no_licence"));
  assert.ok(gapCodes(el).includes("not_known_by"));
});

test("element 2 reads a parked or empty name as context, not as proof", () => {
  const parked = phishing({
    infra: { parked: true, cdn: false },
    http: { status: 200, title: "Buy this domain", hasPasswordForm: false, brandTermFound: false },
  });
  const el = mapEvidence({ domain, sighting: parked, events: [], mentions: [] }).elements[1];
  const p = el.evidence.find((e) => e.code === "parked");
  assert.equal(p.strength, "context");
  assert.ok(!codes(el).includes("login_clone"));

  const bare = phishing({ http: {}, infra: { parked: false } });
  const b = mapEvidence({ domain, sighting: bare, events: [], mentions: [] }).elements[1];
  assert.ok(codes(b).includes("no_content"));
});

test("element 3: registration date, quick certificate, mail-ready, leak mentions", () => {
  const mentions = [
    { excerpt: "fresh logs from acme-c0rp.com panel", firstSeenAt: new Date(), source: "darkweb" },
    { excerpt: "unrelated text about acme bank", firstSeenAt: new Date(), source: "darkweb" },
  ];
  const { elements } = mapEvidence({ domain, sighting: phishing(), events: [], mentions });
  const el = elements[2];
  assert.ok(codes(el).includes("registered_on"));
  const cert = el.evidence.find((e) => e.code === "cert_soon");
  assert.equal(cert.vars.days, 2);
  assert.ok(codes(el).includes("mail_ready"));
  assert.ok(codes(el).includes("login_clone_use"));
  const leak = el.evidence.find((e) => e.code === "leak_mentions");
  assert.equal(leak.vars.count, 1, "only mentions that name the lookalike count");
  assert.ok(gapCodes(el).includes("prior_rights"));
  assert.equal(el.gaps.find((g) => g.code === "prior_rights").vars.date, "2026-11-01");
});

test("a certificate long after registration is not called quick", () => {
  const late = phishing({ cert: { firstIssuedAt: new Date(reg.getTime() + 90 * DAY) } });
  const el = mapEvidence({ domain, sighting: late, events: [], mentions: [] }).elements[2];
  assert.ok(!codes(el).includes("cert_soon"));
  assert.ok(codes(el).includes("cert_issued"));
});

test("missing RDAP turns the registration date into a gap", () => {
  const norap = phishing({ rdap: {} });
  const el = mapEvidence({ domain, sighting: norap, events: [], mentions: [] }).elements[2];
  assert.ok(!codes(el).includes("registered_on"));
  assert.ok(gapCodes(el).includes("registration_date"));
});

test("warnings: a name that looks like the customer's own, or no longer resolves", () => {
  const mine = phishing({ rdap: { defensive: true, registrar: "Same Registrar" } });
  assert.ok(
    mapEvidence({ domain, sighting: mine, events: [], mentions: [] }).warnings.includes("defensive")
  );
  const gone = phishing({ inactive: true, dns: { resolves: false, a: [], mx: [], ns: [] } });
  assert.ok(
    mapEvidence({ domain, sighting: gone, events: [], mentions: [] }).warnings.includes("inactive")
  );
});

test("the observation log lists this sighting's events oldest first", () => {
  const events = [
    { kind: "page_mimics_login", severity: "critical", at: new Date("2026-11-03T00:00:00Z") },
    { kind: "new_lookalike", severity: "low", at: new Date("2026-11-02T00:00:00Z") },
  ];
  const { log } = mapEvidence({ domain, sighting: phishing(), events, mentions: [] });
  assert.deepEqual(
    log.map((e) => e.kind),
    ["new_lookalike", "page_mimics_login"]
  );
});
