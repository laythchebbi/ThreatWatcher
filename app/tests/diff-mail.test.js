require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { diffDomain } = require("../src/services/watch/diff");

const TENANT = "11111111-2222-3333-4444-555555555555";
const now = new Date("2026-11-29T00:00:00Z");
const emptyLists = { parkingNs: new Set(), cdnCidrs: [] };
const live = () => ({ a: ["1.1.1.1"], mx: [], ns: ["ns1.example.net"] });
const base = {
  domain: { name: "acme-corp.com" },
  lists: emptyLists,
  now,
  baseline: false,
  previous: [],
  candidates: [],
  certs: new Map(),
  pages: new Map(),
  rdap: new Map(),
  ownRdap: null,
};
const mailFacts = (over = {}) => ({
  checkedAt: now,
  ready: true,
  providers: ["microsoft"],
  spf: { present: true, nullPolicy: false, providers: ["microsoft"], includes: [] },
  dmarc: { present: false, policy: null },
  dkim: { selectors: [], providers: [] },
  verifications: [],
  m365: { tenantId: TENANT, region: "NA" },
  ...over,
});
const prevSighting = (over = {}) => ({
  lookalike: "acme-c0rp.com",
  firstSeenAt: new Date("2026-11-01T00:00:00Z"),
  lastSeenAt: new Date("2026-11-28T00:00:00Z"),
  baseline: false,
  inactive: false,
  dnsMisses: 0,
  dns: { resolves: true, ...live() },
  infra: { parked: false, cdn: false },
  similarity: 0.9,
  punycode: false,
  substring: false,
  state: "open",
  severity: "medium",
  ...over,
});
const kinds = (events) => events.map((e) => e.kind);

test("a ready lookalike stores its facts and raises mail_ready once", () => {
  const first = diffDomain({
    ...base,
    previous: [prevSighting()],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([["acme-c0rp.com", mailFacts()]]),
  });
  const ev = first.events.find((e) => e.kind === "mail_ready");
  assert.ok(ev, kinds(first.events).join(","));
  assert.equal(ev.severity, "high");
  assert.deepEqual(ev.payload.mail, { providers: ["microsoft"], tenantId: TENANT });
  const up = first.upserts[0];
  assert.equal(up.mail.ready, true);
  assert.equal(up.mail.m365.tenantId, TENANT);
  assert.equal(up.severity, "high");

  const second = diffDomain({
    ...base,
    previous: [up],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([["acme-c0rp.com", mailFacts()]]),
  });
  assert.deepEqual(kinds(second.events), []);
});

test("not ready stores the facts and raises nothing", () => {
  const r = diffDomain({
    ...base,
    previous: [prevSighting()],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([
      [
        "acme-c0rp.com",
        mailFacts({
          ready: false,
          providers: [],
          spf: { present: true, nullPolicy: true, providers: [], includes: [] },
          m365: { tenantId: null, region: null },
        }),
      ],
    ]),
  });
  assert.deepEqual(kinds(r.events), []);
  assert.equal(r.upserts[0].mail.ready, false);
});

test("a shared tenant raises mail_ready one level and the campaign size is not stored", () => {
  const r = diffDomain({
    ...base,
    previous: [prevSighting()],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([["acme-c0rp.com", { ...mailFacts(), campaignSize: 3 }]]),
  });
  assert.equal(r.events.find((e) => e.kind === "mail_ready").severity, "critical");
  assert.equal("campaignSize" in r.upserts[0].mail, false);
});

test("a failed tenant lookup keeps the previous tenant and stays quiet", () => {
  const prev = prevSighting({ mail: mailFacts({ spf: { providers: [] } }) });
  const r = diffDomain({
    ...base,
    previous: [prev],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([
      [
        "acme-c0rp.com",
        mailFacts({
          ready: false,
          providers: [],
          spf: { present: false, nullPolicy: false, providers: [], includes: [] },
          m365: { tenantId: null, region: null, error: "ETIMEDOUT" },
        }),
      ],
    ]),
  });
  const m = r.upserts[0].mail;
  assert.equal(m.m365.tenantId, TENANT);
  assert.equal(m.m365.error, "ETIMEDOUT");
  assert.equal(m.ready, true);
  assert.ok(m.providers.includes("microsoft"));
  assert.deepEqual(kinds(r.events), []);
});

test("an old registration keeps mail_ready low", () => {
  const prev = prevSighting({
    rdap: { registeredAt: new Date("2019-01-01T00:00:00Z"), registrar: "X", ns: [] },
  });
  const r = diffDomain({
    ...base,
    previous: [prev],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([["acme-c0rp.com", mailFacts()]]),
  });
  assert.equal(r.events.find((e) => e.kind === "mail_ready").severity, "low");
});

test("a parked lookalike still raises mail_ready at full severity", () => {
  const lists = { parkingNs: new Set(["ns1.example.net"]), cdnCidrs: [] };
  const r = diffDomain({
    ...base,
    lists,
    previous: [prevSighting()],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([["acme-c0rp.com", mailFacts()]]),
  });
  assert.equal(r.upserts[0].infra.parked, true, "fixture is parked");
  assert.equal(r.events.find((e) => e.kind === "mail_ready").severity, "high");
});

test("mail_ready on the baseline cycle is tagged baseline", () => {
  const r = diffDomain({
    ...base,
    baseline: true,
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([["acme-c0rp.com", mailFacts()]]),
  });
  assert.equal(r.events.find((e) => e.kind === "mail_ready").payload.baseline, true);
});

test("an ignored (defensive) sighting stores mail facts but raises nothing", () => {
  const r = diffDomain({
    ...base,
    previous: [prevSighting({ state: "ignored" })],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([["acme-c0rp.com", mailFacts()]]),
  });
  assert.deepEqual(kinds(r.events), []);
  assert.equal(r.upserts[0].mail.ready, true);
});

test("a skipped tenant lookup also keeps the previous tenant", () => {
  const prev = prevSighting({ mail: mailFacts() });
  const r = diffDomain({
    ...base,
    previous: [prev],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([
      [
        "acme-c0rp.com",
        mailFacts({
          ready: false,
          providers: [],
          spf: { present: false, nullPolicy: false, providers: [], includes: [] },
          m365: { tenantId: null, region: null, skipped: true },
        }),
      ],
    ]),
  });
  assert.equal(r.upserts[0].mail.m365.tenantId, TENANT);
  assert.deepEqual(kinds(r.events), []);
});

test("a lookalike in the customer's own tenant is ignored once, and a reopen sticks", () => {
  const first = diffDomain({
    ...base,
    previous: [prevSighting()],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([["acme-c0rp.com", mailFacts()]]),
    ownTenantId: TENANT,
  });
  assert.equal(first.upserts[0].state, "ignored");
  assert.equal(first.upserts[0].mail.ownTenant, true);
  assert.deepEqual(kinds(first.events), []);
  const reopened = { ...first.upserts[0], state: "open" };
  const later = diffDomain({
    ...base,
    previous: [reopened],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([["acme-c0rp.com", mailFacts()]]),
    ownTenantId: TENANT,
  });
  assert.equal(later.upserts[0].state, "open");
});

test("the own-tenant flag survives a check that did not look the tenant up again", () => {
  const prev = prevSighting({ state: "ignored", mail: mailFacts({ ownTenant: true }) });
  const r = diffDomain({
    ...base,
    previous: [prev],
    observed: new Map([["acme-c0rp.com", live()]]),
    mail: new Map([
      ["acme-c0rp.com", mailFacts({ m365: { tenantId: null, region: null, skipped: true } })],
    ]),
  });
  assert.equal(r.upserts[0].mail.ownTenant, true);
  assert.equal(r.upserts[0].mail.m365.tenantId, TENANT);
});
