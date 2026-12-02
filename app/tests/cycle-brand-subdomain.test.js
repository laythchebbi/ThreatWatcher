require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { runCycle } = require("../src/services/watch/cycle");
const { createCache } = require("../src/services/watch/providers");
const crtsh = require("./fixtures/crtsh-brand-subdomain.json");

const NOW = new Date("2026-11-29T00:00:00Z");
const LIVE = new Set(["acmecorp.sso.guide"]);

function makeFetch(log) {
  return async (url) => {
    const u = String(url);
    log.push(u);
    if (/crt\.sh/.test(u))
      return new Response(JSON.stringify(crtsh), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    return new Response("nope", { status: 404 });
  };
}

const resolver = {
  // wild-host.net answers every label: a wildcard parent, as phishing kits set up.
  resolve4: async (n) =>
    LIVE.has(n) || n.endsWith(".wild-host.net")
      ? ["1.1.1.1"]
      : Promise.reject(new Error("ENOTFOUND")),
  resolve6: async () => [],
  resolveMx: async () => [],
  resolveNs: async () => [],
  resolveTxt: async () => {
    throw new Error("ENODATA");
  },
};

const deps = (log, over = {}) => ({
  worker: { permute: async () => [] },
  resolver,
  fetchImpl: makeFetch(log),
  apiKey: "", // crt.sh only
  connect: () => {
    throw new Error("no tls in tests");
  },
  lists: { parkingNs: new Set(), cdnCidrs: [] },
  now: NOW,
  random: () => Buffer.alloc(32, 1),
  cache: createCache({ ttlMs: 6 * 3600_000 }),
  ...over,
});

async function seed(t) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "c@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acmecorp.com",
    terms: ["acme corp"],
  });
  await models.Domain.create({ userId: user._id, name: "acme-partner.com" });
  return { ...models, user, domain };
}

test("cycle stores brand-subdomain sightings and one event each", async (t) => {
  const { Sighting, Event, Domain, domain } = await seed(t);
  await runCycle(domain, deps([]));

  const s = await Sighting.findOne({
    domainId: domain._id,
    lookalike: "acmecorp.sso.guide",
  }).lean();
  assert.ok(s, "sighting stored");
  assert.equal(s.brandSubdomain.registered, "sso.guide");
  assert.deepEqual(s.brandSubdomain.words, ["sso"]);
  assert.equal(s.brandSubdomain.score, 0.9);
  assert.equal(s.severity, "high");

  const events = await Event.find({ domainId: domain._id, kind: "brand_subdomain" }).lean();
  const byName = new Map(events.map((e) => [e.payload.lookalike, e]));
  assert.equal(byName.get("acmecorp.sso.guide").severity, "high");
  assert.equal(byName.get("acmecorp.sso.guide").payload.baseline, true, "first cycle is baseline");
  assert.ok(byName.get("acmecorp.sso.guide").sightingId, "event points at its sighting");
  assert.equal(byName.get("acmecorp.randomshop.com").severity, "low");
  assert.equal(byName.has("acmecorp-login.com"), false, "ordinary lookalikes get no such event");

  // Second cycle: nothing new.
  await runCycle(
    await Domain.findById(domain._id),
    deps([], { now: new Date(NOW.getTime() + 6 * 3600_000) })
  );
  assert.equal(
    await Event.countDocuments({ domainId: domain._id, kind: "brand_subdomain" }),
    events.length
  );
});

test("SaaS tenants and the owner's other domains never become sightings", async (t) => {
  const { Sighting, domain } = await seed(t);
  await runCycle(domain, deps([]));
  const names = (await Sighting.find({ domainId: domain._id }).lean()).map((s) => s.lookalike);
  for (const n of ["acmecorp.okta.com", "acmecorp.my.salesforce.com", "acmecorp.acme-partner.com"])
    assert.equal(names.includes(n), false, n);
  assert.ok(names.includes("acmecorp-login.com"), "ordinary CT lookalikes still arrive");
});

test("a wildcard parent does not hide a brand subdomain from DNS", async (t) => {
  const { Sighting, domain } = await seed(t);
  await runCycle(domain, deps([]));
  const s = await Sighting.findOne({
    domainId: domain._id,
    lookalike: "acmecorp.wild-host.net",
  }).lean();
  assert.equal(s.dns.resolves, true);
  assert.equal(s.brandSubdomain.registered, "wild-host.net");
});
