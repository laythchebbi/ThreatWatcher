require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { withDb } = require("./helpers/db");
const { runCycle } = require("../src/services/watch/cycle");
const { createCache } = require("../src/services/watch/providers");
const rdapFixture = require("./fixtures/rdap-acme-c0rp.json");

const NOW = new Date("2026-11-29T00:00:00Z");
const login = fs.readFileSync(path.join(__dirname, "fixtures/page-login.html"), "utf8");

function makeFetch(log) {
  return async (url) => {
    const u = String(url);
    log.push(u);
    if (/certspotter|crt\.sh/.test(u))
      return new Response("[]", { status: 200, headers: { "content-type": "application/json" } });
    if (/rdap\.org\/domain\//.test(u))
      return new Response(JSON.stringify(rdapFixture), { status: 200 });
    if (/^https?:\/\/northwind-paper-billing\.com\//.test(u))
      return new Response(login, { status: 200, headers: { "content-type": "text/html" } });
    return new Response("nope", { status: 404 });
  };
}

const live = new Set(["northwind-paper-billing.com", "northwind-paper.com"]);
const resolver = {
  resolve4: async (n) => (live.has(n) ? ["1.1.1.1"] : Promise.reject(new Error("ENOTFOUND"))),
  resolve6: async () => [],
  resolveMx: async (n) =>
    n === "northwind-paper-billing.com" ? [{ exchange: "mx.billing.example", priority: 10 }] : [],
  resolveNs: async () => ["ns1.example.net"],
  resolveTxt: async (name) => {
    if (name === "northwind-paper.com" || name === "_dmarc.northwind-paper.com")
      return [["v=spf1 -all"]];
    throw new Error("ENODATA");
  },
};

const deps = (log, over = {}) => ({
  worker: { permute: async () => ["northwind-paper-billing.com", "northwlnd-paper.com"] },
  resolver,
  fetchImpl: makeFetch(log),
  apiKey: "k",
  connect: () => {
    throw new Error("no tls in tests");
  },
  lists: { parkingNs: new Set(), cdnCidrs: [] },
  now: NOW,
  random: () => Buffer.alloc(32, 1),
  cache: createCache({ ttlMs: 6 * 3600_000 }),
  ...over,
});

async function seed(t, kind) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "f@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "northwind-paper.com",
    kind,
    baselineDoneAt: new Date(NOW.getTime() - 86400_000),
    hibp: { apiKey: "key123" },
  });
  await models.DarkwebPage.create({
    sourceUrl: "http://s.onion",
    pageUrl: "http://s.onion/p",
    title: "dump",
    body: "northwind-paper.com creds",
    crawledAt: new Date(NOW.getTime() - 1000),
  });
  return { ...models, user, domain };
}

test("a supplier domain gets lookalike detection but no posture and no leak sources", async (t) => {
  const { Domain, Sighting, Event, Mention, domain } = await seed(t, "supplier");
  const log = [];
  await runCycle(domain, deps(log));
  const s = await Sighting.findOne({ lookalike: "northwind-paper-billing.com" });
  assert.ok(s, "the lookalike was found");
  assert.equal(s.dns.resolves, true);
  const d = await Domain.findById(domain._id);
  assert.equal(d.posture?.grade, undefined, "no posture for a supplier");
  assert.equal(await Mention.countDocuments({ domainId: domain._id }), 0, "no leak mentions");
  assert.equal(log.filter((u) => /haveibeenpwned/.test(u)).length, 0, "HIBP never called");
  const events = await Event.find({ domainId: domain._id }).lean();
  assert.ok(events.length > 0);
  assert.ok(
    events.every((e) => e.audience === "finance"),
    "every event is for finance"
  );
  assert.ok(!events.some((e) => e.kind === "posture_weak" || e.kind === "leak_mention"));
});

test("an own domain keeps posture and its events carry no finance audience", async (t) => {
  const { Domain, Event, domain } = await seed(t);
  await runCycle(domain, deps([]));
  const d = await Domain.findById(domain._id);
  assert.equal(d.kind, "own", "kind defaults to own");
  assert.ok(d.posture?.grade, "posture checked");
  const events = await Event.find({ domainId: domain._id }).lean();
  assert.ok(events.length > 0);
  assert.ok(events.every((e) => e.audience === undefined));
});
