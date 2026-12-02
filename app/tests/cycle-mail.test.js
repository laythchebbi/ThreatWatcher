require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { runCycle } = require("../src/services/watch/cycle");
const { createCache } = require("../src/services/watch/providers");

const NOW = new Date("2026-11-29T00:00:00Z");
const ATTACKER = "aaaaaaaa-1111-2222-3333-444444444444";
const OWN = "cccccccc-1111-2222-3333-444444444444";
const OIDC =
  /^https:\/\/login\.microsoftonline\.com\/([^/]+)\/v2\.0\/\.well-known\/openid-configuration$/;

/** DNS: the lookalikes resolve and publish mail records; the login host is public. */
function makeResolver(txt) {
  return {
    resolve4: async (n) =>
      [
        "acme-c0rp.com",
        "acme-corp-mail.com",
        "acme-corp.com",
        "login.microsoftonline.com",
      ].includes(n)
        ? ["20.190.151.68"]
        : Promise.reject(new Error("ENOTFOUND")),
    resolve6: async () => [],
    resolveMx: async () => [],
    resolveNs: async () => ["ns1.example.net"],
    resolveTxt: async (n) => {
      if (n in txt) return txt[n].map((s) => [s]);
      throw new Error("ENODATA");
    },
    resolveCname: async () => {
      throw new Error("ENODATA");
    },
  };
}

/** fetch: every provider answers 404 except the tenant lookup. */
function makeFetch(log, tenants) {
  return async (url) => {
    const u = String(url);
    log.push(u);
    const m = u.match(OIDC);
    if (m) {
      const t = tenants[decodeURIComponent(m[1])];
      if (t)
        return new Response(
          JSON.stringify({ issuer: `https://login.microsoftonline.com/${t}/v2.0` }),
          { status: 200 }
        );
      return new Response('{"error":"invalid_tenant","error_description":"AADSTS90002"}', {
        status: 400,
      });
    }
    return new Response("nope", { status: 404 });
  };
}

const TXT = {
  "acme-c0rp.com": ["v=spf1 include:spf.protection.outlook.com -all"],
  "acme-corp-mail.com": ["v=spf1 include:_spf.google.com ~all"],
  "_dmarc.acme-c0rp.com": ["v=DMARC1; p=none"],
};

function deps(log, { names = ["acme-c0rp.com"], tenants = {}, now = NOW, txt = TXT } = {}) {
  return {
    worker: { permute: async () => names },
    resolver: makeResolver(txt),
    fetchImpl: makeFetch(log, tenants),
    apiKey: "k",
    connect: () => {
      throw new Error("no tls in tests");
    },
    lists: { parkingNs: new Set(), cdnCidrs: [] },
    now,
    random: () => Buffer.alloc(32, 1),
    cache: createCache({ ttlMs: 6 * 3600_000 }),
  };
}

async function seed(t) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "m@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    baselineDoneAt: new Date("2026-11-01T00:00:00Z"),
  });
  return { ...models, user, domain };
}

const oidcCalls = (log) => log.filter((u) => OIDC.test(u));

test("the cycle stores mail facts and raises mail_ready", async (t) => {
  const { Sighting, Event, domain } = await seed(t);
  const log = [];
  await runCycle(domain, deps(log, { tenants: { "acme-c0rp.com": ATTACKER } }));
  const s = await Sighting.findOne({ domainId: domain._id, lookalike: "acme-c0rp.com" }).lean();
  assert.equal(s.mail.ready, true);
  assert.deepEqual(s.mail.spf.providers, ["microsoft"]);
  assert.equal(s.mail.dmarc.present, true);
  assert.equal(s.mail.m365.tenantId, ATTACKER);
  assert.deepEqual(s.mail.providers, ["microsoft"]);
  const ev = await Event.findOne({ domainId: domain._id, kind: "mail_ready" }).lean();
  assert.ok(ev, "mail_ready raised");
  assert.equal(ev.severity, "high");
  assert.equal(ev.payload.mail.tenantId, ATTACKER);
  assert.equal(String(ev.sightingId), String(s._id));
  assert.equal(s.severity, "high");
  assert.ok(
    oidcCalls(log).some((u) => u.includes("/acme-corp.com/")),
    "the customer's own tenant is looked up too"
  );
});

test("two lookalikes in one tenant form a campaign and raise each other", async (t) => {
  const { Event, domain } = await seed(t);
  const log = [];
  await runCycle(
    domain,
    deps(log, {
      names: ["acme-c0rp.com", "acme-corp-mail.com"],
      tenants: { "acme-c0rp.com": ATTACKER, "acme-corp-mail.com": ATTACKER },
    })
  );
  const evs = await Event.find({ domainId: domain._id, kind: "mail_ready" }).lean();
  assert.equal(evs.length, 2);
  const byName = Object.fromEntries(evs.map((e) => [e.payload.lookalike, e.severity]));
  assert.equal(byName["acme-c0rp.com"], "critical", "high + shared tenant");
});

test("a lookalike stored under another protected domain counts toward the campaign", async (t) => {
  const { Sighting, Domain, Event, User, user, domain } = await seed(t);
  const other = await Domain.create({ userId: user._id, name: "acme.net" });
  await Sighting.create({
    userId: user._id,
    domainId: other._id,
    lookalike: "acme-net-billing.com",
    mail: { ready: true, m365: { tenantId: ATTACKER } },
  });
  // Someone else's sighting in the same tenant must not count.
  const stranger = await User.create({ email: "s@example.com", passwordHash: "x" });
  await Sighting.create({
    userId: stranger._id,
    domainId: other._id,
    lookalike: "acme-c0rp.org",
    mail: { ready: true, m365: { tenantId: ATTACKER } },
  });
  await runCycle(domain, deps([], { tenants: { "acme-c0rp.com": ATTACKER } }));
  const ev = await Event.findOne({ domainId: domain._id, kind: "mail_ready" }).lean();
  assert.equal(ev.severity, "critical");
});

test("a lookalike in the customer's own tenant is theirs: ignored and silent", async (t) => {
  const { Sighting, Event, domain } = await seed(t);
  await runCycle(domain, deps([], { tenants: { "acme-c0rp.com": OWN, "acme-corp.com": OWN } }));
  const s = await Sighting.findOne({ domainId: domain._id, lookalike: "acme-c0rp.com" }).lean();
  assert.equal(s.state, "ignored");
  assert.equal(s.mail.ownTenant, true);
  assert.equal(await Event.countDocuments({ domainId: domain._id, sightingId: s._id }), 0);
});

test("mail signals are rechecked after a day, not before", async (t) => {
  const { Domain, Event, domain } = await seed(t);
  const tenants = { "acme-c0rp.com": ATTACKER };
  await runCycle(domain, deps([], { tenants }));
  const hourLater = [];
  await runCycle(
    await Domain.findById(domain._id),
    deps(hourLater, { tenants, now: new Date(NOW.getTime() + 3600_000) })
  );
  assert.equal(
    oidcCalls(hourLater).filter((u) => u.includes("acme-c0rp")).length,
    0,
    "no lookalike tenant fetch within a day, even with a cold cache"
  );
  const dayLater = [];
  await runCycle(
    await Domain.findById(domain._id),
    deps(dayLater, { tenants, now: new Date(NOW.getTime() + 25 * 3600_000) })
  );
  assert.equal(oidcCalls(dayLater).filter((u) => u.includes("acme-c0rp")).length, 1);
  assert.equal(
    await Event.countDocuments({ kind: "mail_ready", "payload.lookalike": "acme-c0rp.com" }),
    1,
    "mail_ready fires once"
  );
});
