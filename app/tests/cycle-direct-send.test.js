require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { runCycle } = require("../src/services/watch/cycle");
const { createCache } = require("../src/services/watch/providers");

const NOW = new Date("2026-11-29T00:00:00Z");
const TENANT = "11111111-2222-3333-4444-555555555555";

function makeFetch(log, { oidcFails = false } = {}) {
  return async (url) => {
    const u = String(url);
    log.push(u);
    if (u.startsWith("https://login.microsoftonline.com/")) {
      if (oidcFails) throw new Error("login.microsoftonline.com unreachable");
      return new Response(
        JSON.stringify({
          issuer: `https://login.microsoftonline.com/${TENANT}/v2.0`,
          cloud_instance_name: "microsoftonline.com",
          tenant_region_scope: "NA",
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
    return new Response("nope", { status: 404 });
  };
}

const resolver = {
  resolve4: async () => Promise.reject(new Error("ENOTFOUND")),
  resolve6: async () => [],
  resolveMx: async (n) =>
    n === "acme-corp.com" ? [{ exchange: "mx1.gateway.example", priority: 10 }] : [],
  resolveNs: async () => [],
  resolveTxt: async (name) => {
    const table = {
      "acme-corp.com": ["v=spf1 include:spf.protection.outlook.com -all"],
      "_dmarc.acme-corp.com": ["v=DMARC1; p=quarantine"],
    };
    if (name in table) return table[name].map((s) => [s]);
    const err = /** @type {Error & {code?: string}} */ (new Error("ENODATA"));
    err.code = "ENODATA";
    throw err;
  },
};

const deps = (log, over = {}) => ({
  worker: { permute: async () => [] },
  resolver,
  fetchImpl: makeFetch(log, over),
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

async function seed(t) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "ds@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  return { ...models, user, domain };
}

test("a cycle stores the Direct Send exposure on the domain", async (t) => {
  const { Domain, domain } = await seed(t);
  const log = [];
  await runCycle(domain, deps(log));
  const d = await Domain.findById(domain._id).lean();
  assert.equal(d.directSend.status, "exposed");
  assert.deepEqual(d.directSend.mx, ["mx1.gateway.example"]);
  assert.equal(d.directSend.mxMicrosoft, false);
  assert.equal(d.directSend.tenant.state, "tenant");
  assert.equal(d.directSend.tenant.tenantId, TENANT);
  assert.equal(d.directSend.dmarc.policy, "quarantine");
  assert.equal(d.directSend.checkedAt.getTime(), NOW.getTime());
  assert.equal(log.filter((u) => u.includes("login.microsoftonline.com/acme-corp.com/")).length, 1);
});

test("the Direct Send check runs weekly, not every cycle", async (t) => {
  const { Domain, domain } = await seed(t);
  const log = [];
  await runCycle(domain, deps(log));
  await runCycle(
    await Domain.findById(domain._id),
    deps(log, { now: new Date(NOW.getTime() + 6 * 3600_000) })
  );
  const oidc = () => log.filter((u) => u.startsWith("https://login.microsoftonline.com/")).length;
  assert.equal(oidc(), 1);
  await runCycle(
    await Domain.findById(domain._id),
    deps(log, { now: new Date(NOW.getTime() + 8 * 86400_000) })
  );
  assert.equal(oidc(), 2);
  const d = await Domain.findById(domain._id).lean();
  assert.ok(d.directSend.checkedAt > NOW);
});

test("an unreachable sign-in endpoint stores unknown and the cycle finishes", async (t) => {
  const { Domain, domain } = await seed(t);
  await runCycle(domain, deps([], { oidcFails: true }));
  const d = await Domain.findById(domain._id).lean();
  assert.equal(d.directSend.status, "unknown");
  assert.equal(d.directSend.tenant.state, "unknown");
  assert.ok(d.lastWatchedAt, "the cycle still completed");
  assert.ok(d.posture && d.posture.grade, "posture still ran");
});
