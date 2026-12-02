require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const {
  applyTriage,
  hideOpen,
  releaseRule,
  releaseListed,
  previewRule,
} = require("../src/services/triage/apply");
const { rate, unrate, queue } = require("../src/services/triage/ratings");
const { parseRule } = require("../src/services/triage/rules");
const { runCycle } = require("../src/services/watch/cycle");

const NOW = new Date("2026-11-29T00:00:00Z");

async function seed(t) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "t@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    ownRdap: { registrar: "Example Registrar, Inc.", ns: ["ns1.ourdns.net"] },
  });
  const mk = (lookalike, over = {}) =>
    models.Sighting.create({
      userId: user._id,
      domainId: domain._id,
      lookalike,
      severity: "medium",
      similarity: 0.8,
      dns: { resolves: true, a: ["1.1.1.1"], mx: [], ns: [] },
      ...over,
    });
  return { ...models, user, domain, mk };
}

const rule = (over) => ({ ...parseRule(over).rule });

test("applyTriage hides matching open sightings and drops their events", async (t) => {
  const { TriageRule, ListedDomain, Rating, user, domain } = await seed(t);
  await TriageRule.create({
    userId: user._id,
    ...rule({ field: "nameserver", value: "ourdns.net" }),
  });
  await ListedDomain.create({ userId: user._id, name: "acme-partner.com", kind: "partner" });
  await Rating.create({
    userId: user._id,
    domainId: domain._id,
    sightingId: domain._id, // any id; ratings match by domain and name here
    lookalike: "acme-corp.net",
    label: "confirmed",
    reason: "phishing",
  });
  const base = {
    state: "open",
    dns: { resolves: true, a: ["1.1.1.1"], mx: [], ns: ["ns1.ourdns.net"] },
  };
  const upserts = [
    { lookalike: "acme-c0rp.com", ...base },
    { lookalike: "shop.acme-partner.com", ...base, dns: { resolves: true, a: [], mx: [], ns: [] } },
    { lookalike: "acme-corp.net", ...base }, // confirmed: never hidden
    { lookalike: "acme-corp.org", ...base, state: "dismissed" }, // the customer's own call
    { lookalike: "acme-corp.info", ...base, suppressed: { by: "rule" } }, // reopened by hand
    { lookalike: "acme-corp.biz", state: "open", dns: { resolves: true, a: [], mx: [], ns: [] } },
  ];
  const events = upserts.map((u) => ({
    lookalike: u.lookalike,
    kind: "dns_live",
    severity: "medium",
  }));
  events.push({ kind: "posture_weak", severity: "low" });
  const out = await applyTriage(domain, { upserts, events }, { now: NOW });
  const byName = Object.fromEntries(out.upserts.map((u) => [u.lookalike, u]));
  assert.equal(byName["acme-c0rp.com"].state, "ignored");
  assert.equal(byName["acme-c0rp.com"].suppressed.by, "rule");
  assert.equal(byName["acme-c0rp.com"].suppressed.value, "ourdns.net");
  assert.equal(byName["shop.acme-partner.com"].suppressed.by, "partner");
  assert.equal(byName["acme-corp.net"].state, "open");
  assert.equal(byName["acme-corp.org"].state, "dismissed");
  assert.equal(byName["acme-corp.info"].state, "open");
  assert.equal(byName["acme-corp.biz"].state, "open");
  assert.deepEqual(
    out.events.map((e) => e.lookalike || e.kind),
    ["acme-corp.net", "acme-corp.org", "acme-corp.info", "acme-corp.biz", "posture_weak"]
  );
  assert.equal(out.hidden, 2);
});

test("applyTriage is a no-op without rules or lists", async (t) => {
  const { domain } = await seed(t);
  const diffed = {
    upserts: [{ lookalike: "a.com", state: "open" }],
    events: [{ lookalike: "a.com" }],
  };
  const out = await applyTriage(domain, diffed, { now: NOW });
  assert.equal(out.upserts[0].state, "open");
  assert.equal(out.events.length, 1);
});

test("hideOpen applies a new rule to open sightings; releaseRule brings them back", async (t) => {
  const { TriageRule, Sighting, user, mk } = await seed(t);
  const a = await mk("acme-c0rp.com", { rdap: { registrar: "Bad Reg LLC" } });
  const b = await mk("acme-corp.net", { rdap: { registrar: "Bad Reg LLC" }, state: "dismissed" });
  await mk("acme-corp.org", { rdap: { registrar: "Other" } });
  const r = await TriageRule.create({
    userId: user._id,
    ...rule({ field: "registrar", value: "Bad Reg, LLC" }),
  });
  assert.equal(await hideOpen(user._id, NOW), 1);
  const hidden = await Sighting.findById(a._id).lean();
  assert.equal(hidden.state, "ignored");
  assert.equal(String(hidden.suppressed.ruleId), String(r._id));
  assert.equal((await Sighting.findById(b._id)).state, "dismissed");
  await TriageRule.deleteOne({ _id: r._id });
  assert.equal(await releaseRule(user._id, r._id), 1);
  const back = await Sighting.findById(a._id).lean();
  assert.equal(back.state, "open");
  assert.equal(back.suppressed, undefined);
});

test("releaseListed reopens what a list entry hid", async (t) => {
  const { ListedDomain, Sighting, user, mk } = await seed(t);
  const s = await mk("login.acme.de");
  await ListedDomain.create({ userId: user._id, name: "acme.de", kind: "owned" });
  assert.equal(await hideOpen(user._id, NOW), 1);
  assert.equal((await Sighting.findById(s._id)).suppressed.by, "owned");
  await ListedDomain.deleteOne({ userId: user._id, name: "acme.de" });
  assert.equal(await releaseListed(user._id, "acme.de"), 1);
  assert.equal((await Sighting.findById(s._id)).state, "open");
});

test("previewRule shows the past sightings a rule would have hidden", async (t) => {
  const { Event, user, domain, mk } = await seed(t);
  const a = await mk("acme-c0rp.com", {
    dns: { resolves: true, a: ["203.0.113.5"], mx: [], ns: [] },
  });
  const b = await mk("acme-corp.net", {
    state: "dismissed",
    severity: "high",
    dns: { resolves: true, a: ["203.0.113.9"], mx: [], ns: [] },
  });
  await mk("acme-corp.org", { dns: { resolves: true, a: ["198.51.100.1"], mx: [], ns: [] } });
  for (const s of [a, a, b])
    await Event.create({
      userId: user._id,
      domainId: domain._id,
      sightingId: s._id,
      kind: "dns_live",
      severity: "medium",
    });
  await rate(user, b, domain, { label: "confirmed", reason: "phishing" }, { now: NOW });
  const p = await previewRule(user._id, rule({ field: "ip", value: "203.0.113.0/24" }));
  assert.equal(p.total, 2);
  assert.equal(p.events, 3);
  assert.equal(p.openNow, 1);
  assert.equal(p.confirmed, 1);
  assert.deepEqual(
    p.rows.map((r) => r.lookalike),
    ["acme-corp.net", "acme-c0rp.com"]
  );
  assert.equal(p.rows[0].domainName, "acme-corp.com");
  assert.equal(p.rows[0].rating, "confirmed");
  assert.equal(p.rows[1].events, 2);
});

test("rate dismisses with a reason, stores the features, and retrains", async (t) => {
  const { Sighting, Rating, TriageModel, user, domain, mk } = await seed(t);
  const s = await mk("acme-c0rp.com", {
    severity: "high",
    http: { status: 200, hasPasswordForm: true },
  });
  await rate(user, s, domain, { label: "dismissed", reason: "partner" }, { now: NOW });
  const after = await Sighting.findById(s._id);
  assert.equal(after.state, "dismissed");
  assert.equal(after.dismissedAtSeverity, "high");
  const r = await Rating.findOne({ sightingId: s._id }).lean();
  assert.equal(r.reason, "partner");
  assert.equal(r.features.passwordForm, 1);
  assert.equal(r.features.pageLive, 1);
  const m = await TriageModel.findOne({ userId: user._id }).lean();
  assert.equal(m.status, "learning");
  assert.equal(m.n, 1);
  // A second rating replaces the first.
  await rate(user, after, domain, { label: "confirmed", reason: "phishing" }, { now: NOW });
  assert.equal(await Rating.countDocuments({ sightingId: s._id }), 1);
  assert.equal((await Sighting.findById(s._id)).state, "open");
});

test("rate refuses a reason that does not belong to the label", async (t) => {
  const { user, domain, mk } = await seed(t);
  const s = await mk("acme-c0rp.com");
  await assert.rejects(
    rate(user, s, domain, { label: "confirmed", reason: "partner" }),
    /rating_reason/
  );
  await assert.rejects(rate(user, s, domain, { label: "maybe", reason: "x" }), /rating_label/);
});

test("confirming a hidden sighting brings it back; unrate reopens a dismissed one", async (t) => {
  const { Sighting, Rating, user, domain, mk } = await seed(t);
  const hidden = await mk("acme-c0rp.com", {
    state: "ignored",
    suppressed: { by: "rule", value: "x" },
  });
  await rate(user, hidden, domain, { label: "confirmed", reason: "brand_abuse" });
  const back = await Sighting.findById(hidden._id).lean();
  assert.equal(back.state, "open");
  assert.equal(back.suppressed, undefined);
  const d = await mk("acme-corp.net");
  await rate(user, d, domain, { label: "dismissed", reason: "unrelated" });
  await unrate(user._id, await Sighting.findById(d._id));
  assert.equal((await Sighting.findById(d._id)).state, "open");
  assert.equal(await Rating.countDocuments({ sightingId: d._id }), 0);
});

test("after enough ratings the model is ready and the queue is scored with reasons", async (t) => {
  const { TriageModel, user, domain, mk } = await seed(t);
  for (let i = 0; i < 6; i++) {
    const bad = await mk(`acme-login${i}.com`, { http: { status: 200, hasPasswordForm: true } });
    await rate(user, bad, domain, { label: "confirmed", reason: "phishing" });
    const ok = await mk(`acme-parked${i}.com`, { infra: { parked: true } });
    await rate(user, ok, domain, { label: "dismissed", reason: "parked" });
  }
  const m = await TriageModel.findOne({ userId: user._id }).lean();
  assert.equal(m.status, "ready");
  assert.equal(m.n, 12);
  assert.ok(m.weights.passwordForm > 0);
  await mk("acme-new-login.com", { http: { status: 200, hasPasswordForm: true } });
  await mk("acme-new-parked.com", { infra: { parked: true } });
  const q = await queue(user._id);
  assert.equal(q.model.status, "ready");
  const names = q.rows.map((r) => r.sighting.lookalike);
  assert.deepEqual(names.slice(0, 2), ["acme-new-login.com", "acme-new-parked.com"]);
  const top = q.rows[0];
  assert.ok(top.score.p > 0.8);
  // A live page and a password form always came together here, so they share the weight.
  assert.ok(["passwordForm", "pageLive"].includes(top.score.contributions[0].key));
  // Rated sightings carry their rating.
  assert.ok(q.rows.some((r) => r.rating && r.rating.label === "confirmed"));
});

test("the watch cycle hides a new lookalike a rule covers and raises no event for it", async (t) => {
  const { TriageRule, Sighting, Event, Domain, user, domain } = await seed(t);
  await TriageRule.create({ userId: user._id, ...rule({ field: "ip", value: "5.5.5.5" }) });
  const deps = (table, now) => ({
    worker: { permute: async () => ["acme-c0rp.com", "acme-corp-login.com"] },
    resolver: {
      resolve4: async (n) => {
        if (n in table) return table[n];
        throw new Error("ENOTFOUND");
      },
      resolveMx: async () => [],
      resolveNs: async () => [],
    },
    fetchImpl: async () => {
      throw new Error("no network in tests");
    },
    lists: { parkingNs: new Set(), cdnCidrs: [] },
    now,
    random: () => Buffer.alloc(32, 1),
  });
  await runCycle(domain, deps({ "acme-c0rp.com": ["1.1.1.1"] }, NOW));
  const later = new Date(NOW.getTime() + 6 * 3600_000);
  await runCycle(
    await Domain.findById(domain._id),
    deps({ "acme-c0rp.com": ["1.1.1.1"], "acme-corp-login.com": ["5.5.5.5"] }, later)
  );
  const s = await Sighting.findOne({ lookalike: "acme-corp-login.com" }).lean();
  assert.equal(s.state, "ignored");
  assert.equal(s.suppressed.by, "rule");
  const its = await Event.countDocuments({ sightingId: s._id, at: later });
  assert.equal(its, 0);
  assert.equal((await Sighting.findOne({ lookalike: "acme-c0rp.com" })).state, "open");
});
