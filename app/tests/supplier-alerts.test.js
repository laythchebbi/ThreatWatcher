require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const {
  createSupplierAlertJob,
  BATCH_LISTED,
  MAX_ATTEMPTS,
} = require("../src/services/suppliers/alerts");

const NOW = new Date("2026-11-29T12:00:00Z");
const HOUR = 3600_000;

async function seed(t, { contact = "ap@acme.example" } = {}) {
  const models = await withDb(t);
  const user = await models.User.create({
    email: "it@acme.example",
    passwordHash: "x",
    ...(contact ? { financeContact: { email: contact, name: "AP" } } : {}),
  });
  const supplier = await models.Domain.create({
    userId: user._id,
    name: "northwind-paper.com",
    kind: "supplier",
    supplierName: "Northwind Paper",
  });
  const own = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  const ev = (over) =>
    models.Event.create({
      userId: user._id,
      domainId: supplier._id,
      kind: "mx_live",
      severity: "high",
      audience: "finance",
      at: new Date(NOW.getTime() - HOUR),
      payload: { lookalike: "northwind-paper-billing.com" },
      ...over,
    });
  return { ...models, user, supplier, own, ev };
}

function job(over = {}) {
  const sent = [];
  const j = createSupplierAlertJob({
    now: () => NOW,
    baseUrl: "http://localhost:3000",
    send: async (m) => {
      sent.push(m);
    },
    ...over,
  });
  return { ...j, sent };
}

test("one mail per account to the finance contact, then the events are marked sent", async (t) => {
  const { Event, User, user, ev } = await seed(t);
  await ev({});
  await ev({ kind: "page_live", severity: "critical" });
  const j = job();
  await j.tick();
  assert.equal(j.sent.length, 1);
  assert.equal(j.sent[0].to, "ap@acme.example");
  assert.match(j.sent[0].subject, /Northwind Paper/);
  assert.match(j.sent[0].text, /http:\/\/localhost:3000\/suppliers/);
  const events = await Event.find({}).lean();
  assert.ok(events.every((e) => e.alertedAt && e.financeAlert.status === "sent"));
  assert.ok(events.every((e) => e.financeAlert.to === "ap@acme.example"));
  assert.equal((await User.findById(user._id)).financeContact.lastSentAt.getTime(), NOW.getTime());
  await j.tick();
  assert.equal(j.sent.length, 1, "nothing sent twice");
});

test("baseline, low and week-old events are marked handled without mail", async (t) => {
  const { Event, ev } = await seed(t);
  await ev({ payload: { lookalike: "a.com", baseline: true } });
  await ev({ severity: "low", kind: "new_lookalike" });
  await ev({ at: new Date(NOW.getTime() - 8 * 24 * HOUR) });
  const j = job();
  await j.tick();
  assert.equal(j.sent.length, 0);
  const events = await Event.find({}).lean();
  assert.ok(events.every((e) => e.alertedAt && e.financeAlert.status === "skipped"));
});

test("the job never touches the customer's own events", async (t) => {
  const { Event, user, own } = await seed(t);
  await Event.create({ userId: user._id, domainId: own._id, kind: "mx_live", severity: "high" });
  const j = job();
  await j.tick();
  assert.equal(j.sent.length, 0);
  const e = await Event.findOne({ domainId: own._id }).lean();
  assert.equal(e.alertedAt, undefined);
  assert.equal(e.financeAlert, undefined);
});

test("without a finance contact events are held, then sent once one is set", async (t) => {
  const { Event, User, user, ev } = await seed(t, { contact: null });
  await ev({});
  const j = job();
  await j.tick();
  assert.equal(j.sent.length, 0);
  assert.equal((await Event.findOne({}).lean()).alertedAt, undefined, "held, not dropped");
  await User.updateOne({ _id: user._id }, { financeContact: { email: "ap@acme.example" } });
  await j.tick();
  assert.equal(j.sent.length, 1);
});

test(`a big batch lists ${BATCH_LISTED} events, worst first, and counts the rest`, async (t) => {
  const { Event, ev } = await seed(t);
  for (let i = 0; i < BATCH_LISTED + 5; i++)
    await ev({ severity: "medium", payload: { lookalike: `l${i}.com` } });
  await ev({ severity: "critical", payload: { lookalike: "worst.com" } });
  const j = job();
  await j.tick();
  assert.equal(j.sent.length, 1);
  assert.match(j.sent[0].text, /And 6 more\./);
  const first = j.sent[0].text.split("\n\n")[1];
  assert.match(first, /CRITICAL: worst\[\.\]com/);
  assert.equal(await Event.countDocuments({ alertedAt: null }), 0, "every event marked");
});

test("a failed send is recorded and retried, and given up after the last attempt", async (t) => {
  const { Event, User, user, ev } = await seed(t);
  await ev({});
  let fail = true;
  const sent = [];
  const j = createSupplierAlertJob({
    now: () => NOW,
    baseUrl: "http://x",
    send: async (m) => {
      if (fail) throw new Error("connection refused");
      sent.push(m);
    },
  });
  await j.tick();
  let e = await Event.findOne({}).lean();
  assert.equal(e.alertedAt, undefined);
  assert.equal(e.financeAlert.attempts, 1);
  assert.equal(e.financeAlert.error, "connection refused");
  const u = await User.findById(user._id);
  assert.equal(u.financeContact.lastError, "connection refused");
  fail = false;
  await j.tick();
  assert.equal(sent.length, 1);
  e = await Event.findOne({}).lean();
  assert.equal(e.financeAlert.status, "sent");
  assert.equal((await User.findById(user._id)).financeContact.lastError, undefined);

  await ev({});
  fail = true;
  for (let i = 0; i < MAX_ATTEMPTS; i++) await j.tick();
  const given = await Event.findOne({ "financeAlert.status": "failed" }).lean();
  assert.ok(given.alertedAt, "failed events stop being retried");
  assert.equal(given.financeAlert.attempts, MAX_ATTEMPTS);
});

test("start runs the tick on a timer and stop waits for it", async (t) => {
  const { Event, ev } = await seed(t);
  await ev({});
  const j = job({ intervalMs: 5 });
  j.start();
  for (let i = 0; i < 100 && j.sent.length === 0; i++) await new Promise((r) => setTimeout(r, 10));
  await j.stop();
  assert.equal(j.sent.length, 1);
  assert.equal(await Event.countDocuments({ alertedAt: null }), 0);
});
