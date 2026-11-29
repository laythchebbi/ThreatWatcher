require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const cases = require("../src/services/takedown/cases");
const channels = require("../src/services/takedown/channels");

// No test reaches a real API: every channel call lands here.
const calls = [];
channels._setFetch(async (url, init) => {
  calls.push({ url, init });
  return new Response(JSON.stringify({ message: "Successfully reported", uuid: "u-1" }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
});

const H = 3600_000;
const T0 = new Date("2026-11-01T00:00:00Z");
const at = (hours) => new Date(T0.getTime() + hours * H);

async function setup(t, sightingOver = {}) {
  const models = await withDb(t);
  const user = await models.User.create({
    email: "p@example.com",
    passwordHash: "x",
    name: "Pat Doe",
    company: "Acme Corp",
  });
  const domain = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  const sighting = await models.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-c0rp.com",
    severity: "high",
    similarity: 0.91,
    firstSeenAt: at(-24),
    lastSeenAt: at(-1),
    dns: { resolves: true, a: ["203.0.113.7"], mx: [], ns: ["ns1.example-dns.net"] },
    rdap: { registrar: "Example Registrar, Inc.", registeredAt: at(-48) },
    http: { status: 200, title: "Acme Corp sign in", hasPasswordForm: true, fetchedAt: at(-1) },
    ...sightingOver,
  });
  const ctx = { user, settings: null };
  return { ...models, user, domain, sighting, ctx };
}

test("defaultLadder puts Cloudflare first only for Cloudflare-served sites", () => {
  assert.deepEqual(cases.defaultLadder({ dns: { ns: ["ns1.example.net"] } }), [
    "netcraft",
    "netbeacon",
    "apwg",
  ]);
  assert.deepEqual(
    cases.defaultLadder({ dns: { ns: ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"] } }),
    ["cloudflare", "netcraft", "netbeacon", "apwg"]
  );
});

test("opening a case copies the evidence and prepares one draft, nothing sent", async (t) => {
  const { TakedownCase, user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, now: at(0) });
  assert.equal(c.state, "open");
  assert.equal(c.url, "http://acme-c0rp.com/");
  assert.equal(c.evidence.registrar, "Example Registrar, Inc.");
  assert.deepEqual(c.ladder, ["netcraft", "netbeacon", "apwg"]);
  assert.equal(c.reports.length, 1);
  assert.equal(c.reports[0].channel, "netcraft");
  assert.equal(c.reports[0].status, "draft");
  assert.equal(c.reports[0].reason, "first");
  assert.match(c.reports[0].body, /acme-c0rp\.com/);
  assert.equal(c.firstReportAt, undefined);
  assert.equal(await TakedownCase.countDocuments(), 1);
});

test("one open case per sighting", async (t) => {
  const { user, domain, sighting, ctx } = await setup(t);
  await cases.openCase({ user, domain, sighting, ctx, now: at(0) });
  await assert.rejects(cases.openCase({ user, domain, sighting, ctx, now: at(1) }), /case_exists/);
});

test("confirming a report sent by hand marks it sent and starts the clock", async (t) => {
  const { user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, now: at(0) });
  const r = c.reports[0];
  const before = calls.length;
  await cases.confirmReport(c, r._id, {
    ctx,
    now: at(2),
    body: "edited text",
    subject: "s",
    manual: true,
  });
  assert.equal(calls.length, before, "nothing submitted");
  assert.equal(c.reports[0].status, "sent");
  assert.equal(c.reports[0].mode, "manual");
  assert.equal(c.reports[0].body, "edited text");
  assert.deepEqual(c.firstReportAt, at(2));
});

test("confirming an API channel submits once, with the confirmed text", async (t) => {
  const { user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, now: at(0) });
  const before = calls.length;
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(1), body: "checked text" });
  assert.equal(calls.length, before + 1);
  const sent = JSON.parse(calls[calls.length - 1].init.body);
  assert.equal(sent.reason, "checked text");
  assert.equal(c.reports[0].mode, "api");
  assert.equal(c.reports[0].externalId, "u-1");
});

test("a failed submission keeps the draft and records the error", async (t) => {
  const { user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, now: at(0) });
  const failing = async () => new Response("{}", { status: 503 });
  await assert.rejects(
    cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(1), fetchImpl: failing }),
    /submit_failed/
  );
  assert.equal(c.reports[0].status, "draft");
  assert.match(c.reports[0].error, /HTTP 503/);
  assert.equal(c.firstReportAt, undefined);
});

test("a report that is not a draft cannot be confirmed again", async (t) => {
  const { user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, now: at(0) });
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(1) });
  await assert.rejects(cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(2) }), /not_draft/);
});

test("follow-up moves to the next contact after N hours without an answer", async (t) => {
  const { TakedownCase, user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, followUpHours: 24, now: at(0) });
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(1) });

  assert.equal(await cases.tickFollowUps({ now: at(24) }), 0); // 23 h after sending
  assert.equal(await cases.tickFollowUps({ now: at(25) }), 1);
  let fresh = await TakedownCase.findById(c._id);
  assert.equal(fresh.rung, 1);
  assert.equal(fresh.reports.length, 2);
  assert.equal(fresh.reports[1].channel, "netbeacon");
  assert.equal(fresh.reports[1].status, "draft");
  assert.equal(fresh.reports[1].reason, "follow_up");
  assert.ok(fresh.reports[0].followedUpAt);
  assert.ok(fresh.timeline.some((e) => e.kind === "follow_up"));

  // Fires once: the draft for the next contact waits for a person.
  assert.equal(await cases.tickFollowUps({ now: at(100) }), 0);
  fresh = await TakedownCase.findById(c._id);
  assert.equal(fresh.reports.length, 2);
});

test("an acknowledged report gets N hours from the acknowledgement", async (t) => {
  const { TakedownCase, user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, followUpHours: 10, now: at(0) });
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(0) });
  await cases.setReportStatus(c, c.reports[0]._id, "acknowledged", { ctx, now: at(8) });
  assert.equal(await cases.tickFollowUps({ now: at(12) }), 0);
  assert.equal(await cases.tickFollowUps({ now: at(18) }), 1);
  assert.equal((await TakedownCase.findById(c._id)).reports[1].channel, "netbeacon");
});

test("a refusal prepares the next contact at once", async (t) => {
  const { user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, now: at(0) });
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(1) });
  await cases.setReportStatus(c, c.reports[0]._id, "refused", {
    ctx,
    now: at(2),
    note: "not phishing",
  });
  assert.equal(c.reports[0].status, "refused");
  assert.equal(c.reports[1].channel, "netbeacon");
  assert.equal(c.reports[1].reason, "refused");
  assert.equal(c.rung, 1);
});

test("after the last contact, a reported registrar escalates to an ICANN complaint", async (t) => {
  const { user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({
    user,
    domain,
    sighting,
    ctx,
    ladder: ["netbeacon"],
    now: at(0),
  });
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(1) });
  await cases.setReportStatus(c, c.reports[0]._id, "refused", { ctx, now: at(3) });
  const icann = c.reports.find((r) => r.channel === "icann");
  assert.ok(icann, "ICANN complaint prepared");
  assert.equal(icann.status, "draft");
  assert.equal(icann.reason, "escalation");
  assert.match(icann.body, /Example Registrar, Inc\./);
  assert.match(icann.body, /declined to act/);
  // Not the same day as the registrar report.
  await assert.rejects(cases.confirmReport(c, icann._id, { ctx, now: at(5) }), /too_soon/);
  await cases.confirmReport(c, icann._id, { ctx, now: at(26) });
  assert.equal(icann.status, "sent");
  assert.equal(icann.mode, "manual");
});

test("ccTLD lookalikes never escalate to ICANN", async (t) => {
  const { user, domain, sighting, ctx } = await setup(t, { lookalike: "acme-corp.ca" });
  const c = await cases.openCase({
    user,
    domain,
    sighting,
    ctx,
    ladder: ["netbeacon"],
    now: at(0),
  });
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(1) });
  await assert.rejects(cases.escalate(c, { ctx, now: at(30) }), /cctld/);
  await cases.setReportStatus(c, c.reports[0]._id, "refused", { ctx, now: at(30) });
  assert.equal(c.reports.filter((r) => r.channel === "icann").length, 0);
  assert.ok(c.timeline.some((e) => e.kind === "ladder_done"));
});

test("a Netcraft status check applies the takedown state it reads", async (t) => {
  const { user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, now: at(0) });
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(1) });
  const reply = (state) => async (url) => {
    assert.match(String(url), /\/submission\/u-1\/urls$/);
    return Response.json({
      urls: [{ url: c.url, url_state: "malicious", url_takedown_state: state }],
    });
  };
  await cases.refreshStatus(c, c.reports[0]._id, {
    ctx,
    now: at(2),
    fetchImpl: reply("not started"),
  });
  assert.equal(c.reports[0].status, "sent");
  assert.match(c.reports[0].note, /malicious/);
  await cases.refreshStatus(c, c.reports[0]._id, {
    ctx,
    now: at(3),
    fetchImpl: reply("in progress"),
  });
  assert.equal(c.reports[0].status, "acknowledged");
  await cases.refreshStatus(c, c.reports[0]._id, { ctx, now: at(4), fetchImpl: reply("resolved") });
  assert.equal(c.reports[0].status, "removed");
  assert.equal(c.state, "removed");
  assert.equal(cases.timeToTakedownHours(c), 3);
});

test("ICANN escalation needs a registrar report first", async (t) => {
  const { user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, ladder: ["netcraft"], now: at(0) });
  await assert.rejects(cases.escalate(c, { ctx, now: at(1) }), /registrar_not_reported/);
  await cases.prepareReport(c, "netbeacon", { ctx, now: at(1), reason: "manual" });
  const nb = c.reports.find((r) => r.channel === "netbeacon");
  await cases.confirmReport(c, nb._id, { ctx, now: at(2) });
  await cases.escalate(c, { ctx, now: at(3) });
  assert.equal(c.reports.filter((r) => r.channel === "icann").length, 1);
  await assert.rejects(cases.escalate(c, { ctx, now: at(4) }), /already_prepared/);
});

test("removal records time to takedown and starts a 90-day recurrence watch", async (t) => {
  const { user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, now: at(0) });
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(2) });
  await cases.setReportStatus(c, c.reports[0]._id, "removed", { ctx, now: at(8) });
  assert.equal(c.state, "removed");
  assert.deepEqual(c.removedAt, at(8));
  assert.deepEqual(c.recurrenceUntil, at(8 + 90 * 24));
  assert.equal(c.removals[0].hours, 6);
  assert.equal(cases.timeToTakedownHours(c), 6);
});

test("siteBack: a live page or a resolving name seen after the removal", () => {
  const removedAt = at(10);
  const live = { dns: { resolves: true }, http: { status: 200, fetchedAt: at(20) } };
  assert.equal(cases.siteBack(live, { at: removedAt, resolves: true }), true);
  const oldFetch = { dns: { resolves: true }, http: { status: 200, fetchedAt: at(5) } };
  assert.equal(cases.siteBack(oldFetch, { at: removedAt, resolves: true }), false);
  const notFound = { dns: { resolves: true }, http: { status: 404, fetchedAt: at(20) } };
  assert.equal(cases.siteBack(notFound, { at: removedAt, resolves: true }), false);
  // Suspended at the registrar (not resolving at removal) and resolving again.
  const dnsBack = { dns: { resolves: true }, lastSeenAt: at(30), http: {} };
  assert.equal(cases.siteBack(dnsBack, { at: removedAt, resolves: false }), true);
  assert.equal(cases.siteBack(dnsBack, { at: removedAt, resolves: true }), false);
  assert.equal(
    cases.siteBack({ ...live, inactive: true }, { at: removedAt, resolves: true }),
    false
  );
  assert.equal(cases.siteBack(null, { at: removedAt, resolves: true }), false);
});

test("recurrence watch reopens the case when the site comes back", async (t) => {
  const { TakedownCase, Sighting, user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, now: at(0) });
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(1) });
  await cases.markRemoved(c, { ctx, now: at(5), sighting: { dns: { resolves: false }, http: {} } });

  assert.equal(await cases.tickRecurrence({ now: at(6) }), 0);
  await Sighting.updateOne(
    { _id: sighting._id },
    { $set: { "dns.resolves": true, lastSeenAt: at(30), inactive: false } }
  );
  assert.equal(await cases.tickRecurrence({ now: at(31) }), 1);
  const fresh = await TakedownCase.findById(c._id);
  assert.equal(fresh.state, "open");
  assert.equal(fresh.recurrences, 1);
  assert.deepEqual(fresh.removals[0].reopenedAt, at(31));
  assert.equal(fresh.rung, 0);
  const again = fresh.reports[fresh.reports.length - 1];
  assert.equal(again.channel, "netcraft");
  assert.equal(again.reason, "reopened");
  assert.equal(again.status, "draft");
  assert.ok(fresh.timeline.some((e) => e.kind === "reopened"));
});

test("recurrence watch closes the case after 90 quiet days", async (t) => {
  const { TakedownCase, user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({ user, domain, sighting, ctx, now: at(0) });
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(1) });
  await cases.markRemoved(c, { ctx, now: at(5), sighting: { dns: { resolves: false }, http: {} } });
  assert.equal(await cases.tickRecurrence({ now: at(5 + 90 * 24 + 1) }), 1);
  const fresh = await TakedownCase.findById(c._id);
  assert.equal(fresh.state, "closed");
  assert.equal(fresh.closedReason, "watch_ended");
});

test("metrics: median time to takedown and the counts on the board", () => {
  const mk = (state, removals = [], reports = []) => ({ state, removals, reports, recurrences: 0 });
  const m = cases.metrics([
    mk("open", [], [{ status: "draft" }, { status: "sent" }]),
    mk("removed", [{ hours: 4 }]),
    mk("closed", [{ hours: 10 }]),
    mk("closed", [{ hours: 30, reopenedAt: at(1) }, { hours: 2 }]),
  ]);
  assert.equal(m.open, 1);
  assert.equal(m.watching, 1);
  assert.equal(m.closed, 2);
  assert.equal(m.awaiting, 1);
  assert.equal(m.removals, 4);
  assert.equal(m.medianHours, 7);
  assert.equal(m.reopened, 1);
  assert.equal(cases.metrics([]).medianHours, null);
});

test("takedownStats counts a period for the scheduled report", async (t) => {
  const { takedownStats } = require("../src/services/takedown/stats");
  const { user, domain, sighting, ctx } = await setup(t);
  const c = await cases.openCase({
    user,
    domain,
    sighting,
    ctx,
    ladder: ["netbeacon", "apwg"],
    now: at(0),
  });
  await cases.confirmReport(c, c.reports[0]._id, { ctx, now: at(1) });
  await cases.setReportStatus(c, c.reports[0]._id, "refused", { ctx, now: at(2) });
  await cases.confirmReport(c, c.reports[1]._id, { ctx, now: at(3) });
  await cases.setReportStatus(c, c.reports[1]._id, "removed", { ctx, now: at(7) });
  const s = await takedownStats({
    userId: user._id,
    domainIds: [domain._id],
    start: at(0),
    end: at(24),
  });
  assert.deepEqual(s, { reported: 2, removed: 1, refused: 1, open: 0, medianHoursToRemoval: 6 });
  const before = await takedownStats({ userId: user._id, start: at(-48), end: at(-24) });
  assert.equal(before.reported, 0);
  assert.equal(before.medianHoursToRemoval, null);
});
