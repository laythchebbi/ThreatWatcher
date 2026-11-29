require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { seedReport } = require("./helpers/report-fixture");
const mailer = require("../src/lib/mailer");
const { runDueReports, reportFiles } = require("../src/services/reports/deliver");
const { createReportScheduler } = require("../src/services/reports/scheduler");
const { periodFromKey } = require("../src/services/reports/periods");

// 08:00 UTC on Dec 1: November is due for a UTC user.
const DUE = new Date("2026-12-01T08:00:00Z");

beforeEach(() => {
  mailer._reset();
  mailer.setTransport(null);
});

async function seeded(t, reports) {
  const m = await withDb(t);
  const s = await seedReport(m);
  await m.User.updateOne({ _id: s.user._id }, { $set: { reports } });
  return { m, ...s };
}

test("a due report goes out once, with the PDF and both CSV files attached", async (t) => {
  const { m, user } = await seeded(t, {
    cadence: "monthly",
    lang: "en",
    edition: "full",
    lastPeriod: "2026-10",
  });
  assert.equal(await runDueReports(DUE), 1);
  assert.equal(mailer.outbox.length, 1);
  const msg = mailer.outbox[0];
  assert.equal(msg.to, "r@example.com");
  assert.equal(msg.subject, "Threat Watcher monthly report, November 2026");
  assert.match(msg.text, /November 1, 2026 to November 30, 2026/);
  assert.match(
    msg.text,
    /New lookalikes: 4\. High or critical: 2\. Median time to detect: 4 days\./
  );
  assert.match(msg.text, /Leak mentions: 2\./);
  assert.match(msg.text, /\/settings\/reports/);
  assert.deepEqual(
    msg.attachments.map((a) => [a.filename, a.contentType]),
    [
      ["threat-watcher-2026-11-en.pdf", "application/pdf"],
      ["threat-watcher-2026-11-en-lookalikes.csv", "text/csv; charset=utf-8"],
      ["threat-watcher-2026-11-en-summary.csv", "text/csv; charset=utf-8"],
    ]
  );
  assert.equal(msg.attachments[0].content.subarray(0, 5).toString(), "%PDF-");
  assert.equal((await m.User.findById(user._id)).reports.lastPeriod, "2026-11");

  assert.equal(await runDueReports(new Date("2026-12-01T09:00:00Z")), 0, "not twice");
  assert.equal(mailer.outbox.length, 1);
});

test("the shareable French edition says so and carries no leak figure", async (t) => {
  await seeded(t, { cadence: "monthly", lang: "fr", edition: "shareable", lastPeriod: "2026-10" });
  assert.equal(await runDueReports(DUE), 1);
  const msg = mailer.outbox[0];
  assert.equal(msg.subject, "Rapport mensuel Threat Watcher, novembre 2026");
  assert.match(msg.text, /édition partageable\u00a0: elle ne contient aucune donnée de fuite/);
  assert.doesNotMatch(msg.text, /Mentions dans des fuites/);
  assert.deepEqual(
    msg.attachments.map((a) => a.filename),
    [
      "threat-watcher-2026-11-fr-partageable.pdf",
      "threat-watcher-2026-11-fr-partageable-domaines-sosies.csv",
      "threat-watcher-2026-11-fr-partageable-sommaire.csv",
    ]
  );
  assert.doesNotMatch(msg.attachments[2].content.toString(), /fuite|Web clandestin/i);
});

test("a failed send puts the period back and records the error; the next tick retries", async (t) => {
  const { m, user } = await seeded(t, {
    cadence: "monthly",
    lang: "en",
    edition: "full",
    lastPeriod: "2026-10",
  });
  mailer.setTransport({
    sendMail: async () => {
      throw new Error("smtp down");
    },
  });
  assert.equal(await runDueReports(DUE), 0);
  let u = await m.User.findById(user._id);
  assert.equal(u.reports.lastPeriod, "2026-10");
  assert.match(u.reports.lastError, /smtp down/);

  const sent = [];
  mailer.setTransport({ sendMail: async (msg) => sent.push(msg) });
  assert.equal(await runDueReports(new Date("2026-12-01T09:00:00Z")), 1);
  assert.equal(sent.length, 1);
  u = await m.User.findById(user._id);
  assert.equal(u.reports.lastPeriod, "2026-11");
  assert.equal(u.reports.lastError, undefined);
});

test("nothing goes to accounts that are off, unverified, or not yet due", async (t) => {
  const { m, user } = await seeded(t, { cadence: "off", lastPeriod: "2026-10" });
  assert.equal(await runDueReports(DUE), 0);
  await m.User.updateOne(
    { _id: user._id },
    { $set: { "reports.cadence": "monthly", emailVerifiedAt: null } }
  );
  assert.equal(await runDueReports(DUE), 0);
  await m.User.updateOne({ _id: user._id }, { $set: { emailVerifiedAt: new Date() } });
  assert.equal(await runDueReports(new Date("2026-12-01T07:59:00Z")), 0, "before 08:00 local");
  await m.User.updateOne(
    { _id: user._id },
    { $set: { "reports.cadence": "quarterly", "reports.lastPeriod": "2026-Q3" } }
  );
  assert.equal(await runDueReports(DUE), 0, "Q4 is not over");
  assert.equal(mailer.outbox.length, 0);
});

test("a claim held by another worker is not sent twice", async (t) => {
  const { m, user } = await seeded(t, {
    cadence: "monthly",
    lang: "en",
    edition: "full",
    lastPeriod: "2026-10",
  });
  const [a, b] = await Promise.all([runDueReports(DUE), runDueReports(DUE)]);
  assert.equal(a + b, 1);
  assert.equal(mailer.outbox.length, 1);
  assert.equal((await m.User.findById(user._id)).reports.lastPeriod, "2026-11");
});

test("reportFiles builds the same three files for a download", async (t) => {
  const { user } = await seeded(t, {});
  const files = await reportFiles(user, periodFromKey("2026-Q4", "UTC"), {
    edition: "shareable",
    lang: "en",
    now: new Date("2027-01-02T00:00:00Z"),
  });
  assert.equal(files.pdf.filename, "threat-watcher-2026-Q4-en-shareable.pdf");
  assert.equal(files.summary.filename, "threat-watcher-2026-Q4-en-shareable-summary.csv");
  assert.ok(files.lookalikes.content.toString().startsWith("\ufeffwatched_domain,"));
});

test("the scheduler runs a tick on start and stops cleanly", async (t) => {
  await seeded(t, { cadence: "monthly", lang: "en", edition: "full", lastPeriod: "2026-10" });
  const s = createReportScheduler({ intervalMs: 60_000, now: () => DUE });
  assert.equal(await s.tick(), 1);
  s.start();
  await s.stop();
  assert.equal(mailer.outbox.length, 1);
});
