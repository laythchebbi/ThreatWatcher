require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const msp = require("../src/services/msp");
const {
  monthRange,
  peak,
  billingRows,
  billingCsv,
  csvField,
} = require("../src/services/msp-billing");

const d = (s) => new Date(`${s}T12:00:00Z`);

test("monthRange accepts YYYY-MM only", () => {
  assert.deepEqual(monthRange("2026-11"), {
    start: new Date("2026-11-01T00:00:00Z"),
    end: new Date("2026-12-01T00:00:00Z"),
  });
  for (const bad of ["2026-13", "2026-1", "26-11", "", undefined, "2026-11-01"]) {
    assert.equal(monthRange(bad), null, String(bad));
  }
});

test("peak counts the busiest day, and a domain counts on the day it leaves", () => {
  const { start, end } = monthRange("2026-11");
  assert.equal(peak([], start, end), 0);
  const spans = [
    { addedAt: d("2026-10-01") }, // all month
    { addedAt: d("2026-11-10"), removedAt: d("2026-11-12") },
    { addedAt: d("2026-11-12") }, // overlaps the one above on the 12th
    { addedAt: d("2026-09-01"), removedAt: d("2026-10-15") }, // gone before the month
  ];
  assert.equal(peak(spans, start, end), 3);
});

test("billingRows: added mid-month, removed mid-month, removed before the month", async (t) => {
  const m = await withDb(t);
  const owner = await m.User.create({
    email: "o@x.com",
    passwordHash: "x",
    emailVerifiedAt: new Date(),
  });
  const { org } = await msp.createOrg(owner, { name: "MSP" });
  const a = await msp.createClient(org, { clientName: "Alpha", clientRef: "A-1" });
  const b = await msp.createClient(org, { clientName: "Beta" });
  const other = await m.User.create({
    email: "p@x.com",
    passwordHash: "x",
    emailVerifiedAt: new Date(),
  });
  const { org: org2 } = await msp.createOrg(other, { name: "Other" });
  const c = await msp.createClient(org2, { clientName: "Gamma" });

  const add = (ws, name, at) =>
    m.Domain.collection.insertOne({ userId: ws._id, name, createdAt: at, updatedAt: at });
  await add(a, "a1.com", d("2026-10-01"));
  await add(a, "a2.com", d("2026-11-20"));
  await add(b, "b1.com", d("2026-12-05")); // after the month
  await add(c, "c1.com", d("2026-10-01"));
  await m.MspDomainLog.create([
    {
      orgId: org._id,
      workspaceId: a._id,
      domainId: a._id,
      name: "gone.com",
      addedAt: d("2026-11-02"),
      removedAt: d("2026-11-05"),
    },
    {
      orgId: org._id,
      workspaceId: b._id,
      domainId: b._id,
      name: "old.com",
      addedAt: d("2026-08-01"),
      removedAt: d("2026-10-31"),
    },
  ]);

  const rows = await billingRows(org._id, "2026-11", d("2026-12-10"));
  assert.deepEqual(
    rows.map((r) => [r.clientName, r.clientRef, r.domainsNow, r.peakInMonth]),
    [
      ["Alpha", "A-1", 2, 2],
      ["Beta", "", 1, 0],
    ]
  );
  assert.equal(
    billingCsv(rows),
    "client,client_ref,domains_now,peak_domains_in_month\nAlpha,A-1,2,2\nBeta,,1,0\n"
  );
});

test("CSV fields are quoted and never start a spreadsheet formula", () => {
  assert.equal(csvField("Smith, Jones"), '"Smith, Jones"');
  assert.equal(csvField('Say "hi"'), '"Say ""hi"""');
  assert.equal(csvField("=HYPERLINK(1)"), "'=HYPERLINK(1)");
  assert.equal(csvField("+1"), "'+1");
  assert.equal(csvField("@SUM"), "'@SUM");
  assert.equal(csvField(3), "3");
});
