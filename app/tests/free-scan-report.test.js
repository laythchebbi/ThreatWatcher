require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { buildReport, reportFilename } = require("../src/services/free-scan/report");

const scan = {
  domain: "acme.com",
  status: "done",
  finishedAt: new Date("2026-11-29T12:00:00Z"),
  counts: { candidates: 300, lookalikes: 42, liveClones: 3, mailReady: 7 },
  posture: {
    grade: "C",
    findings: [
      "Publish a strict SPF ending in -all.",
      "Move DMARC to p=reject with a rua reporting address.",
    ],
  },
  details: Array.from({ length: 42 }, (_, i) => ({
    name: i === 0 ? "acrne.com" : `acme${i}.com`,
    a: ["203.0.113.5"],
    mx: i < 7 ? ["mx.example.net"] : [],
    live: i < 5,
    clone: i < 3,
    mailReady: i < 7,
  })),
};
const latin = (buf) => buf.toString("latin1");

test("the counts-only report has the four numbers and no lookalike names", () => {
  const s = latin(buildReport({ scan, verified: false, now: new Date("2026-11-29T13:00:00Z") }));
  assert.ok(s.startsWith("%PDF-1.4"));
  for (const n of ["(42)", "(3)", "(7)", "(C)"]) assert.ok(s.includes(n), n);
  assert.ok(s.includes("(acme.com)"));
  assert.ok(!s.includes("acrne.com"));
  assert.ok(!s.includes("acme1.com"));
  assert.match(s, /Threat Watcher/);
});

test("a verified report lists the names over as many pages as it needs", () => {
  const s = latin(buildReport({ scan, verified: true, now: new Date("2026-11-29T13:00:00Z") }));
  assert.ok(s.includes("acrne.com"));
  assert.ok(s.includes("acme41.com"));
  assert.match(s, /\/Count [2-9]/);
  assert.match(s, /Page 1 of \d/);
});

test("the white-label report carries the MSP name and no Threat Watcher trace", () => {
  const buf = buildReport({
    scan,
    verified: true,
    by: "Northwind IT (Montréal)",
    now: new Date("2026-11-29T13:00:00Z"),
  });
  const s = latin(buf);
  assert.doesNotMatch(s, /threat[\s_-]*watcher/i);
  assert.doesNotMatch(s, /threatwatcher/i);
  assert.ok(s.includes("Northwind IT \\(Montr\\351al\\)"));
  assert.match(s, /\/Creator \(Northwind IT/);
  assert.doesNotMatch(s, /\/Producer/);
});

test("the filename is safe and says what it is", () => {
  assert.equal(
    reportFilename("acme.co.uk", new Date("2026-11-29T13:00:00Z")),
    "acme.co.uk-lookalike-scan-2026-11-29.pdf"
  );
});
