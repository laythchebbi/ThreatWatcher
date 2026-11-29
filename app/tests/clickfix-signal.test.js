require("./helpers/env");
const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { fetch: undiciFetch } = require("undici");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const { fetchPage } = require("../src/services/watch/http");
const { diffDomain } = require("../src/services/watch/diff");
const { eventSeverity } = require("../src/services/watch/severity");
const { eventLabel } = require("../src/lib/view-helpers");

const fixture = (name) => fs.readFileSync(path.join(__dirname, "fixtures", name), "utf8");
const clickfixPage = fixture("clickfix/fake-captcha-powershell.html");
const marketing = fixture("page-marketing.html");

// --- page fetch carries the detector's facts ---------------------------------------------

let server;
let port;
before(async () => {
  server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/html" });
    res.end(req.url === "/verify" ? clickfixPage : marketing);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  port = server.address().port;
});
after(() => server.close());

const deps = (over = {}) => ({
  fetchImpl: (url, init) =>
    undiciFetch(
      String(url).replace(/^http:\/\/[a-z0-9.-]+\.local:\d+/, `http://127.0.0.1:${port}`),
      init
    ),
  resolver: { resolve4: async () => ["127.0.0.1"], resolve6: async () => [] },
  brandTerms: ["acme-corp"],
  allowPrivate: true,
  port,
  insecure: true,
  ...over,
});

test("fetchPage reports a ClickFix page with its evidence", async () => {
  const facts = await fetchPage("verify.local", deps({ path: "/verify" }));
  assert.equal(facts.status, 200);
  assert.equal(facts.hasPasswordForm, false, "no credential form, so login detection misses it");
  assert.equal(facts.clickfix.found, true);
  assert.ok(facts.clickfix.signals.includes("command"));
  assert.match(facts.clickfix.evidence[0], /^powershell -w hidden/);
});

test("fetchPage reports a plain page as not ClickFix", async () => {
  const facts = await fetchPage("parked.local", deps());
  assert.deepEqual(facts.clickfix, { found: false, signals: [], evidence: [] });
});

// --- diff raises page_clickfix ---------------------------------------------------------

const now = new Date("2026-11-29T00:00:00Z");
const NAME = "acme-corp-verify.com";
const base = {
  domain: { name: "acme-corp.com" },
  lists: { parkingNs: new Set(["park.example"]), cdnCidrs: [] },
  now,
  baseline: false,
  previous: [],
  candidates: [NAME],
  observed: new Map([[NAME, { a: ["1.1.1.1"], mx: [], ns: ["ns1.example.net"] }]]),
  certs: new Map(),
  pages: new Map(),
  rdap: new Map(),
  ownRdap: null,
};
const FLAGGED = {
  found: true,
  signals: ["copy_api", "command", "lure_keys"],
  evidence: ["mshta https://x.example.invalid/a.hta", "Press Win + R"],
};
const CLEAN = { found: false, signals: [], evidence: [] };
const page = (clickfix) => ({
  status: 200,
  title: "Just a moment...",
  finalHost: NAME,
  redirects: [],
  headers: {},
  hasPasswordForm: false,
  brandTermFound: true,
  visibleText: "x",
  similarity: 0.1,
  fetchedAt: now,
  clickfix,
});
const run = (over) => diffDomain({ ...base, ...over });
const find = (events) => events.find((e) => e.kind === "page_clickfix");

test("page_clickfix is critical by base severity", () => {
  const s = { punycode: false, substring: false, dns: { resolves: true, mx: [] } };
  assert.equal(eventSeverity("page_clickfix", s), "critical");
});

test("a flagged page raises page_clickfix once with the evidence, and the sighting keeps it", () => {
  const first = run({ pages: new Map([[NAME, page(FLAGGED)]]) });
  const e = find(first.events);
  assert.ok(e, first.events.map((x) => x.kind).join(","));
  assert.equal(e.severity, "critical");
  assert.deepEqual(e.payload.clickfix, { signals: FLAGGED.signals, evidence: FLAGGED.evidence });
  assert.equal(
    first.events.find((x) => x.kind === "page_live").payload.clickfix,
    undefined,
    "evidence rides on page_clickfix only"
  );
  assert.equal(first.upserts[0].severity, "critical");
  assert.deepEqual(first.upserts[0].http.clickfix, FLAGGED);

  const second = run({ previous: [first.upserts[0]], pages: new Map([[NAME, page(FLAGGED)]]) });
  assert.equal(find(second.events), undefined, "fires once");
});

test("page_clickfix fires again after the page was clean", () => {
  const first = run({ pages: new Map([[NAME, page(FLAGGED)]]) });
  const clean = run({ previous: [first.upserts[0]], pages: new Map([[NAME, page(CLEAN)]]) });
  assert.equal(find(clean.events), undefined);
  const again = run({ previous: [clean.upserts[0]], pages: new Map([[NAME, page(FLAGGED)]]) });
  assert.ok(find(again.events));
});

test("a clean page or a page without detector facts raises nothing", () => {
  assert.equal(find(run({ pages: new Map([[NAME, page(CLEAN)]]) }).events), undefined);
  assert.equal(find(run({ pages: new Map([[NAME, page(undefined)]]) }).events), undefined);
});

test("page_clickfix stays loud on a baseline cycle, a parked name and an old registration", () => {
  const baseline = find(run({ baseline: true, pages: new Map([[NAME, page(FLAGGED)]]) }).events);
  assert.equal(baseline.payload.baseline, undefined);
  assert.equal(baseline.severity, "critical");

  const parked = find(
    run({
      observed: new Map([[NAME, { a: ["1.1.1.1"], mx: [], ns: ["park.example"] }]]),
      pages: new Map([[NAME, page(FLAGGED)]]),
    }).events
  );
  assert.equal(parked.severity, "critical");

  const old = find(
    run({
      rdap: new Map([[NAME, { registeredAt: new Date("2015-01-01"), registrar: "R", ns: [] }]]),
      pages: new Map([[NAME, page(FLAGGED)]]),
    }).events
  );
  assert.equal(old.severity, "critical");
});

// --- stored and shown ------------------------------------------------------------------

test("the sighting model stores http.clickfix through the cycle's bulkWrite path", async (t) => {
  const { User, Domain, Sighting } = await withDb(t);
  const user = await User.create({ email: "cf@example.com", passwordHash: "x" });
  const domain = await Domain.create({ userId: user._id, name: "acme-corp.com" });
  await Sighting.bulkWrite([
    {
      updateOne: {
        filter: { domainId: domain._id, lookalike: NAME },
        update: {
          $set: { http: { status: 200, clickfix: FLAGGED } },
          $setOnInsert: { userId: user._id, domainId: domain._id },
        },
        upsert: true,
      },
    },
  ]);
  const s = await Sighting.findOne({ lookalike: NAME }).lean();
  assert.deepEqual(s.http.clickfix, FLAGGED);
});

test("the event kind reads as words", () => {
  assert.equal(eventLabel("page_clickfix"), "Paste-and-run lure (ClickFix)");
});

test("the domain page shows the ClickFix line with the escaped evidence", async (t) => {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "cfp@example.com", password: "correct horse battery" });
  await models.User.updateOne({ email: "cfp@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "cfp@example.com" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    nextWatchAt: new Date(Date.now() + 3600_000),
    baselineDoneAt: new Date(),
  });
  await models.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: NAME,
    severity: "critical",
    dns: { resolves: true, a: ["1.1.1.1"], mx: [], ns: [] },
    http: {
      status: 200,
      clickfix: { ...FLAGGED, evidence: ['powershell "<b>iex</b>"', "Press Win + R"] },
    },
  });
  const res = await app.fetchWithCookies(`/domains/${domain._id}`);
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /<span class="alert">paste-and-run lure<\/span>/);
  assert.match(html, /powershell &#34;&lt;b&gt;iex&lt;\/b&gt;&#34;/, "evidence is escaped");
  assert.doesNotMatch(html, /<b>iex<\/b>/);
});
