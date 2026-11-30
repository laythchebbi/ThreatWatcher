require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");

const PW = "correct horse battery";

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function signedIn(t, { verified = true, email = "d@example.com" } = {}) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email, password: PW });
  if (verified) await models.User.updateOne({ email }, { emailVerifiedAt: new Date() });
  return { ...models, ...app };
}

test("add domain normalises and validates", async (t) => {
  const { post, Domain } = await signedIn(t);
  const ok = await post("/domains", { name: "ACME-Corp.com." });
  assert.equal(ok.status, 302);
  assert.equal(ok.headers.get("location"), "/domains");
  const d = await Domain.findOne({ name: "acme-corp.com" });
  assert.ok(d, "stored lowercase without the trailing dot");
  assert.ok(d.nextWatchAt <= new Date(), "watched on the next tick");
  const bad = await post("/domains", { name: "not a domain" });
  assert.equal(bad.status, 400);
  const dup = await post("/domains", { name: "acme-corp.com" });
  assert.equal(dup.status, 409);
});

test("unverified account cannot add a domain", async (t) => {
  const { post } = await signedIn(t, { verified: false });
  const res = await post(
    "/domains",
    { name: "acme-corp.com" },
    { headers: { accept: "application/json" } }
  );
  assert.equal(res.status, 403);
  assert.deepEqual(await res.json(), { error: "email_unverified" });
});

test("sixth domain is refused", async (t) => {
  const { post } = await signedIn(t);
  for (let i = 1; i <= 5; i++)
    assert.equal((await post("/domains", { name: `d${i}.example` })).status, 302);
  const sixth = await post(
    "/domains",
    { name: "d6.example" },
    { headers: { accept: "application/json" } }
  );
  assert.equal(sixth.status, 422);
  assert.deepEqual(await sixth.json(), { error: "domain_limit" });
});

test("dashboard renders counters and the domain list shows the domain", async (t) => {
  const { post, fetchWithCookies } = await signedIn(t);
  await post("/domains", { name: "acme-corp.com" });
  const dash = await fetchWithCookies("/");
  assert.equal(dash.status, 200);
  const html = await dash.text();
  assert.match(html, /domains watched/);
  assert.match(html, /acme-corp\.com/);
  const list = await fetchWithCookies("/domains");
  assert.match(await list.text(), /acme-corp\.com/);
});

test("delete removes the domain", async (t) => {
  const { post, Domain } = await signedIn(t);
  await post("/domains", { name: "acme-corp.com" });
  const d = await Domain.findOne({ name: "acme-corp.com" });
  const res = await post(`/domains/${d._id}/delete`, {});
  assert.equal(res.status, 302);
  assert.equal(await Domain.countDocuments(), 0);
});

test("delete removes the domain's mentions too", async (t) => {
  const { post, Domain, Mention, user } = await signedIn(t);
  await post("/domains", { name: "acme-corp.com" });
  const d = await Domain.findOne({ name: "acme-corp.com" });
  await Mention.create({
    userId: d.userId,
    domainId: d._id,
    source: "darkweb",
    sourceRef: "darkweb:x",
    excerpt: "x",
    excerptHash: "h",
    severity: "medium",
  });
  await post(`/domains/${d._id}/delete`, {});
  assert.equal(await Mention.countDocuments({ domainId: d._id }), 0);
});

test("dashboard marks events newer than the previous visit, and only those", async (t) => {
  const { fetchWithCookies, User, Domain, Event } = await signedIn(t);
  const user = await User.findOne({ email: "d@example.com" });
  const domain = await Domain.create({ userId: user._id, name: "acme-corp.com" });
  const now = Date.now();
  const ev = (kind, ago) => ({
    userId: user._id,
    domainId: domain._id,
    kind,
    severity: "medium",
    at: new Date(now - ago),
    payload: { lookalike: "acme-c0rp.com" },
  });
  await Event.create(ev("cert_issued", 60_000), ev("dns_live", 2 * 3600_000));
  await User.updateOne(
    { _id: user._id },
    { prevVisitAt: new Date(now - 3600_000), lastSeenAt: new Date(now - 5 * 60_000) }
  );
  const html = await (await fetchWithCookies("/")).text();
  const rows = html.split("<tr").slice(1);
  const row = (label) => rows.find((r) => r.includes(label)) || "";
  assert.match(row("TLS certificate issued"), /data-new/);
  assert.doesNotMatch(row("Now resolves in DNS"), /data-new/);
});

test("a quiet dashboard says nothing is new since the last visit, and only when it is so", async (t) => {
  const { fetchWithCookies, User, Domain, Event, Sighting } = await signedIn(t);
  const user = await User.findOne({ email: "d@example.com" });
  const domain = await Domain.create({ userId: user._id, name: "acme-corp.com" });
  const now = Date.now();
  const ev = (ago) => ({
    userId: user._id,
    domainId: domain._id,
    kind: "dns_live",
    severity: "medium",
    at: new Date(now - ago),
    payload: { lookalike: "acme-c0rp.com" },
  });
  await Event.create(ev(2 * 3600_000));
  const visit = new Date(now - 3600_000);
  await User.updateOne(
    { _id: user._id },
    { prevVisitAt: visit, lastSeenAt: new Date(now - 5 * 60_000) }
  );
  const quiet = await (await fetchWithCookies("/")).text();
  const when = visit.toISOString().slice(0, 16).replace("T", " ");
  assert.match(
    quiet,
    new RegExp(`Nothing new since your last visit at <span class="tw-mono">${when} UTC</span>`)
  );

  // Still said when old high or critical lookalikes are open: nothing new is the news.
  await Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-c0rp.com",
    severity: "critical",
    state: "open",
  });
  await User.updateOne(
    { _id: user._id },
    { prevVisitAt: visit, lastSeenAt: new Date(now - 5 * 60_000) }
  );
  const urgentButQuiet = await (await fetchWithCookies("/")).text();
  assert.match(urgentButQuiet, /Nothing new since your last visit/);
  assert.match(urgentButQuiet, /critical<\/strong>/);

  await Event.create(ev(60_000));
  await User.updateOne(
    { _id: user._id },
    { prevVisitAt: visit, lastSeenAt: new Date(now - 5 * 60_000) }
  );
  const busy = await (await fetchWithCookies("/")).text();
  assert.doesNotMatch(busy, /Nothing new since your last visit/);
});
