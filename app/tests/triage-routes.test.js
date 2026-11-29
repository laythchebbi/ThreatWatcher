require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");

const PW = "correct horse battery";
const json = { headers: { accept: "application/json" } };

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "p@example.com", password: PW });
  const user = await models.User.findOne({ email: "p@example.com" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    ownRdap: { registrar: "Example Registrar, Inc.", ns: ["ns1.ourdns.net"] },
    nextWatchAt: new Date(Date.now() + 3600_000),
  });
  const mk = (lookalike, over = {}) =>
    models.Sighting.create({
      userId: user._id,
      domainId: domain._id,
      lookalike,
      severity: "medium",
      similarity: 0.8,
      dns: { resolves: true, a: ["203.0.113.5"], mx: [], ns: ["ns1.ourdns.net"] },
      ...over,
    });
  const open = await mk("acme-c0rp.com");
  return { ...models, ...app, user, domain, mk, open };
}

test("the triage page needs a signed-in user", async (t) => {
  const { base } = await setup(t);
  const res = await fetch(`${base}/triage`, { redirect: "manual" });
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /^\/login/);
});

test("the page lists open sightings, the rule shortcuts and a learning model", async (t) => {
  const { fetchWithCookies } = await setup(t);
  const res = await fetchWithCookies("/triage");
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /acme-c0rp\.com/);
  assert.match(html, /href="\/triage"[^>]*aria-current="page"/);
  assert.match(html, /Our marketing or ad firm/);
  assert.match(html, /value="confirmed:phishing"/);
  assert.match(html, /Example Registrar, Inc\./);
  assert.match(html, /ns1\.ourdns\.net/);
  assert.match(html, /needs 10 ratings/i);
});

test("rate and clear a sighting; bad verdicts and other users' sightings are refused", async (t) => {
  const { post, fetchWithCookies, Rating, Sighting, User, Domain, open } = await setup(t);
  const res = await fetchWithCookies(`/triage/sightings/${open._id}/rate`, {
    method: "POST",
    headers: { accept: "application/json", "content-type": "application/x-www-form-urlencoded" },
    body: "verdict=dismissed%3Apartner",
  });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true, label: "dismissed", reason: "partner" });
  assert.equal((await Rating.findOne({ sightingId: open._id })).reason, "partner");
  assert.equal((await Sighting.findById(open._id)).state, "dismissed");

  const bad = await post(
    `/triage/sightings/${open._id}/rate`,
    { verdict: "confirmed:partner" },
    json
  );
  assert.equal(bad.status, 400);

  const form = await post(`/triage/sightings/${open._id}/clear`, {});
  assert.equal(form.status, 302);
  assert.equal(form.headers.get("location"), "/triage?notice=cleared");
  assert.equal(await Rating.countDocuments({}), 0);
  assert.equal((await Sighting.findById(open._id)).state, "open");

  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const theirDomain = await Domain.create({ userId: other._id, name: "other.example" });
  const theirs = await Sighting.create({
    userId: other._id,
    domainId: theirDomain._id,
    lookalike: "other-example.com",
  });
  const nope = await post(`/triage/sightings/${theirs._id}/rate`, {
    verdict: "confirmed:phishing",
  });
  assert.equal(nope.status, 404);
  const junk = await post(`/triage/sightings/not-an-id/rate`, { verdict: "confirmed:phishing" });
  assert.equal(junk.status, 404);
});

test("preview shows what a rule would have hidden, and warns about confirmed ones", async (t) => {
  const { fetchWithCookies, post, mk } = await setup(t);
  const threat = await mk("acme-corp-login.com", { severity: "high" });
  await post(`/triage/sightings/${threat._id}/rate`, { verdict: "confirmed:phishing" });
  await mk("acme-corp.org", { dns: { resolves: true, a: ["198.51.100.1"], mx: [], ns: [] } });
  const res = await fetchWithCookies(
    "/triage/rules/preview?field=nameserver&value=ourdns.net&domainId="
  );
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /acme-c0rp\.com/);
  assert.match(html, /acme-corp-login\.com/);
  assert.doesNotMatch(html, /acme-corp\.org/);
  assert.match(html, /2 past sightings/);
  assert.match(html, /1 you confirmed as a threat/);
  assert.match(html, /name="value" value="ourdns.net"/);

  const bad = await fetchWithCookies("/triage/rules/preview?field=ip&value=nope");
  assert.equal(bad.status, 302);
  assert.equal(bad.headers.get("location"), "/triage?error=rule_value");
});

test("saving a rule hides matching open sightings; deleting it brings them back", async (t) => {
  const { post, fetchWithCookies, TriageRule, Sighting, open, User, Domain } = await setup(t);
  const res = await post("/triage/rules", {
    field: "registrar",
    value: "Bad Reg, LLC",
    domainId: "",
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/triage?notice=rule_saved&n=0");
  const dup = await post("/triage/rules", { field: "registrar", value: "bad reg llc" });
  assert.equal(dup.headers.get("location"), "/triage?error=rule_exists");

  const ns = await post("/triage/rules", { field: "nameserver", value: "ourdns.net" });
  assert.equal(ns.headers.get("location"), "/triage?notice=rule_saved&n=1");
  const hidden = await Sighting.findById(open._id).lean();
  assert.equal(hidden.state, "ignored");
  assert.equal(hidden.suppressed.by, "rule");
  const html = await (await fetchWithCookies("/triage")).text();
  assert.match(html, /Name server is or is under/);
  assert.match(html, /ourdns\.net/);

  const rule = await TriageRule.findOne({ field: "nameserver" });
  const del = await post(`/triage/rules/${rule._id}/delete`, {});
  assert.equal(del.headers.get("location"), "/triage?notice=rule_deleted&n=1");
  assert.equal((await Sighting.findById(open._id)).state, "open");

  // A rule scoped to someone else's domain is refused.
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const theirs = await Domain.create({ userId: other._id, name: "other.example" });
  const scoped = await post("/triage/rules", {
    field: "ip",
    value: "203.0.113.5",
    domainId: String(theirs._id),
  });
  assert.equal(scoped.headers.get("location"), "/triage?error=rule_domain");
});

test("importing owned and partner domains hides lookalikes under them", async (t) => {
  const { post, ListedDomain, Sighting, mk } = await setup(t);
  const s = await mk("shop.acme-partner.com");
  const res = await post("/triage/lists/import", {
    kind: "owned",
    text: "domain,kind\nacme.de\nacme-partner.com,partner\nnot a domain\n",
  });
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /Added 2 domains/);
  assert.match(html, /hid 1 open sighting/);
  assert.match(html, /line 4/);
  const rows = await ListedDomain.find({}).sort({ name: 1 }).lean();
  assert.deepEqual(
    rows.map((r) => [r.name, r.kind]),
    [
      ["acme-partner.com", "partner"],
      ["acme.de", "owned"],
    ]
  );
  assert.equal((await Sighting.findById(s._id)).suppressed.by, "partner");

  // Importing again changes the kind, adds nothing.
  const again = await post("/triage/lists/import", { kind: "partner", text: "acme.de" }, json);
  assert.deepEqual((await again.json()).added, 0);
  assert.equal((await ListedDomain.findOne({ name: "acme.de" })).kind, "partner");

  const entry = await ListedDomain.findOne({ name: "acme-partner.com" });
  const del = await post(`/triage/lists/${entry._id}/delete`, {});
  assert.equal(del.headers.get("location"), "/triage?notice=list_deleted&n=1");
  assert.equal((await Sighting.findById(s._id)).state, "open");
});

test("once trained, each row says why the model scored it", async (t) => {
  const { post, fetchWithCookies, mk } = await setup(t);
  for (let i = 0; i < 6; i++) {
    const bad = await mk(`acme-login${i}.com`, { http: { status: 200, hasPasswordForm: true } });
    await post(`/triage/sightings/${bad._id}/rate`, { verdict: "confirmed:phishing" });
    const ok = await mk(`acme-parked${i}.com`, { infra: { parked: true } });
    await post(`/triage/sightings/${ok._id}/rate`, { verdict: "dismissed:parked" });
  }
  await mk("acme-new-login.com", { http: { status: 200, hasPasswordForm: true } });
  const parked = await mk("acme-new-parked.com", { infra: { parked: true } });
  // No signal the model has learned is present: no tag either way.
  const bare = await mk("xn--acme-crp-9za.com", {
    punycode: true,
    similarity: 0,
    dns: { resolves: false, a: [], mx: [], ns: [] },
  });
  const html = await (await fetchWithCookies("/triage")).text();
  const row = (id) => html.slice(html.indexOf(`id="s-${id}"`)).split("</tr>")[0];
  assert.match(row(parked._id), /suggest dismiss/);
  assert.doesNotMatch(row(bare._id), /suggest dismiss|likely threat/);
  assert.match(row(bare._id), /None of the signals it has learned are present/);
  assert.match(html, /likely threat/);
  assert.match(html, /Page has a password form/);
  assert.match(html, /Starting point with no signals/);
  assert.match(html, /agrees with 12 of your 12 ratings/);
});
