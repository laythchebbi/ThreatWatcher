require("./helpers/env");
const { test, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const { registerAiNameSource, _resetSources } = require("../src/services/advisor");

const PW = "correct horse battery";
const json = { headers: { accept: "application/json" } };
const html = { headers: { accept: "text/html" } };

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});
afterEach(() => _resetSources());

async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "p@example.com", password: PW });
  await models.User.updateOne({ email: "p@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "p@example.com" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    nextWatchAt: new Date(Date.now() + 3600_000),
    baselineDoneAt: new Date(),
    lastPermutation: [
      "acme-c0rp.com",
      "acrne-corp.com",
      "acme-corp-login.top",
      "acme-corp.net",
      "acme-corp.co",
      "acme-corp.org",
      "zzqq.museum",
    ],
  });
  const mk = (over) => models.Sighting.create({ userId: user._id, domainId: domain._id, ...over });
  await mk({ lookalike: "acme-corp.net", dns: { resolves: true, a: ["1.1.1.1"], mx: [], ns: [] } });
  await mk({ lookalike: "acme-corp.co", rdap: { defensive: true }, state: "ignored" });
  // Seen by the diff (similarity >= 0.7) but never resolved: still a candidate.
  await mk({ lookalike: "acme-corp.org", dns: { resolves: false, a: [], mx: [], ns: [] } });
  return { ...models, ...app, user, domain };
}

test("the owner gets the short list with reasons, minus registered and own names", async (t) => {
  const { fetchWithCookies, domain } = await setup(t);
  const res = await fetchWithCookies(`/domains/${domain._id}/advisor`, json);
  assert.equal(res.status, 200);
  const body = /** @type {any} */ (await res.json());
  const names = body.picks.map((p) => p.name);
  assert.ok(names.includes("acme-c0rp.com"));
  assert.ok(names.includes("acrne-corp.com"));
  assert.ok(names.includes("acme-corp.org"));
  assert.ok(!names.includes("acme-corp.net"), "resolves: registered");
  assert.ok(!names.includes("acme-corp.co"), "defensive: already the customer's");
  assert.ok(!names.includes("zzqq.museum"), "low score");
  assert.equal(body.excluded, 2);
  const top = body.picks[0];
  assert.ok(top.score >= body.picks[body.picks.length - 1].score);
  for (const p of body.picks) assert.ok(p.reasons.length > 0);
});

test("the HTML page shows picks and reasons, links back, and links nowhere outside", async (t) => {
  const { fetchWithCookies, domain } = await setup(t);
  const res = await fetchWithCookies(`/domains/${domain._id}/advisor`, html);
  assert.equal(res.status, 200);
  const page = await res.text();
  assert.match(page, /acme-c0rp\.com/);
  assert.match(page, /reads as acme-corp \(0 for o\)/);
  assert.match(page, /brand plus the lure word &#34;login&#34;|brand plus the lure word "login"/);
  assert.match(page, /Not seen registered/i);
  assert.match(page, /Phishing Landscape 2025/);
  assert.doesNotMatch(page, /href="https?:\/\//, "no outbound links: no registrars, no affiliates");
  assert.doesNotMatch(page, /affiliate|buy now|\$\d/i);
});

test("the domain page links to the advisor", async (t) => {
  const { fetchWithCookies, domain } = await setup(t);
  const page = await (await fetchWithCookies(`/domains/${domain._id}`, html)).text();
  assert.match(page, new RegExp(`href="/domains/${domain._id}/advisor"`));
});

test("pasted AI names are ranked, marked and reduced to the name you would buy", async (t) => {
  const { fetchWithCookies, domain } = await setup(t);
  const q = encodeURIComponent("https://login.acmecorp-help.museum/start\nacme-corp.net");
  const body = /** @type {any} */ (
    await (await fetchWithCookies(`/domains/${domain._id}/advisor?ai=${q}`, json)).json()
  );
  const ai = body.picks.find((p) => p.name === "acmecorp-help.museum");
  assert.ok(ai);
  assert.equal(ai.ai, true);
  assert.equal(ai.checked, false);
  assert.ok(!body.picks.some((p) => p.name === "acme-corp.net"), "registered AI name drops");
});

test("names from a registered AI source are ranked without pasting", async (t) => {
  const { fetchWithCookies, domain } = await setup(t);
  registerAiNameSource(async (d) => (d.name === "acme-corp.com" ? ["acme-corp-support.com"] : []));
  const body = /** @type {any} */ (
    await (await fetchWithCookies(`/domains/${domain._id}/advisor`, json)).json()
  );
  const ai = body.picks.find((p) => p.name === "acme-corp-support.com");
  assert.ok(ai && ai.ai);
});

test("too many pasted names: 400 JSON, and the HTML page says why", async (t) => {
  const { fetchWithCookies, domain } = await setup(t);
  const many = encodeURIComponent(Array.from({ length: 51 }, (_, i) => `n${i}.com`).join("\n"));
  const j = await fetchWithCookies(`/domains/${domain._id}/advisor?ai=${many}`, json);
  assert.equal(j.status, 400);
  const h = await fetchWithCookies(`/domains/${domain._id}/advisor?ai=${many}`, html);
  assert.equal(h.status, 400);
  assert.match(await h.text(), /at most 50 names/);
});

test("another user's domain is 404 and signed-out callers are sent to sign in", async (t) => {
  const { fetchWithCookies, Domain, User, base } = await setup(t);
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const theirs = await Domain.create({ userId: other._id, name: "other.example" });
  assert.equal((await fetchWithCookies(`/domains/${theirs._id}/advisor`, json)).status, 404);
  const anon = await fetch(`${base}/domains/${theirs._id}/advisor`, { redirect: "manual" });
  assert.ok([302, 303, 401].includes(anon.status));
});

test("a domain with no permutations yet says so", async (t) => {
  const { fetchWithCookies, Domain, user } = await setup(t);
  const fresh = await Domain.create({ userId: user._id, name: "fresh-co.com" });
  const page = await (await fetchWithCookies(`/domains/${fresh._id}/advisor`, html)).text();
  assert.match(page, /No permutations yet/);
});
