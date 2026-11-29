// The public "Is this really us?" page: verdicts, languages, escaping, limits and reports.
require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const limiter = require("../src/services/check/limiter");
const token = require("../src/services/check/token");

const ORIGIN = { headers: { origin: process.env.BASE_URL } };
const SLUG = "abcdefghjkmn";

beforeEach(() => limiter._reset());

async function setup(t, pageExtra = {}) {
  const m = await withDb(t);
  const app = await startApp(t);
  const user = await m.User.create({ email: "owner@acme.com", passwordHash: "x" });
  const domain = await m.Domain.create({ userId: user._id, name: "acme.com" });
  await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-login.com",
    severity: "critical",
  });
  await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-quiet.com",
    severity: "low",
  });
  const page = await m.CheckPage.create({
    userId: user._id,
    slug: SLUG,
    enabled: true,
    saved: true,
    displayName: "Acme <Corp>",
    ownedDomains: ["acme.com"],
    ownedPhones: ["+1 514 555 0100"],
    impostorPhones: ["+1 800 555 0199"],
    ...pageExtra,
  });
  return { m, app, user, page };
}

const check = (app, q, extra = {}) => app.post(`/check/${SLUG}`, { q, ...extra }, ORIGIN);

test("unknown, malformed and disabled slugs all answer the same 404", async (t) => {
  const { m, app, page } = await setup(t);
  const a = await app.fetchWithCookies("/check/zzzzzzzzzzzz");
  const b = await app.fetchWithCookies("/check/NOT-A-SLUG");
  await m.CheckPage.updateOne({ _id: page._id }, { enabled: false });
  const c = await app.fetchWithCookies(`/check/${SLUG}`);
  const bodies = await Promise.all([a, b, c].map((r) => r.text()));
  for (const r of [a, b, c]) assert.equal(r.status, 404);
  assert.equal(bodies[0], bodies[2]);
  assert.doesNotMatch(bodies[2], /Acme/);
});

test("the form page names the customer, escaped, and is never cached or indexed", async (t) => {
  const { app } = await setup(t);
  const res = await app.fetchWithCookies(`/check/${SLUG}`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.match(res.headers.get("x-robots-tag") || "", /noindex/);
  const html = await res.text();
  assert.match(html, /Is this really Acme &lt;Corp&gt;\?/);
  assert.doesNotMatch(html, /Acme <Corp>/);
  assert.match(html, /<meta name="robots" content="noindex/);
  assert.match(html, /<html lang="en">/);
});

test("French comes from ?lang=fr or Accept-Language", async (t) => {
  const { app } = await setup(t);
  const q = await (await app.fetchWithCookies(`/check/${SLUG}?lang=fr`)).text();
  assert.match(q, /<html lang="fr">/);
  assert.match(q, /Est-ce vraiment Acme &lt;Corp&gt;\?/);
  const h = await app.fetchWithCookies(`/check/${SLUG}`, {
    headers: { "accept-language": "fr-CA,fr;q=0.9,en;q=0.5" },
  });
  assert.match(await h.text(), /<html lang="fr">/);
});

test("an owned URL, email or number answers 'this is us' with its caution", async (t) => {
  const { app } = await setup(t);
  const url = await (await check(app, "https://www.acme.com/pay")).text();
  assert.match(url, /data-verdict="ours"/);
  assert.match(url, /www\.acme\.com/);
  const mail = await (await check(app, "Billing <billing@acme.com>")).text();
  assert.match(mail, /data-verdict="ours"/);
  assert.match(mail, /can be faked/);
  const phone = await (await check(app, "514 555 0100", { lang: "fr" })).text();
  assert.match(phone, /data-verdict="ours"/);
  assert.match(phone, /C&#39;est bien nous|C'est bien nous/);
  // no report form on an owned answer
  assert.doesNotMatch(url, /action="\/check\/[a-z2-7]+\/report"/);
});

test("a confirmed sighting answers 'known impostor' with a report form", async (t) => {
  const { app } = await setup(t);
  const res = await check(app, "https://acme-login.com/reset");
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /data-verdict="impostor"/);
  assert.match(html, /Known impostor/);
  assert.match(html, new RegExp(`action="/check/${SLUG}/report"`));
  const scam = await (await check(app, "+1 800 555 0199")).text();
  assert.match(scam, /data-verdict="impostor"/);
});

test("anything else answers 'not recognised' and leaks nothing about the watch list", async (t) => {
  const { app } = await setup(t);
  const html = await (await check(app, "acme-quiet.com")).text();
  assert.match(html, /data-verdict="unknown"/);
  assert.match(html, /Not recognised/);
  assert.doesNotMatch(html, /acme-login|severity/i);
});

test("pasted input is escaped wherever it is echoed", async (t) => {
  const { app } = await setup(t);
  const evil = `"><script>alert(1)</script>@acme-evil.com`;
  const html = await (await check(app, evil)).text();
  assert.doesNotMatch(html, /<script>alert/);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
});

test("unreadable input and IP links get an explanation, not a verdict", async (t) => {
  const { app } = await setup(t);
  const bad = await check(app, "hello there");
  assert.equal(bad.status, 400);
  assert.match(await bad.text(), /could not read/i);
  const ip = await (await check(app, "http://10.1.2.3/login")).text();
  assert.match(ip, /IP address/);
  assert.doesNotMatch(ip, /data-verdict=/);
});

test("lookups are limited per visitor", async (t) => {
  const { app } = await setup(t);
  for (let i = 0; i < 30; i++) assert.equal((await check(app, "acme.com")).status, 200);
  const over = await check(app, "acme.com");
  assert.equal(over.status, 429);
  assert.match(await over.text(), /Too many checks/);
});

/** Run a lookup and pull the report token out of the form. */
async function reportForm(app, q) {
  const html = await (await check(app, q)).text();
  const m = html.match(/name="token" value="([^"]+)"/);
  assert.ok(m, "report form has a token");
  return m[1];
}

test("a report is stored with the verdict recomputed on the server", async (t) => {
  const { m, app, user } = await setup(t);
  const tok = await reportForm(app, "https://acme-login.com/reset");
  const res = await app.post(
    `/check/${SLUG}/report`,
    {
      value: "https://acme-login.com/reset",
      token: tok,
      verdict: "ours",
      note: "Got this by text message",
      contact: "client@example.org",
      lang: "fr",
    },
    ORIGIN
  );
  assert.equal(res.status, 200);
  assert.match(await res.text(), /Merci/);
  const rows = await m.PhishReport.find({ userId: user._id }).lean();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].source, "check_page");
  assert.equal(rows[0].kind, "url");
  assert.equal(rows[0].subject, "acme-login.com");
  assert.equal(rows[0].verdict, "impostor");
  assert.equal(rows[0].note, "Got this by text message");
  assert.equal(rows[0].contact, "client@example.org");
  assert.equal(rows[0].lang, "fr");
  assert.match(rows[0].ipKey, /^[0-9a-f]{64}$/);
  assert.doesNotMatch(JSON.stringify(rows[0]), /127\.0\.0\.1|::1/);
});

test("a report needs our own Origin or Referer, not merely no header", async (t) => {
  const { m, app } = await setup(t);
  const tok = await reportForm(app, "acme-quiet.com");
  const body = { value: "acme-quiet.com", token: tok };
  const none = await app.post(`/check/${SLUG}/report`, body);
  assert.equal(none.status, 403);
  const foreign = await app.post(`/check/${SLUG}/report`, body, {
    headers: { origin: "https://evil.example" },
  });
  assert.equal(foreign.status, 403);
  const viaReferer = await app.post(`/check/${SLUG}/report`, body, {
    headers: { referer: `${process.env.BASE_URL}/check/${SLUG}` },
  });
  assert.equal(viaReferer.status, 200);
  assert.equal(await m.PhishReport.countDocuments(), 1);
});

test("a report with a missing, forged, expired or mismatched token is refused", async (t) => {
  const { m, app } = await setup(t);
  const tok = await reportForm(app, "acme-quiet.com");
  const send = (body) => app.post(`/check/${SLUG}/report`, body, ORIGIN);
  assert.equal((await send({ value: "acme-quiet.com" })).status, 400);
  assert.equal((await send({ value: "acme-quiet.com", token: "1.abc" })).status, 400);
  assert.equal((await send({ value: "other-thing.com", token: tok })).status, 400);
  const old = token.issue(SLUG, "acme-quiet.com", Date.now() - 2 * 60 * 60 * 1000);
  const expired = await send({ value: "acme-quiet.com", token: old });
  assert.equal(expired.status, 400);
  assert.match(await expired.text(), /expired/);
  assert.equal(await m.PhishReport.countDocuments(), 0);
});

test("reports about our own addresses, bad contacts and long notes are refused", async (t) => {
  const { m, app } = await setup(t);
  const send = (body) => app.post(`/check/${SLUG}/report`, body, ORIGIN);
  const own = token.issue(SLUG, "acme.com", Date.now());
  assert.equal((await send({ value: "acme.com", token: own })).status, 400);
  const tok = token.issue(SLUG, "acme-quiet.com", Date.now());
  const contact = await send({ value: "acme-quiet.com", token: tok, contact: "not-an-email" });
  assert.equal(contact.status, 400);
  const note = await send({ value: "acme-quiet.com", token: tok, note: "x".repeat(1001) });
  assert.equal(note.status, 400);
  assert.equal(await m.PhishReport.countDocuments(), 0);
});

test("the honeypot drops the report but thanks the bot", async (t) => {
  const { m, app } = await setup(t);
  const tok = token.issue(SLUG, "acme-quiet.com", Date.now());
  const res = await app.post(
    `/check/${SLUG}/report`,
    { value: "acme-quiet.com", token: tok, website: "http://spam.example" },
    ORIGIN
  );
  assert.equal(res.status, 200);
  assert.match(await res.text(), /Thank you/);
  assert.equal(await m.PhishReport.countDocuments(), 0);
});

test("reports are limited per visitor", async (t) => {
  const { m, app } = await setup(t);
  const tok = token.issue(SLUG, "acme-quiet.com", Date.now());
  const send = () =>
    app.post(`/check/${SLUG}/report`, { value: "acme-quiet.com", token: tok }, ORIGIN);
  for (let i = 0; i < 5; i++) assert.equal((await send()).status, 200);
  assert.equal((await send()).status, 429);
  assert.equal(await m.PhishReport.countDocuments(), 5);
});

test("the token module rejects tampering", () => {
  const now = Date.now();
  const tok = token.issue("aaaaaaaaaaaa", "v", now);
  assert.equal(token.verify("aaaaaaaaaaaa", "v", tok, now), "ok");
  assert.equal(token.verify("bbbbbbbbbbbb", "v", tok, now), "bad");
  assert.equal(token.verify("aaaaaaaaaaaa", "v", tok, now + 61 * 60 * 1000), "expired");
  const flipped = tok.slice(0, -1) + (tok.endsWith("0") ? "1" : "0");
  assert.equal(token.verify("aaaaaaaaaaaa", "v", flipped, now), "bad");
  assert.equal(token.verify("aaaaaaaaaaaa", "v", undefined, now), "bad");
});
