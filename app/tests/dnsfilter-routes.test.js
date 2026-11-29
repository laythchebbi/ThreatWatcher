require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const { createApp } = require("../src/app");
const DnsFilterEntry = require("../src/models/dnsFilterEntry");
const DnsFilterConfig = require("../src/models/dnsFilterConfig");
const DnsFilterAudit = require("../src/models/dnsFilterAudit");
const jobs = require("../src/services/dnsfilter/jobs");

const PW = "correct horse battery";
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function signedIn(t) {
  const models = await withDb(t);
  await Promise.all([DnsFilterEntry, DnsFilterConfig, DnsFilterAudit].map((m) => m.syncIndexes()));
  const app = await startApp(t);
  await app.post("/signup", { email: "d@example.com", password: PW });
  const user = await models.User.findOne({ email: "d@example.com" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme.com" });
  const sight = (lookalike, extra = {}) =>
    models.Sighting.create({
      userId: user._id,
      domainId: domain._id,
      lookalike,
      severity: "high",
      ...extra,
    });
  return { ...models, ...app, user, domain, sight };
}

test("the DNS filters page needs a signed-in user", async (t) => {
  const { base } = await signedIn(t);
  const res = await fetch(`${base}/dns-filters`, { redirect: "manual" });
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /^\/login\?next=/);
});

test("the page lists open sightings to review and the five filters, with a sidebar entry", async (t) => {
  const { fetchWithCookies, sight } = await signedIn(t);
  const s = await sight("acme-login.com");
  await sight("acme-closed.com", { state: "dismissed" });
  const html = await (await fetchWithCookies("/dns-filters")).text();
  assert.match(html, /acme-login\.com/);
  assert.ok(html.includes(`/dns-filters/block/${s._id}`));
  assert.doesNotMatch(html, /acme-closed\.com/);
  for (const label of ["Cloudflare Gateway", "Cisco Umbrella", "NextDNS", "RPZ", "Windows DNS"])
    assert.ok(html.includes(label), label);
  assert.match(html, /href="\/dns-filters"[^>]*aria-current="page"/);
});

test("the confirm page says what, where and until when; the box is required", async (t) => {
  const { fetchWithCookies, post, sight, user } = await signedIn(t);
  const s = await sight("acme-login.com");
  const page = await (await fetchWithCookies(`/dns-filters/block/${s._id}`)).text();
  assert.match(page, /acme-login\.com/);
  assert.match(page, /every name under it/);
  assert.match(page, /24 hours/);
  assert.match(page, /name="confirm"/);
  const noBox = await post(`/dns-filters/block/${s._id}`, { days: "30" });
  assert.equal(noBox.status, 400);
  assert.match(await noBox.text(), /Tick the box/);
  assert.equal(await DnsFilterEntry.countDocuments(), 0);
  const ok = await post(`/dns-filters/block/${s._id}`, { days: "14", confirm: "yes" });
  assert.equal(ok.status, 302);
  assert.equal(ok.headers.get("location"), "/dns-filters?done=scheduled");
  const e = await DnsFilterEntry.findOne({ userId: user._id });
  assert.equal(e.state, "pending");
  assert.equal(e.days, 14);
  assert.equal(mailer.outbox.filter((m) => /DNS block scheduled/.test(m.subject)).length, 1);
});

test("a lookalike that covers an own domain is refused with the reason", async (t) => {
  const { post, sight } = await signedIn(t);
  const s = await sight("mail.acme.com");
  const res = await post(`/dns-filters/block/${s._id}`, { days: "30", confirm: "yes" });
  assert.equal(res.status, 400);
  assert.match(await res.text(), /one of your own watched domains/);
});

test("another account's sighting is a 404", async (t) => {
  const { fetchWithCookies, Sighting, Domain } = await signedIn(t);
  const other = await Sighting.create({
    userId: new Domain()._id,
    domainId: new Domain()._id,
    lookalike: "x-login.com",
  });
  const res = await fetchWithCookies(`/dns-filters/block/${other._id}`);
  assert.equal(res.status, 404);
  assert.equal((await fetchWithCookies("/dns-filters/block/not-an-id")).status, 404);
});

test("cancel and renew from the blocks table", async (t) => {
  const { post, sight, user } = await signedIn(t);
  const s = await sight("acme-login.com");
  await post(`/dns-filters/block/${s._id}`, { days: "14", confirm: "yes" });
  const e = await DnsFilterEntry.findOne({ userId: user._id });
  const renew = await post(`/dns-filters/entries/${e._id}/renew`, { days: "60" });
  assert.equal(renew.status, 302);
  assert.equal((await DnsFilterEntry.findById(e._id)).days, 60);
  assert.equal((await post(`/dns-filters/entries/${e._id}/renew`, { days: "200" })).status, 302);
  assert.equal((await DnsFilterEntry.findById(e._id)).days, 60);
  const cancel = await post(`/dns-filters/entries/${e._id}/cancel`, {});
  assert.equal(cancel.status, 302);
  assert.equal((await DnsFilterEntry.findById(e._id)).state, "cancelled");
});

test("connecting a vendor never shows the secret again; a bad id is refused", async (t) => {
  const { post, fetchWithCookies } = await signedIn(t);
  const bad = await post("/dns-filters/providers/cloudflare", {
    accountId: "nope",
    listId: "3f6f3c1e-4a51-4c3f-9a5e-1d2c3b4a5f60",
    token: "cf-secret-token-value",
  });
  assert.equal(bad.status, 400);
  assert.doesNotMatch(await bad.text(), /cf-secret-token-value/);
  const ok = await post("/dns-filters/providers/cloudflare", {
    accountId: "0123456789abcdef0123456789abcdef",
    listId: "3f6f3c1e-4a51-4c3f-9a5e-1d2c3b4a5f60",
    token: "cf-secret-token-value",
  });
  assert.equal(ok.status, 302);
  const html = await (await fetchWithCookies("/dns-filters")).text();
  assert.match(html, /0123456789abcdef0123456789abcdef/);
  assert.doesNotMatch(html, /cf-secret-token-value/);
  assert.match(html, /Connected/);
  const off = await post("/dns-filters/providers/cloudflare/disconnect", {});
  assert.equal(off.status, 302);
  await jobs.tick({ now: new Date() });
  const cfg = await DnsFilterConfig.findOne({});
  assert.equal(cfg.cloudflare.token, undefined);
});

test("defaults and the partner list save from their forms", async (t) => {
  const { post } = await signedIn(t);
  assert.equal((await post("/dns-filters/defaults", { warnHours: "4", days: "10" })).status, 302);
  const bad = await post("/dns-filters/defaults", { warnHours: "99", days: "10" });
  assert.equal(bad.status, 400);
  assert.match(await bad.text(), /0 to 72 hours/);
  await post("/dns-filters/partners", { partners: "northwind.example\nfabrikam.example" });
  const cfg = await DnsFilterConfig.findOne({});
  assert.equal(cfg.warnHours, 4);
  assert.equal(cfg.days, 10);
  assert.deepEqual([...cfg.partners], ["northwind.example", "fabrikam.example"]);
});

test("the feed token is shown once; both feeds answer with it and 404 without it", async (t) => {
  const { post, fetchWithCookies, base, sight, user } = await signedIn(t);
  const res = await post("/dns-filters/feed-token", {});
  assert.equal(res.status, 200);
  const html = await res.text();
  const m = html.match(/\/dns-filters\/feed\/([A-Za-z0-9_-]{43})\/rpz\.zone/);
  assert.ok(m, "the page shows the feed URL once");
  const token = m[1];
  assert.doesNotMatch(await (await fetchWithCookies("/dns-filters")).text(), new RegExp(token));

  await post("/dns-filters/defaults", { warnHours: "0", days: "10" });
  const s = await sight("acme-login.com");
  await post(`/dns-filters/block/${s._id}`, { confirm: "yes" });
  await jobs.tick({ now: new Date(Date.now() + 1000) });

  const zone = await fetch(`${base}/dns-filters/feed/${token}/rpz.zone`);
  assert.equal(zone.status, 200);
  assert.match(zone.headers.get("content-type"), /^text\/dns/);
  assert.equal(zone.headers.get("cache-control"), "no-store");
  const text = await zone.text();
  assert.match(text, /IN SOA localhost\./);
  assert.match(text, /^acme-login\.com CNAME \.$/m);
  assert.match(text, /^\*\.acme-login\.com CNAME \.$/m);

  const withOrigin = await (
    await fetch(`${base}/dns-filters/feed/${token}/rpz.zone?origin=threatwatcher.rpz`)
  ).text();
  assert.match(withOrigin, /^\$ORIGIN threatwatcher\.rpz\.$/m);

  const win = await fetch(`${base}/dns-filters/feed/${token}/windows.json`);
  assert.equal(win.status, 200);
  const body = /** @type {any} */ (await win.json());
  assert.equal(body.account, String(user._id));
  assert.deepEqual(
    body.entries.map((e) => e.host),
    ["acme-login.com"]
  );
  assert.deepEqual(body.protected, ["acme.com"]);

  const cfg = await DnsFilterConfig.findOne({ userId: user._id });
  assert.ok(cfg.lastPull.rpz && cfg.lastPull.windows);
  const wrong = await fetch(`${base}/dns-filters/feed/${"A".repeat(43)}/rpz.zone`);
  assert.equal(wrong.status, 404);
  assert.equal((await fetch(`${base}/dns-filters/feed/x/windows.json`)).status, 404);
});

test("the feed routes are mounted before the request logger, so tokens never reach the log", () => {
  const stack = createApp()._router.stack;
  const feedAt = stack.findIndex(
    (l) => l.regexp && l.regexp.test("/dns-filters/feed/abc/rpz.zone") && l.name === "router"
  );
  // pino-http's middleware carries the logger it writes with.
  const loggerAt = stack.findIndex((l) => l.handle && l.handle.logger);
  assert.ok(feedAt >= 0, "feed router found");
  assert.ok(loggerAt >= 0, "request logger found");
  assert.ok(feedAt < loggerAt, `feed router (${feedAt}) before logger (${loggerAt})`);
});

test("signed-in users can download the Windows script, its example config and the setup notes", async (t) => {
  const { fetchWithCookies, base } = await signedIn(t);
  const ps = await fetchWithCookies("/dns-filters/downloads/Sync-ThreatWatcherDnsPolicy.ps1");
  assert.equal(ps.status, 200);
  assert.match(
    ps.headers.get("content-disposition"),
    /attachment; filename="Sync-ThreatWatcherDnsPolicy\.ps1"/
  );
  assert.match(await ps.text(), /Add-DnsServerQueryResolutionPolicy/);
  for (const name of ["dns-config.example.json", "windows-dns-README.md", "rpz-README.md"])
    assert.equal((await fetchWithCookies(`/dns-filters/downloads/${name}`)).status, 200, name);
  assert.equal(
    (await fetchWithCookies("/dns-filters/downloads/..%2F..%2Fpackage.json")).status,
    404
  );
  assert.equal((await fetchWithCookies("/dns-filters/downloads/Harness.ps1")).status, 404);
  const anon = await fetch(`${base}/dns-filters/downloads/Sync-ThreatWatcherDnsPolicy.ps1`, {
    redirect: "manual",
  });
  assert.equal(anon.status, 302);
  const page = await (await fetchWithCookies("/dns-filters")).text();
  assert.match(page, /href="\/dns-filters\/downloads\/Sync-ThreatWatcherDnsPolicy\.ps1"/);
});
