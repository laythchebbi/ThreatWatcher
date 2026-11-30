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
  await models.User.updateOne({ email: "p@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "p@example.com" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    nextWatchAt: new Date(Date.now() + 3600_000),
    baselineDoneAt: new Date(),
  });
  const mk = (over) =>
    models.Sighting.create({
      userId: user._id,
      domainId: domain._id,
      severity: "medium",
      similarity: 0.8,
      dns: { resolves: true, a: ["1.1.1.1"], mx: [], ns: [] },
      ...over,
    });
  const open = await mk({ lookalike: "acme-c0rp.com" });
  const inactive = await mk({
    lookalike: "acme-corp.co",
    inactive: true,
    dns: { resolves: false, a: [], mx: [], ns: [] },
  });
  const ignored = await mk({ lookalike: "acme-corp.net", state: "ignored" });
  await models.Event.create({
    userId: user._id,
    domainId: domain._id,
    sightingId: open._id,
    kind: "dns_live",
    severity: "medium",
    at: new Date(),
    payload: { lookalike: "acme-c0rp.com" },
  });
  return { ...models, ...app, user, domain, open, inactive, ignored };
}

test("another user's domain is 404 on page and actions", async (t) => {
  const { fetchWithCookies, post, Domain, User, open } = await setup(t);
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const theirs = await Domain.create({ userId: other._id, name: "other.example" });
  assert.equal((await fetchWithCookies(`/domains/${theirs._id}`, json)).status, 404);
  assert.equal(
    (await post(`/domains/${theirs._id}/sightings/${open._id}/dismiss`, {}, json)).status,
    404
  );
  assert.equal((await post(`/domains/${theirs._id}/scan`, {}, json)).status, 404);
});

test("dismiss stores the severity at dismissal, ignore and reopen change state", async (t) => {
  const { post, Sighting, domain, open } = await setup(t);
  const dismissed = await post(`/domains/${domain._id}/sightings/${open._id}/dismiss`, {}, json);
  assert.equal(dismissed.status, 200);
  assert.deepEqual(await dismissed.json(), { ok: true, state: "dismissed" });
  const s = await Sighting.findById(open._id);
  assert.equal(s.state, "dismissed");
  assert.equal(s.dismissedAtSeverity, "medium");
  await post(`/domains/${domain._id}/sightings/${open._id}/ignore`, {}, json);
  assert.equal((await Sighting.findById(open._id)).state, "ignored");
  const reopened = await post(`/domains/${domain._id}/sightings/${open._id}/reopen`, {}, json);
  assert.deepEqual(await reopened.json(), { ok: true, state: "open" });
});

test("a sighting under another domain is 404", async (t) => {
  const { post, Domain, user, domain, open } = await setup(t);
  const second = await Domain.create({ userId: user._id, name: "second.example" });
  assert.equal(
    (await post(`/domains/${second._id}/sightings/${open._id}/dismiss`, {}, json)).status,
    404
  );
  assert.equal(
    (await post(`/domains/${domain._id}/sightings/000000000000000000000000/dismiss`, {}, json))
      .status,
    404
  );
});

test("scan now makes an idle domain claimable immediately", async (t) => {
  const { post, Domain, domain } = await setup(t);
  const res = await post(`/domains/${domain._id}/scan`, {});
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), `/domains/${domain._id}`);
  const d = await Domain.findById(domain._id);
  assert.ok(d.nextWatchAt <= new Date());
  assert.equal(d.watchingSince, null);
});

test("scan now leaves a running watch alone, so no second watch overlaps it", async (t) => {
  const { post, Domain, domain } = await setup(t);
  const since = new Date(Date.now() - 30_000);
  await Domain.updateOne({ _id: domain._id }, { watchingSince: since });
  const before = await Domain.findById(domain._id);
  const res = await post(`/domains/${domain._id}/scan`, {});
  assert.equal(res.status, 302);
  const d = await Domain.findById(domain._id);
  assert.equal(d.watchingSince.getTime(), since.getTime(), "lock kept");
  assert.equal(d.nextWatchAt.getTime(), before.nextWatchAt.getTime(), "nothing queued behind it");
});

test("scan now takes over a lock abandoned for more than 20 minutes", async (t) => {
  const { post, Domain, domain } = await setup(t);
  await Domain.updateOne(
    { _id: domain._id },
    { watchingSince: new Date(Date.now() - 21 * 60_000) }
  );
  await post(`/domains/${domain._id}/scan`, {});
  const d = await Domain.findById(domain._id);
  assert.equal(d.watchingSince, null);
  assert.ok(d.nextWatchAt <= new Date());
});

test("while a watch runs or is due, the page says so in a live status line and never reloads itself", async (t) => {
  const { fetchWithCookies, Domain, domain } = await setup(t);
  const page = async () => (await fetchWithCookies(`/domains/${domain._id}`)).text();
  const statusLine = new RegExp(
    `role="status" aria-live="polite" data-watch-status="/domains/${domain._id}/status"`
  );

  const idle = await page();
  assert.doesNotMatch(idle, /http-equiv="refresh"/);
  assert.doesNotMatch(idle, statusLine, "nothing to poll when idle");

  await Domain.updateOne({ _id: domain._id }, { watchingSince: new Date() });
  const running = await page();
  assert.doesNotMatch(running, /http-equiv="refresh"/, "a reload moves focus (WCAG 2.2.1)");
  assert.match(running, statusLine);
  assert.match(running, /Watch running/);
  assert.match(running, /type="submit" disabled>Scan now/);

  await Domain.updateOne(
    { _id: domain._id },
    { watchingSince: null, nextWatchAt: new Date(Date.now() - 1000) }
  );
  const queued = await page();
  assert.match(queued, statusLine);
  assert.match(queued, /Watch queued/);
  assert.match(queued, /type="submit" disabled>Scan now/);
});

test("the status endpoint reports running, queued or done, and only to the owner", async (t) => {
  const { fetchWithCookies, Domain, domain, User } = await setup(t);
  const status = async () => {
    const res = await fetchWithCookies(`/domains/${domain._id}/status`, json);
    return { code: res.status, body: res.status === 200 ? await res.json() : null };
  };

  await Domain.updateOne({ _id: domain._id }, { watchingSince: new Date() });
  assert.deepEqual((await status()).body.watching, "running");

  await Domain.updateOne(
    { _id: domain._id },
    { watchingSince: null, nextWatchAt: new Date(Date.now() - 1000) }
  );
  assert.equal((await status()).body.watching, "queued");

  const done = new Date();
  await Domain.updateOne(
    { _id: domain._id },
    { nextWatchAt: new Date(Date.now() + 3600_000), lastWatchedAt: done }
  );
  const r = await status();
  assert.equal(r.body.watching, null);
  assert.equal(r.body.lastWatchedAt, done.toISOString());

  const other = await User.create({ email: "x@example.com", passwordHash: "x" });
  await Domain.updateOne({ _id: domain._id }, { userId: other._id });
  assert.equal((await status()).code, 404);
});

test("page shows the timeline and groups sightings into tabs", async (t) => {
  const { fetchWithCookies, domain } = await setup(t);
  const res = await fetchWithCookies(`/domains/${domain._id}`);
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /Now resolves in DNS/, "event kinds read as words");
  assert.match(html, /data-tab="watched"[^>]*>[\s\S]*?acme-c0rp\.com/);
  assert.match(html, /data-tab="inactive"[^>]*>[\s\S]*?acme-corp\.co\b/);
  assert.match(html, /data-tab="ignored"[^>]*>[\s\S]*?acme-corp\.net/);
  assert.match(html, /Scan now/);
});

test("sightings sort worst first and the page opens on the tab holding the worst open one", async (t) => {
  const { fetchWithCookies, Sighting, user, domain } = await setup(t);
  const base = { userId: user._id, domainId: domain._id, firstSeenAt: new Date() };
  await Sighting.create({ ...base, lookalike: "low-one.com", severity: "low" });
  await Sighting.create({ ...base, lookalike: "crit-one.com", severity: "critical" });
  await Sighting.create({ ...base, lookalike: "high-one.com", severity: "high" });
  const html = await (await fetchWithCookies(`/domains/${domain._id}`)).text();
  const panel = html.match(/data-tab="new"[^>]*>([\s\S]*?)<\/table>/)[1];
  const order = ["crit-one.com", "high-one.com", "low-one.com"].map((n) => panel.indexOf(n));
  assert.ok(
    order.every((i) => i > 0),
    "all three in the New tab"
  );
  assert.deepEqual(
    [...order].sort((a, b) => a - b),
    order,
    "critical, then high, then low"
  );
  assert.match(html, /data-tab="new"(?![^>]*hidden)/, "New tab is the open one");
  assert.match(html, /data-tab="watched"[^>]*hidden/);
});

test("case numbers follow creation order and survive deleting an earlier domain", async (t) => {
  const { fetchWithCookies, post, Domain, user, domain } = await setup(t);
  const second = await Domain.create({ userId: user._id, name: "second-brand.com" });
  const page = async (id) => (await fetchWithCookies(`/domains/${id}`)).text();
  assert.match(await page(second._id), /TARGET 02/);
  assert.match(await page(domain._id), /TARGET 01/);
  assert.equal((await post(`/domains/${domain._id}/delete`, {})).status, 302);
  assert.match(await page(second._id), /TARGET 02/, "number kept after the first is deleted");
  const res = await post("/domains", { name: "third-brand.com" });
  assert.equal(res.status, 302);
  const third = await Domain.findOne({ name: "third-brand.com" });
  assert.equal(third.target, 3, "new domains take max + 1, not a reused number");
});

test("the status endpoint briefs what the finished watch found since the page asked", async (t) => {
  const { fetchWithCookies, Domain, Event, domain, user } = await setup(t);
  // An hour ahead, clear of the events the shared setup creates.
  const since = new Date(Date.now() + 3600_000);
  const ev = (kind, severity, offset) => ({
    userId: user._id,
    domainId: domain._id,
    kind,
    severity,
    at: new Date(since.getTime() + offset),
    payload: { lookalike: `x${offset}.com` },
  });
  await Event.create([
    ev("new_lookalike", "high", 1000),
    ev("new_lookalike", "low", 2000),
    ev("dns_live", "medium", 3000),
    ev("new_lookalike", "critical", -10_000), // before the watch: not counted
  ]);
  await Domain.updateOne({ _id: domain._id }, { lastWatchedAt: new Date() });
  const url = `/domains/${domain._id}/status?since=${encodeURIComponent(since.toISOString())}`;
  const body = await (await fetchWithCookies(url, json)).json();
  assert.deepEqual(body.found, { events: 3, newLookalikes: 2, urgent: 1 });

  const plain = await (await fetchWithCookies(`/domains/${domain._id}/status`, json)).json();
  assert.equal(plain.found, null, "no since, no briefing");
  const bad = await (
    await fetchWithCookies(`/domains/${domain._id}/status?since=nope`, json)
  ).json();
  assert.equal(bad.found, null);
});

test("empty New and Changed tabs say when the next watch looks again", async (t) => {
  const { fetchWithCookies, Domain, user } = await setup(t);
  const next = new Date("2031-01-02T03:04:00Z");
  const fresh = await Domain.create({
    userId: user._id,
    name: "quiet-corp.com",
    nextWatchAt: next,
    lastWatchedAt: new Date(),
    baselineDoneAt: new Date(),
  });
  const html = await (await fetchWithCookies(`/domains/${fresh._id}`)).text();
  assert.match(
    html,
    /No lookalike first seen in the last 7 days\. Next watch 2031-01-02 03:04 UTC\./
  );
  assert.match(
    html,
    /No lookalike changed its DNS in the last 7 days\. Next watch 2031-01-02 03:04 UTC\./
  );
  assert.match(html, /Nothing ignored\./, "tabs a watch cannot fill keep their plain copy");
});
