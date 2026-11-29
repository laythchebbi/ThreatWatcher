const { test } = require("node:test");
const assert = require("node:assert/strict");
const pd = require("../src/services/alerts/ticketing/pagerduty");
const fx = require("./helpers/ticketing-fixtures");

const ROUTING = "R0123456789abcdef0123456789abcdE";
const connector = {
  _id: "c3",
  kind: "pagerduty",
  url: "https://events.pagerduty.com/v2/enqueue",
  secret: ROUTING,
  settings: { region: "us" },
};
const input = (type = "alert", events = fx.events) => ({
  type,
  user: fx.user,
  domain: fx.domain,
  events,
  baseUrl: fx.baseUrl,
});
const KEY_A = "tw-sighting-665f0000000000000000000a";
const accepted = (key) => ({
  ok: true,
  status: 202,
  json: { status: "success", message: "Event processed", dedup_key: key },
});

test("validate needs a 32-character integration key and sets the URL from the region", () => {
  const us = pd.validate({ secret: ROUTING, settings: { region: "us" } });
  assert.equal(us.ok, true);
  assert.equal(us.value.url, "https://events.pagerduty.com/v2/enqueue");
  const eu = pd.validate({
    url: "https://evil.example/x",
    secret: ROUTING,
    settings: { region: "eu" },
  });
  assert.equal(
    eu.value.url,
    "https://events.eu.pagerduty.com/v2/enqueue",
    "a supplied URL is ignored"
  );
  assert.equal(
    pd.validate({ secret: ROUTING, settings: {} }).value.settings.region,
    "us",
    "default region"
  );
  assert.equal(pd.validate({ secret: "short", settings: { region: "us" } }).ok, false);
  assert.equal(pd.validate({ secret: `${ROUTING}x`, settings: { region: "us" } }).ok, false);
  assert.equal(pd.validate({ secret: ROUTING, settings: { region: "apac" } }).ok, false);
});

test("format builds a trigger per sighting with the sighting dedup key and mapped severity", () => {
  const { tickets } = pd.format(input(), connector);
  assert.equal(tickets.length, 2);
  const [a, b] = tickets;
  assert.equal(a.key, KEY_A);
  assert.equal(a.action, "trigger");
  assert.equal(a.body.event_action, "trigger");
  assert.equal(a.body.dedup_key, KEY_A);
  assert.ok(!("routing_key" in a.body), "the key is added at send time, never stored in a message");
  const p = a.body.payload;
  assert.equal(p.summary, "[Threat Watcher] CRITICAL: acme-login.com imitates acme.com");
  assert.ok(p.summary.length <= 1024);
  assert.equal(p.severity, "critical");
  assert.equal(b.body.payload.severity, "error", "high maps to error");
  assert.equal(p.source, "acme-login.com");
  assert.equal(p.component, "acme.com");
  assert.equal(p.group, "lookalike-domains");
  assert.equal(p.class, "page_mimics_login");
  assert.equal(p.timestamp, "2026-11-29T10:05:00.000Z");
  assert.equal(p.custom_details.registrar, "Example Registrar, Inc.");
  assert.deepEqual(p.custom_details.changes, [
    "2026-11-29 10:00 UTC  new lookalike (medium)",
    "2026-11-29 10:05 UTC  page mimics login (critical)",
  ]);
  assert.deepEqual(a.body.links, [
    {
      href: "https://tw.example.net/domains/665f00000000000000000001",
      text: "Open acme.com in Threat Watcher",
    },
  ]);
  assert.equal(a.body.client, "Threat Watcher");
  assert.ok(!JSON.stringify(tickets).includes(".onion"));
  assert.ok(a.body.dedup_key.length <= 255);
});

test("medium and low map to warning and info", () => {
  const sev = (s) =>
    pd.format(
      input("alert", [fx.ev("x", fx.sightingB, "dns_live", s, "2026-11-29T10:00:00Z")]),
      connector
    ).tickets[0].body.payload.severity;
  assert.equal(sev("medium"), "warning");
  assert.equal(sev("low"), "info");
});

test("a sighting whose latest event is gone resolves its alert", () => {
  const events = [
    fx.ev("g1", fx.sightingB, "dns_live", "high", "2026-11-29T09:00:00Z"),
    fx.ev("g2", fx.sightingB, "gone", "low", "2026-11-29T11:00:00Z"),
  ];
  const [t] = pd.format(input("alert", events), connector).tickets;
  assert.equal(t.action, "resolve");
  assert.deepEqual(t.body, {
    event_action: "resolve",
    dedup_key: "tw-sighting-665f0000000000000000000b",
  });
});

test("baseline pages nobody; test asks for a check", () => {
  assert.deepEqual(pd.format(input("baseline"), connector), { tickets: [] });
  assert.deepEqual(pd.format(input("test"), connector), { test: true });
});

test("send posts each event to the region's enqueue URL with the routing key", async () => {
  const msg = pd.format(input(), connector);
  const post = fx.stubPost([accepted(KEY_A), accepted("tw-sighting-665f0000000000000000000b")]);
  const r = await pd.send(connector, msg, { post });
  assert.equal(r.ok, true);
  assert.deepEqual(r.results[0], { key: KEY_A, ok: true, action: "trigger", ref: KEY_A });
  const [first] = post.calls;
  assert.equal(first.url, "https://events.pagerduty.com/v2/enqueue");
  assert.equal(first.opts.method, "POST");
  assert.equal(first.opts.headers["Content-Type"], "application/json");
  assert.equal(first.body.routing_key, ROUTING);
  assert.equal(first.body.dedup_key, KEY_A);
  assert.notEqual(
    first.opts.retry,
    false,
    "events are idempotent by dedup key, so retries are safe"
  );
  assert.ok(!("routing_key" in msg.tickets[0].body), "the message itself is not changed");
});

test("send uses the EU host for an EU connector, whatever url says", async () => {
  const eu = { ...connector, url: "https://evil.example/x", settings: { region: "eu" } };
  const post = fx.stubPost([accepted(KEY_A)]);
  await pd.send(eu, pd.format(input("alert", fx.events.slice(0, 1)), eu), { post });
  assert.equal(post.calls[0].url, "https://events.eu.pagerduty.com/v2/enqueue");
});

test("a 400 is reported and never shows the routing key", async () => {
  const post = fx.stubPost([{ ok: false, status: 400 }]);
  const r = await pd.send(connector, pd.format(input("alert", fx.events.slice(0, 1)), connector), {
    post,
  });
  assert.equal(r.ok, false);
  assert.equal(r.error, "http_400");
  assert.ok(!JSON.stringify(r).includes(ROUTING));
});

test("check triggers an info test event and resolves it at once", async () => {
  const post = fx.stubPost([accepted("tw-test-c3"), accepted("tw-test-c3")]);
  assert.deepEqual(await pd.check(connector, { post }), { ok: true });
  const [trig, res] = post.calls;
  assert.equal(trig.body.event_action, "trigger");
  assert.equal(trig.body.dedup_key, "tw-test-c3");
  assert.equal(trig.body.payload.severity, "info");
  assert.equal(res.body.event_action, "resolve");
  assert.equal(res.body.dedup_key, "tw-test-c3");
  assert.equal(res.body.routing_key, ROUTING);
  const failed = fx.stubPost([{ ok: false, status: 400 }]);
  assert.deepEqual(await pd.check(connector, { post: failed }), { ok: false, error: "http_400" });
  assert.equal(failed.calls.length, 1, "no resolve after a failed trigger");
});

test("resolve() closes the alert for a dismissed sighting", async () => {
  const post = fx.stubPost([accepted(KEY_A)]);
  const r = await pd.resolve(connector, "665f0000000000000000000a", { post });
  assert.deepEqual(r, { ok: true });
  assert.deepEqual(post.calls[0].body, {
    routing_key: ROUTING,
    event_action: "resolve",
    dedup_key: KEY_A,
  });
});

test("describe names the region and masks the key", () => {
  assert.equal(pd.describe(connector), "Events API v2 (US) · key …bcdE");
});
