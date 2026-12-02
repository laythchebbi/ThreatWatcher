const { test } = require("node:test");
const assert = require("node:assert/strict");
const c = require("../src/services/alerts/ticketing/common");
const fx = require("./helpers/ticketing-fixtures");

test("keyFor uses the sighting ID, then the mention ID, then the event ID", () => {
  assert.equal(
    c.keyFor({ sightingId: "665f0000000000000000000a" }),
    "tw-sighting-665f0000000000000000000a"
  );
  assert.equal(c.keyFor({ mentionId: "m1", _id: "e9" }), "tw-mention-m1");
  assert.equal(c.keyFor({ _id: "e9" }), "tw-event-e9");
  assert.ok(c.keyFor({ sightingId: "665f0000000000000000000a" }).length <= 100);
});

test("groupByKey keeps one group per sighting with its worst severity and latest event", () => {
  const groups = c.groupByKey(fx.events);
  assert.equal(groups.length, 2);
  const a = groups.find((g) => g.key === "tw-sighting-665f0000000000000000000a");
  assert.equal(a.severity, "critical");
  assert.equal(a.latest.kind, "page_mimics_login");
  assert.equal(a.lookalike, "acme-login.com");
  assert.deepEqual(
    a.events.map((e) => e._id),
    ["e1", "e2"]
  );
  const b = groups.find((g) => g.key.endsWith("b"));
  assert.equal(b.severity, "high");
  assert.equal(groups[0], a, "worst severity first");
});

test("groupByKey falls back to payload.lookalike when the sighting is not populated", () => {
  const [g] = c.groupByKey([
    {
      _id: "e",
      sightingId: "s1",
      kind: "dns_live",
      severity: "low",
      at: new Date(),
      payload: { lookalike: "x.com" },
    },
  ]);
  assert.equal(g.lookalike, "x.com");
});

test("stripOnion removes onion hosts and clip respects its limit", () => {
  assert.ok(!c.stripOnion(`see http://${fx.ONION}/x now`).includes(".onion"));
  assert.equal(c.stripOnion("plain text"), "plain text");
  assert.equal(c.clip("abcdef", 4), "abc…");
  assert.equal(c.clip("abc", 4), "abc");
  assert.ok(c.clip("x".repeat(500), 255).length <= 255);
});

test("facts lists the sighting details the analyst needs", () => {
  const [a] = c.groupByKey(fx.events);
  const text = c
    .facts(a)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
  assert.match(text, /Registrar: Example Registrar, Inc\./);
  assert.match(text, /Registered: 2026-11-27/);
  assert.match(text, /IP addresses: 203\.0\.113\.7/);
  assert.match(text, /MX: mx\.acme-login\.com/);
  assert.match(text, /Certificate issuer: R11/);
  assert.match(text, /Page: HTTP 200, "Acme sign in"/);
  assert.match(text, /Login form: yes/);
});

test("changes lists event kinds with UTC times and no onion address", () => {
  const [a] = c.groupByKey(fx.events);
  const lines = c.changes(a);
  assert.deepEqual(lines, [
    "2026-11-29 10:00 UTC  new lookalike (medium)",
    "2026-11-29 10:05 UTC  page mimics login (critical)",
  ]);
});

test("deepLink points at the domain page", () => {
  assert.equal(
    c.deepLink(fx.baseUrl, fx.domain._id),
    "https://tw.example.net/domains/665f00000000000000000001"
  );
  assert.equal(c.deepLink("https://tw.example.net/", "d1"), "https://tw.example.net/domains/d1");
});

test("call maps statuses to errors and never echoes the URL or secret", async () => {
  const ok = await c.call(
    fx.stubPost([{ ok: true, status: 201, json: { key: "SEC-1" } }]),
    "https://a.example/x?token=s3cret",
    {}
  );
  assert.deepEqual(ok, { ok: true, status: 201, json: { key: "SEC-1" } });
  for (const [status, error] of [
    [401, "auth_failed"],
    [403, "auth_failed"],
    [404, "http_404"],
    [500, "http_500"],
  ]) {
    const r = await c.call(
      fx.stubPost([{ ok: false, status }]),
      "https://a.example/x?token=s3cret",
      {}
    );
    assert.equal(r.ok, false);
    assert.equal(r.error, error);
  }
  const net = await c.call(
    fx.stubPost([{ ok: false, error: "private_target" }]),
    "https://a.example/x",
    {}
  );
  assert.equal(net.error, "private_target");
  const thrown = await c.call(
    fx.stubPost([
      () => {
        throw new Error("connect ECONNREFUSED https://a.example/x?token=s3cret");
      },
    ]),
    "https://a.example/x?token=s3cret",
    {}
  );
  assert.equal(thrown.error, "network");
  assert.ok(!JSON.stringify(thrown).includes("s3cret"));
});

test("basicAuth encodes user:secret", () => {
  assert.equal(c.basicAuth("fred", "fred"), "Basic ZnJlZDpmcmVk");
});

test("maskSecret keeps the last four characters", () => {
  assert.equal(c.maskSecret("abcdefgh1234"), "…1234");
  assert.equal(c.maskSecret(""), "");
});
