const { test } = require("node:test");
const assert = require("node:assert/strict");
const sn = require("../src/services/alerts/ticketing/servicenow");
const fx = require("./helpers/ticketing-fixtures");

const connector = {
  _id: "c2",
  kind: "servicenow",
  url: "https://acme.service-now.com",
  secret: "sn-password-5678",
  settings: {
    username: "tw.integration",
    assignmentGroup: "SOC",
    callerId: "",
    category: "security",
  },
};
const input = (type = "alert", events = fx.events) => ({
  type,
  user: fx.user,
  domain: fx.domain,
  events,
  baseUrl: fx.baseUrl,
});
const KEY_A = "tw-sighting-665f0000000000000000000a";
const AUTH = `Basic ${Buffer.from("tw.integration:sn-password-5678").toString("base64")}`;

test("validate accepts a service-now.com instance and refuses anything else", () => {
  const ok = sn.validate({
    url: "https://acme.service-now.com/now/nav/ui",
    secret: "p",
    settings: { username: "u" },
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.value.url, "https://acme.service-now.com");
  const base = { url: connector.url, secret: "p", settings: { username: "u" } };
  const no = (patch, why) => assert.equal(sn.validate({ ...base, ...patch }).ok, false, why);
  no({ url: "http://acme.service-now.com" }, "http");
  no({ url: "https://acme.service-now.com.evil.example" }, "suffix trick");
  no({ url: "https://service-now.com" }, "bare apex");
  no({ url: "https://acme.example.com" }, "other host");
  no({ settings: { username: "" } }, "username");
  no({ secret: "" }, "password");
  no({ settings: { username: "u", assignmentGroup: "x".repeat(101) } }, "long group");
});

test("format builds an incident per sighting with impact, urgency and correlation_id", () => {
  const { tickets } = sn.format(input(), connector);
  assert.equal(tickets.length, 2);
  const [a, b] = tickets;
  assert.equal(a.key, KEY_A);
  assert.equal(
    a.body.short_description,
    "[Threat Watcher] CRITICAL: acme-login.com imitates acme.com"
  );
  assert.ok(a.body.short_description.length <= 160);
  assert.equal(a.body.impact, "1");
  assert.equal(a.body.urgency, "1");
  assert.equal(b.body.impact, "1");
  assert.equal(b.body.urgency, "2", "high is 1/2");
  assert.equal(a.body.correlation_id, KEY_A);
  assert.ok(a.body.correlation_id.length <= 100);
  assert.equal(a.body.correlation_display, "Threat Watcher");
  assert.equal(a.body.assignment_group, "SOC");
  assert.equal(a.body.category, "security");
  assert.ok(!("caller_id" in a.body), "empty optional fields are left out");
  assert.ok(!("priority" in a.body), "priority comes from impact and urgency");
  assert.match(a.body.description, /Registrar: Example Registrar, Inc\./);
  assert.match(a.body.description, /page mimics login \(critical\)/);
  assert.match(a.body.description, /https:\/\/tw\.example\.net\/domains\/665f00000000000000000001/);
  assert.ok(!JSON.stringify(tickets).includes(".onion"));
  assert.match(a.update.work_notes, /page mimics login/);
});

test("the severity table maps medium and low", () => {
  const med = sn.format(
    input("alert", [fx.ev("m", fx.sightingB, "dns_live", "medium", "2026-11-29T10:00:00Z")]),
    connector
  );
  assert.deepEqual([med.tickets[0].body.impact, med.tickets[0].body.urgency], ["2", "2"]);
  const low = sn.format(
    input("alert", [fx.ev("l", fx.sightingB, "dns_live", "low", "2026-11-29T10:00:00Z")]),
    connector
  );
  assert.deepEqual([low.tickets[0].body.impact, low.tickets[0].body.urgency], ["2", "3"]);
});

test("baseline opens nothing; test asks for a check", () => {
  assert.deepEqual(sn.format(input("baseline"), connector), { tickets: [] });
  assert.deepEqual(sn.format(input("test"), connector), { test: true });
});

test("send looks up by correlation_id and creates when none exists", async () => {
  const msg = sn.format(input("alert", fx.events.slice(0, 2)), connector);
  const post = fx.stubPost([
    { ok: true, status: 200, json: { result: [] } },
    {
      ok: true,
      status: 201,
      json: { result: { sys_id: "9d385017c611228701d22104cc95c371", number: "INC0010002" } },
    },
  ]);
  const r = await sn.send(connector, msg, { post });
  assert.deepEqual(r, {
    ok: true,
    results: [{ key: KEY_A, ok: true, action: "created", ref: "INC0010002" }],
  });
  const [lookup, create] = post.calls;
  const u = new URL(lookup.url);
  assert.equal(u.origin + u.pathname, "https://acme.service-now.com/api/now/table/incident");
  assert.equal(u.searchParams.get("sysparm_query"), `correlation_id=${KEY_A}`);
  assert.equal(u.searchParams.get("sysparm_fields"), "sys_id,number");
  assert.equal(u.searchParams.get("sysparm_limit"), "1");
  assert.equal(lookup.opts.method, "GET");
  assert.equal(lookup.body, undefined);
  assert.equal(lookup.opts.headers.Authorization, AUTH);
  assert.equal(lookup.opts.headers.Accept, "application/json");
  assert.equal(create.url, "https://acme.service-now.com/api/now/table/incident");
  assert.equal(create.opts.method, "POST");
  assert.equal(create.opts.retry, false);
  assert.deepEqual(create.body, msg.tickets[0].body);
});

test("send adds a work note to the incident it finds", async () => {
  const msg = sn.format(input("alert", fx.events.slice(0, 2)), connector);
  const post = fx.stubPost([
    {
      ok: true,
      status: 200,
      json: { result: [{ sys_id: "9d385017c611228701d22104cc95c371", number: "INC0010002" }] },
    },
    { ok: true, status: 200, json: { result: { sys_id: "9d385017c611228701d22104cc95c371" } } },
  ]);
  const r = await sn.send(connector, msg, { post });
  assert.deepEqual(r.results, [{ key: KEY_A, ok: true, action: "updated", ref: "INC0010002" }]);
  assert.equal(
    post.calls[1].url,
    "https://acme.service-now.com/api/now/table/incident/9d385017c611228701d22104cc95c371"
  );
  assert.equal(post.calls[1].opts.method, "PATCH");
  assert.deepEqual(post.calls[1].body, msg.tickets[0].update);
});

test("auth failures stop the batch and a malformed answer is a failure", async () => {
  const msg = sn.format(input(), connector);
  const denied = fx.stubPost([{ ok: false, status: 403 }]);
  const r = await sn.send(connector, msg, { post: denied });
  assert.equal(r.error, "auth_failed");
  assert.equal(denied.calls.length, 1);
  assert.ok(!JSON.stringify(r).includes(connector.secret));

  const odd = fx.stubPost([
    { ok: true, status: 200, json: { result: [] } },
    { ok: true, status: 201, json: { nothing: true } },
  ]);
  const r2 = await sn.send(connector, sn.format(input("alert", fx.events.slice(0, 1)), connector), {
    post: odd,
  });
  assert.equal(r2.results[0].error, "bad_response");
});

test("a sys_id from the lookup is never trusted into the path unchecked", async () => {
  const msg = sn.format(input("alert", fx.events.slice(0, 1)), connector);
  const post = fx.stubPost([
    { ok: true, status: 200, json: { result: [{ sys_id: "../../sys_user", number: "INC1" }] } },
  ]);
  const r = await sn.send(connector, msg, { post });
  assert.equal(r.results[0].error, "bad_response");
  assert.equal(post.calls.length, 1);
});

test("check reads one incident id", async () => {
  const post = fx.stubPost([{ ok: true, status: 200, json: { result: [] } }]);
  assert.deepEqual(await sn.check(connector, { post }), { ok: true });
  const u = new URL(post.calls[0].url);
  assert.equal(u.pathname, "/api/now/table/incident");
  assert.equal(u.searchParams.get("sysparm_limit"), "1");
  assert.equal(post.calls[0].opts.method, "GET");
});

test("describe shows the instance and user with the password masked", () => {
  assert.equal(
    sn.describe(connector),
    "acme.service-now.com · user tw.integration · password …5678"
  );
});
