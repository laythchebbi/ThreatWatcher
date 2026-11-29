const { test } = require("node:test");
const assert = require("node:assert/strict");
const jira = require("../src/services/alerts/ticketing/jira");
const fx = require("./helpers/ticketing-fixtures");

const connector = {
  _id: "c1",
  kind: "jira",
  url: "https://acme.atlassian.net",
  secret: "jira-api-token-1234",
  settings: { email: "secops@acme.com", projectKey: "SEC", issueType: "Task" },
};
const input = (type = "alert", events = fx.events) => ({
  type,
  user: fx.user,
  domain: fx.domain,
  events,
  baseUrl: fx.baseUrl,
});
const KEY_A = "tw-sighting-665f0000000000000000000a";

test("validate accepts a Jira Cloud site and normalises it to its origin", () => {
  const r = jira.validate({
    url: "https://acme.atlassian.net/jira/software/projects/SEC",
    secret: "t",
    settings: { email: "secops@acme.com", projectKey: "SEC" },
  });
  assert.equal(r.ok, true);
  assert.equal(r.value.url, "https://acme.atlassian.net");
  assert.equal(r.value.settings.issueType, "Task", "default issue type");
});

test("validate refuses http, other hosts, bad project keys and a missing token", () => {
  const base = {
    url: connector.url,
    secret: "t",
    settings: { email: "a@b.co", projectKey: "SEC" },
  };
  const no = (patch, why) => assert.equal(jira.validate({ ...base, ...patch }).ok, false, why);
  no({ url: "http://acme.atlassian.net" }, "http");
  no({ url: "https://acme.atlassian.net.evil.example" }, "suffix trick");
  no({ url: "https://atlassian.net" }, "bare apex");
  no({ url: "https://user:pw@acme.atlassian.net" }, "credentials in URL");
  no({ settings: { email: "a@b.co", projectKey: "sec lower" } }, "project key");
  no({ settings: { email: "a@b.co", projectKey: 'SEC" OR project != "X' } }, "JQL injection");
  no({ settings: { email: "not-an-email", projectKey: "SEC" } }, "email");
  no({ secret: "" }, "token");
  const bad = jira.validate({ ...base, url: "http://acme.atlassian.net" });
  assert.equal(typeof bad.message, "string");
});

test("format builds one issue per sighting with summary, labels and an ADF description", () => {
  const { tickets } = jira.format(input(), connector);
  assert.equal(tickets.length, 2);
  const t = tickets[0];
  assert.equal(t.key, KEY_A);
  assert.equal(t.severity, "critical");
  const f = t.body.fields;
  assert.deepEqual(f.project, { key: "SEC" });
  assert.deepEqual(f.issuetype, { name: "Task" });
  assert.equal(f.summary, "[Threat Watcher] CRITICAL: acme-login.com imitates acme.com");
  assert.ok(f.summary.length <= 255);
  assert.deepEqual(f.labels, ["threat-watcher", KEY_A]);
  assert.ok(
    f.labels.every((l) => !/\s/.test(l)),
    "labels cannot hold spaces"
  );
  assert.equal(f.description.type, "doc");
  assert.equal(f.description.version, 1);
  const json = JSON.stringify(f.description);
  assert.match(json, /Registrar: Example Registrar, Inc\./);
  assert.match(json, /page mimics login \(critical\)/);
  assert.ok(!json.includes(".onion"), "no onion address");
  const links = [];
  JSON.stringify(f.description, (k, v) => {
    if (v && v.type === "link") links.push(v.attrs.href);
    return v;
  });
  assert.deepEqual(
    links,
    ["https://tw.example.net/domains/665f00000000000000000001"],
    "only the deep link is a link"
  );
  assert.equal(t.update.body.type, "doc", "the comment for an existing issue is ADF too");
  assert.match(JSON.stringify(t.update.body), /page mimics login/);
});

test("a very long lookalike keeps the summary within 255 characters", () => {
  const long = { ...fx.sightingA, _id: "s-long", lookalike: `${"a".repeat(240)}.com` };
  const { tickets } = jira.format(
    input("alert", [fx.ev("x", long, "dns_live", "high", "2026-11-29T10:00:00Z")]),
    connector
  );
  assert.ok(tickets[0].body.fields.summary.length <= 255);
});

test("baseline opens no issues; digest opens them like an alert; test asks for a check", () => {
  assert.deepEqual(jira.format(input("baseline"), connector), { tickets: [] });
  assert.equal(jira.format(input("digest"), connector).tickets.length, 2);
  assert.deepEqual(jira.format(input("test"), connector), { test: true });
});

test("send searches by label, creates when none exists, without the transport's retry", async () => {
  const msg = jira.format(input("alert", fx.events.slice(0, 2)), connector);
  const post = fx.stubPost([
    { ok: true, status: 200, json: { issues: [], isLast: true } },
    { ok: true, status: 201, json: { id: "10001", key: "SEC-7" } },
  ]);
  const r = await jira.send(connector, msg, { post });
  assert.equal(r.ok, true);
  assert.deepEqual(r.results, [{ key: KEY_A, ok: true, action: "created", ref: "SEC-7" }]);
  const [search, create] = post.calls;
  assert.equal(search.url, "https://acme.atlassian.net/rest/api/3/search/jql");
  assert.equal(search.opts.method, "POST");
  assert.equal(search.body.jql, `project = "SEC" AND labels = "${KEY_A}"`);
  assert.equal(search.body.maxResults, 1);
  assert.equal(
    search.opts.headers.Authorization,
    `Basic ${Buffer.from("secops@acme.com:jira-api-token-1234").toString("base64")}`
  );
  assert.equal(search.opts.headers.Accept, "application/json");
  assert.equal(create.url, "https://acme.atlassian.net/rest/api/3/issue");
  assert.equal(create.opts.retry, false, "a create is not retried blindly");
  assert.deepEqual(create.body, msg.tickets[0].body);
});

test("send comments on the existing issue instead of opening a second one", async () => {
  const msg = jira.format(input("alert", fx.events.slice(0, 2)), connector);
  const post = fx.stubPost([
    { ok: true, status: 200, json: { issues: [{ id: "10001", key: "SEC-7" }], isLast: true } },
    { ok: true, status: 201, json: { id: "c9" } },
  ]);
  const r = await jira.send(connector, msg, { post });
  assert.deepEqual(r.results, [{ key: KEY_A, ok: true, action: "commented", ref: "SEC-7" }]);
  assert.equal(post.calls[1].url, "https://acme.atlassian.net/rest/api/3/issue/SEC-7/comment");
  assert.deepEqual(post.calls[1].body, msg.tickets[0].update);
});

test("an auth failure stops the batch; other errors are reported per ticket", async () => {
  const msg = jira.format(input(), connector);
  const denied = fx.stubPost([{ ok: false, status: 401 }]);
  const r = await jira.send(connector, msg, { post: denied });
  assert.equal(r.ok, false);
  assert.equal(r.error, "auth_failed");
  assert.equal(denied.calls.length, 1, "no further calls after a 401");

  const mixed = fx.stubPost([
    { ok: true, status: 200, json: { issues: [] } },
    { ok: false, status: 400 },
    { ok: true, status: 200, json: { issues: [] } },
    { ok: true, status: 201, json: { key: "SEC-8" } },
  ]);
  const r2 = await jira.send(connector, msg, { post: mixed });
  assert.equal(r2.ok, false);
  assert.equal(r2.error, "http_400");
  assert.deepEqual(
    r2.results.map((x) => [x.ok, x.error || x.ref]),
    [
      [false, "http_400"],
      [true, "SEC-8"],
    ]
  );
  assert.ok(!JSON.stringify(r2).includes(connector.secret));
});

test("a create answered without an issue key is a failure", async () => {
  const msg = jira.format(input("alert", fx.events.slice(0, 1)), connector);
  const post = fx.stubPost([
    { ok: true, status: 200, json: { issues: [] } },
    { ok: true, status: 201, json: {} },
  ]);
  const r = await jira.send(connector, msg, { post });
  assert.equal(r.results[0].ok, false);
  assert.equal(r.results[0].error, "bad_response");
});

test("check reads the project without creating anything", async () => {
  const post = fx.stubPost([{ ok: true, status: 200, json: { key: "SEC" } }]);
  const r = await jira.check(connector, { post });
  assert.deepEqual(r, { ok: true });
  assert.equal(post.calls[0].url, "https://acme.atlassian.net/rest/api/3/project/SEC");
  assert.equal(post.calls[0].opts.method, "GET");
  assert.equal(post.calls[0].body, undefined);
  const fail = await jira.check(connector, { post: fx.stubPost([{ ok: false, status: 404 }]) });
  assert.deepEqual(fail, { ok: false, error: "http_404" });
});

test("describe shows site and project with the token masked", () => {
  assert.equal(jira.describe(connector), "acme.atlassian.net · project SEC · token …1234");
});
