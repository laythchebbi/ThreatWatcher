const { test } = require("node:test");
const assert = require("node:assert/strict");
const ticketing = require("../src/services/alerts/ticketing");
const fx = require("./helpers/ticketing-fixtures");

// Same rule as tests/agency-words.test.js, applied to what these connectors send.
const BANNED =
  /\b(FBI|CIA|NSA|Bureau|Agency|Federal|Department of|TOP SECRET|CLASSIFIED|NOFORN|seal of)\b|SECRET\/\//i;

const connectors = {
  jira: {
    _id: "c1",
    kind: "jira",
    url: "https://acme.atlassian.net",
    secret: "tok-1234",
    settings: { email: "a@acme.com", projectKey: "SEC", issueType: "Task" },
  },
  servicenow: {
    _id: "c2",
    kind: "servicenow",
    url: "https://acme.service-now.com",
    secret: "pw-5678",
    settings: { username: "tw" },
  },
  pagerduty: {
    _id: "c3",
    kind: "pagerduty",
    url: "https://events.pagerduty.com/v2/enqueue",
    secret: "R0123456789abcdef0123456789abcdE",
    settings: { region: "us" },
  },
};
const input = {
  type: "alert",
  user: fx.user,
  domain: fx.domain,
  events: fx.events,
  baseUrl: fx.baseUrl,
};

test("KINDS lists the three ticketing kinds and isTicketKind matches them only", () => {
  assert.deepEqual(ticketing.KINDS, ["jira", "servicenow", "pagerduty"]);
  assert.equal(ticketing.isTicketKind("jira"), true);
  assert.equal(ticketing.isTicketKind("slack"), false);
  assert.equal(ticketing.isTicketKind("opsgenie"), false, "Opsgenie is not built");
});

test("format, validate and describe dispatch by kind; an unknown kind throws", () => {
  for (const kind of ticketing.KINDS) {
    const msg = ticketing.format(kind, input, connectors[kind]);
    assert.equal(msg.tickets.length, 2, kind);
    assert.ok(
      msg.tickets.every((t) => t.key.startsWith("tw-sighting-")),
      kind
    );
    assert.match(ticketing.describe(connectors[kind]), /…\w{4}$/, kind);
    assert.equal(ticketing.validate(kind, { ...connectors[kind] }).ok, true, kind);
  }
  assert.throws(() => ticketing.format("opsgenie", input, {}), /unknown ticketing kind/);
  assert.throws(() => ticketing.validate("slack", {}), /unknown ticketing kind/);
});

test("send and check dispatch on connector.kind", async () => {
  const post = fx.stubPost([{ ok: true, status: 200, json: { key: "SEC" } }]);
  assert.deepEqual(await ticketing.check(connectors.jira, { post }), { ok: true });
  const pdPost = fx.stubPost([
    { ok: true, status: 202, json: {} },
    { ok: true, status: 202, json: {} },
  ]);
  const msg = ticketing.format("pagerduty", input, connectors.pagerduty);
  const r = await ticketing.send(connectors.pagerduty, msg, { post: pdPost });
  assert.equal(r.ok, true);
  assert.equal(pdPost.calls.length, 2);
});

test("no output carries agency words, onion addresses or a secret", () => {
  for (const kind of ticketing.KINDS) {
    const out = JSON.stringify(ticketing.format(kind, input, connectors[kind]));
    assert.equal(out.match(BANNED), null, kind);
    assert.ok(!out.includes(".onion"), kind);
    assert.ok(!out.includes(connectors[kind].secret), kind);
  }
});
