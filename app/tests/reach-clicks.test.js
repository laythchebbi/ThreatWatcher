require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { countClicks, isHostname, buildQuery } = require("../src/services/reach/clicks");
const { GraphError } = require("../src/services/reach/graph");

test("hostnames are LDH or punycode only", () => {
  for (const ok of ["acme-c0rp.com", "xn--acm-cma.com", "a.b.co.uk"]) assert.ok(isHostname(ok), ok);
  for (const bad of [
    'acme.com" | take 1',
    "ACME.com",
    "a..com",
    "-a.com",
    "com",
    "a.com\n",
    "a b.com",
    "",
  ])
    assert.ok(!isHostname(bad), JSON.stringify(bad));
});

test("the query aggregates inside the tenant over 30 days, one case per domain", () => {
  const q = buildQuery(["acme-c0rp.com", "acrne.com"]);
  assert.match(q, /^UrlClickEvents\n/);
  assert.match(q, /Timestamp > ago\(30d\)/);
  assert.match(q, /summarize /);
  assert.match(q, /dcount\(AccountUpn\)/);
  assert.equal(q.split('"acme-c0rp.com"').length - 1, 2, "exact host and its subdomains");
  assert.match(q, /endswith "\.acrne\.com"/);
  assert.doesNotMatch(q, /project[^-]/, "no per-user rows leave the tenant");
});

test("rows become per-domain counts; domains without clicks read zero", async () => {
  const calls = [];
  const graph = {
    async post(path, body) {
      calls.push({ path, body });
      return {
        schema: [],
        results: [
          {
            Domain: "acme-c0rp.com",
            Clicks: 4,
            Users: 2,
            Allowed: 3,
            Blocked: 1,
            ClickedThrough: 1,
            FirstAt: "2026-11-02T09:00:00Z",
            LastAt: "2026-11-20T09:00:00Z",
          },
        ],
      };
    },
  };
  const out = await countClicks(graph, ["acme-c0rp.com", "acrne.com"]);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, "/v1.0/security/runHuntingQuery");
  assert.equal(typeof calls[0].body.Query, "string");
  assert.equal(out.available, true);
  assert.deepEqual(out.byDomain.get("acme-c0rp.com"), {
    windowDays: 30,
    clicks: 4,
    users: 2,
    allowed: 3,
    blocked: 1,
    clickedThrough: 1,
    firstAt: new Date("2026-11-02T09:00:00Z"),
    lastAt: new Date("2026-11-20T09:00:00Z"),
  });
  assert.equal(out.byDomain.get("acrne.com").clicks, 0);
  assert.equal(out.byDomain.get("acrne.com").firstAt, null);
});

test("an invalid domain is refused before any call", async () => {
  let called = false;
  const graph = { post: async () => ((called = true), { results: [] }) };
  await assert.rejects(countClicks(graph, ['x.com") | union X | ("']), /invalid domain/);
  assert.equal(called, false);
});

test("no permission or no Plan 2 makes clicks unavailable, not a failure", async () => {
  const forbidden = {
    post: async () => Promise.reject(new GraphError("forbidden", { status: 403 })),
  };
  assert.deepEqual(await countClicks(forbidden, ["a.com"]), {
    available: false,
    error: "forbidden",
    byDomain: new Map(),
  });
  const noTable = {
    post: async () =>
      Promise.reject(new GraphError("failed", { status: 400, graphCode: "BadRequest" })),
  };
  const r = await countClicks(noTable, ["a.com"]);
  assert.equal(r.available, false);
  assert.equal(r.error, "no_hunting_data");
  const down = { post: async () => Promise.reject(new GraphError("failed", { status: 500 })) };
  assert.equal((await countClicks(down, ["a.com"])).error, "failed");
});
