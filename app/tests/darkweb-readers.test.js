require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ransomlook = require("../src/services/darkweb/readers/ransomlook");
const telegram = require("../src/services/darkweb/readers/telegram");

const fx = (n) => fs.readFileSync(path.join(__dirname, "fixtures/darkweb", n), "utf8");
const resolver = {
  resolve4: async () => ["149.154.167.99"],
  resolve6: async () => Promise.reject(new Error("ENODATA")),
};
const buckets = {
  ransomlook: { take: async () => {} },
  telegram: { take: async () => {} },
};
/** A stub fetch that records every request. */
function stub(status, body, headers = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response(status === 302 ? "" : body, { status, headers });
  };
  return { fetchImpl, calls };
}
const deps = (s) => ({ fetchImpl: s.fetchImpl, resolver, buckets });

test("ransomlook returns one item per post with the exact ref shape", async () => {
  const s = stub(200, fx("ransomlook-recent.json"));
  const r = await ransomlook.read({}, deps(s));
  assert.equal(r.error, null);
  assert.equal(r.items.length, 3);
  const [a] = r.items;
  assert.equal(a.sourceKind, "ransomlook");
  assert.equal(a.pageUrl, "ransomlook:blackvault:Northwind Traders Ltd");
  assert.equal(a.title, "Northwind Traders Ltd");
  assert.match(a.ref, /^ransomlook:blackvault:[0-9a-f]{16}$/);
  assert.equal(a.link, "https://www.ransomlook.io/group/blackvault");
  assert.equal(a.group, "blackvault");
  assert.equal(a.publishedAt, "2026-11-30T21:17:52.299Z");
  assert.equal(r.items[2].body, "");
  assert.equal(s.calls[0].url, "https://www.ransomlook.io/api/recent/100");
  assert.equal(s.calls[0].init.headers.Accept, "application/json");
});

test("ransomlook never stores the post link, magnet or screen; only a body may hold .onion", async () => {
  const r = await ransomlook.read({}, deps(stub(200, fx("ransomlook-recent.json"))));
  for (const item of r.items) {
    assert.ok(!("magnet" in item) && !("screen" in item));
    for (const [k, v] of Object.entries(item)) {
      if (k === "body") continue;
      assert.ok(!/\.onion/i.test(String(v)), `${k} must not hold an onion address`);
    }
  }
  assert.match(r.items[1].body, /\.onion/, "the body stays raw");
});

test("ransomlook answers bad_response for HTML and for a JSON object", async () => {
  assert.equal(
    (await ransomlook.read({}, deps(stub(200, "<html>nope</html>")))).error,
    "bad_response"
  );
  assert.equal((await ransomlook.read({}, deps(stub(200, '{"a":1}')))).error, "bad_response");
});

test("ransomlook reports 429 as rate_limited", async () => {
  const r = await ransomlook.read({}, deps(stub(429, "slow down")));
  assert.equal(r.error, "rate_limited");
  assert.equal(r.status, 429);
});

test("telegram returns text posts with post URLs and ISO dates, skipping media-only posts", async () => {
  const s = stub(200, fx("telegram-channel.html"));
  const r = await telegram.read({ channel: "leakwatch" }, deps(s));
  assert.equal(r.error, null);
  assert.deepEqual(
    r.items.map((i) => i.ref),
    ["https://t.me/leakwatch/101", "https://t.me/leakwatch/103"]
  );
  const [a, b] = r.items;
  assert.equal(a.sourceKind, "telegram");
  assert.equal(a.pageUrl, "https://t.me/leakwatch/101");
  assert.equal(a.link, "https://t.me/leakwatch/101");
  assert.equal(a.publishedAt, "2026-11-28T09:30:00.000Z");
  assert.match(a.body, /Northwind Traders\.\nSample: northwind-traders\.example\nRecords: 12000/);
  assert.equal(b.publishedAt, "2026-11-29T12:15:45.000Z");
  assert.ok(!/\.onion/i.test(b.title), "title is redacted");
  assert.match(b.body, /\.onion/);
  assert.equal(s.calls[0].url, "https://t.me/s/leakwatch");
  assert.equal(s.calls[0].init.headers.Accept, "text/html");
});

test("telegram answers channel_not_found on 302, rate_limited on 429, no_posts on an empty page", async () => {
  const nf = await telegram.read(
    { channel: "ghost" },
    deps(stub(302, "", { location: "https://t.me/ghost" }))
  );
  assert.equal(nf.error, "channel_not_found");
  const rl = await telegram.read({ channel: "leakwatch" }, deps(stub(429, "")));
  assert.equal(rl.error, "rate_limited");
  assert.equal(rl.status, 429);
  const np = await telegram.read(
    { channel: "leakwatch" },
    deps(stub(200, "<html><body></body></html>"))
  );
  assert.equal(np.error, "no_posts");
});

test("every reader request carries the brand-monitoring User-Agent", async () => {
  const a = stub(200, fx("ransomlook-recent.json"));
  const b = stub(200, fx("telegram-channel.html"));
  await ransomlook.read({}, deps(a));
  await telegram.read({ channel: "leakwatch" }, deps(b));
  for (const c of [...a.calls, ...b.calls]) {
    assert.equal(c.init.headers["User-Agent"], "ThreatWatcher/2 (brand monitoring)");
  }
});

test("readers take one token from their bucket before fetching", async () => {
  const order = [];
  const s = { fetchImpl: async () => (order.push("fetch"), new Response("[]", { status: 200 })) };
  await ransomlook.read(
    {},
    {
      fetchImpl: s.fetchImpl,
      resolver,
      buckets: { ransomlook: { take: async () => order.push("take") } },
    }
  );
  assert.deepEqual(order, ["take", "fetch"]);
});
