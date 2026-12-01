require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { env } = require("../src/config");
const { pageText, followable, read: webRead } = require("../src/services/darkweb/readers/web");
const { read: onionRead, torProxyUrl } = require("../src/services/darkweb/readers/onion");
const { robotsAllows } = require("../src/services/darkweb/robots");

const resolver = {
  resolve4: async () => ["93.184.216.34"],
  resolve6: async () => Promise.reject(new Error("ENODATA")),
};
const buckets = { web: { take: async () => {} }, onion: { take: async () => {} } };
const page = (title, body, links = []) =>
  `<html><head><title>${title}</title><style>.x{}</style><script>var s=1</script></head><body>${body}${links
    .map((l) => `<a href="${l}">l</a>`)
    .join("")}<noscript>nojs</noscript></body></html>`;

/** Serves `routes` (path -> html or {status, body, headers}); records every call. */
function server(routes) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const u = new URL(String(url));
    calls.push({ url: String(url), init });
    const r = routes[u.pathname];
    if (r === undefined) return new Response("nope", { status: 404 });
    if (typeof r === "string") return new Response(r, { status: 200 });
    return new Response(r.body ?? "", { status: r.status, headers: r.headers });
  };
  return { fetchImpl, calls };
}

test("pageText drops script, style and noscript and lists absolute links", () => {
  const r = pageText(
    page("Hello", "<p>Leaked acme data</p>", ["https://a.example/x", "/rel", "#top"]),
    "https://a.example/start"
  );
  assert.equal(r.title, "Hello");
  assert.match(r.body, /Leaked acme data/);
  assert.ok(!/nojs|var s|\.x\{/.test(r.body));
  assert.deepEqual(r.links, [
    "https://a.example/x",
    "https://a.example/rel",
    "https://a.example/start#top",
  ]);
});

test("followable keeps same-host pages, drops files, mailto, hash, other hosts, and caps", () => {
  const base = new URL("https://a.example/start");
  const hrefs = [
    "https://a.example/one",
    "https://b.example/two",
    "https://a.example/x.zip",
    "https://a.example/y.PDF",
    "mailto:a@a.example",
    "https://a.example/one",
    "https://a.example/page#frag",
    "javascript:void(0)",
    "https://a.example/three",
    "https://a.example/four",
  ];
  assert.deepEqual(followable(base, hrefs, 10), [
    "https://a.example/one",
    "https://a.example/three",
    "https://a.example/four",
  ]);
  assert.deepEqual(followable(base, hrefs, 2), [
    "https://a.example/one",
    "https://a.example/three",
  ]);
});

test("robotsAllows honours Disallow for User-agent *, allows on 404, fetches once per host", async () => {
  const s = server({
    "/robots.txt":
      "User-agent: googlebot\nDisallow: /g\n\nUser-agent: *\nDisallow: /private\nDisallow:\n",
  });
  const cache = new Map();
  const opts = { fetchImpl: s.fetchImpl, resolver, now: () => 1000, cache };
  assert.equal(await robotsAllows("https://a.example/private/x", opts), false);
  assert.equal(await robotsAllows("https://a.example/public", opts), true);
  assert.equal(await robotsAllows("https://a.example/g", opts), true);
  assert.equal(s.calls.length, 1);
  assert.equal(s.calls[0].url, "https://a.example/robots.txt");

  const none = server({});
  assert.equal(
    await robotsAllows("https://c.example/anything", {
      fetchImpl: none.fetchImpl,
      resolver,
      cache: new Map(),
    }),
    true
  );
});

test("robotsAllows refetches after 24 hours", async () => {
  const s = server({ "/robots.txt": "User-agent: *\nDisallow: /a\n" });
  const cache = new Map();
  let t = 0;
  const opts = { fetchImpl: s.fetchImpl, resolver, now: () => t, cache };
  await robotsAllows("https://a.example/", opts);
  t = 23 * 3600e3;
  await robotsAllows("https://a.example/", opts);
  assert.equal(s.calls.length, 1);
  t = 25 * 3600e3;
  await robotsAllows("https://a.example/", opts);
  assert.equal(s.calls.length, 2);
});

test("web.read reads the seed plus linked pages up to the cap and skips disallowed paths", async () => {
  const links = Array.from({ length: 25 }, (_, i) => `/p${i}`);
  links.push("https://other.example/x", "/secret/z");
  const routes = {
    "/seed": page("Seed", "seed text", links),
    "/robots.txt": "User-agent: *\nDisallow: /secret\n",
  };
  for (let i = 0; i < 25; i++) routes[`/p${i}`] = page(`P${i}`, `body ${i}`);
  const s = server(routes);
  const r = await webRead(
    { url: "https://a.example/seed" },
    { fetchImpl: s.fetchImpl, resolver, buckets, robotsCache: new Map() }
  );
  assert.equal(r.error, null);
  assert.equal(r.items.length, 21);
  const [seed] = r.items;
  assert.equal(seed.sourceKind, "web");
  assert.equal(seed.pageUrl, "https://a.example/seed");
  assert.equal(seed.ref, "https://a.example/seed");
  assert.equal(seed.link, "https://a.example/seed");
  assert.equal(seed.title, "Seed");
  assert.ok(!r.items.some((i) => /secret|other\.example/.test(i.pageUrl)));
  const pageCall = s.calls.find((c) => c.url.endsWith("/seed"));
  assert.equal(pageCall.init.headers["User-Agent"], "ThreatWatcher/2 (brand monitoring)");
});

test("web.read skips a failed linked page and fails on a seed redirect", async () => {
  const s = server({
    "/seed": page("Seed", "t", ["/ok", "/bad"]),
    "/ok": page("Ok", "fine"),
    "/bad": { status: 500, body: "boom" },
  });
  const r = await webRead(
    { url: "https://a.example/seed" },
    { fetchImpl: s.fetchImpl, resolver, buckets, robotsCache: new Map() }
  );
  assert.equal(r.error, null);
  assert.deepEqual(
    r.items.map((i) => i.title),
    ["Seed", "Ok"]
  );

  const red = server({ "/seed": { status: 302, headers: { location: "https://a.example/x" } } });
  const r2 = await webRead(
    { url: "https://a.example/seed" },
    { fetchImpl: red.fetchImpl, resolver, buckets, robotsCache: new Map() }
  );
  assert.equal(r2.error, "redirect_302");
  assert.deepEqual(r2.items, []);
});

test("web.read refuses an onion URL without fetching", async () => {
  const s = server({});
  const r = await webRead(
    { url: "https://abcdefghij234567.onion/x" },
    { fetchImpl: s.fetchImpl, resolver, buckets }
  );
  assert.equal(r.error, "onion_host");
  assert.equal(s.calls.length, 0);
});

test("onion.read without Tor config answers tor_not_configured", async () => {
  const saved = env.TOR_SOCKS_URL;
  delete env.TOR_SOCKS_URL;
  try {
    const s = server({});
    const r = await onionRead(
      { url: "http://abcdefghij234567.onion/" },
      { fetchImpl: s.fetchImpl, buckets }
    );
    assert.equal(r.error, "tor_not_configured");
    assert.equal(s.calls.length, 0);
  } finally {
    if (saved !== undefined) env.TOR_SOCKS_URL = saved;
  }
});

test("a socks5h:// Tor URL works: Tor resolves the name either way", async () => {
  assert.equal(torProxyUrl("socks5h://127.0.0.1:9050"), "socks5://127.0.0.1:9050");
  assert.equal(torProxyUrl("SOCKS5H://tor:9050"), "socks5://tor:9050");
  assert.equal(torProxyUrl("socks5://tor:9050"), "socks5://tor:9050");
  const saved = env.TOR_SOCKS_URL;
  env.TOR_SOCKS_URL = "socks5h://127.0.0.1:9050";
  try {
    const s = server({ "/": page("Hidden", "leak acme") });
    const r = await onionRead(
      { url: "http://abcdefghij234567.onion/" },
      { fetchImpl: s.fetchImpl, buckets }
    );
    assert.equal(r.error, null);
    assert.equal(r.items.length, 1);
    assert.ok(s.calls[0].init.dispatcher, "fetched through the proxy agent");
  } finally {
    if (saved === undefined) delete env.TOR_SOCKS_URL;
    else env.TOR_SOCKS_URL = saved;
  }
});

test("onion.read reads the seed plus links with redirect manual and the dispatcher", async () => {
  const host = "http://abcdefghij234567.onion";
  const links = Array.from({ length: 14 }, (_, i) => `/p${i}`);
  const routes = { "/": page("Hidden", "leak acme", links) };
  for (let i = 0; i < 14; i++) routes[`/p${i}`] = page(`P${i}`, "x");
  const s = server(routes);
  const dispatcher = { dummy: true };
  const r = await onionRead({ url: `${host}/` }, { fetchImpl: s.fetchImpl, dispatcher, buckets });
  assert.equal(r.error, null);
  assert.equal(r.items.length, 11);
  assert.equal(r.items[0].sourceKind, "onion");
  assert.match(r.items[0].ref, /^onion:[0-9a-f]{16}$/);
  assert.equal(r.items[0].link, null);
  for (const c of s.calls) {
    assert.equal(c.init.redirect, "manual");
    assert.equal(c.init.dispatcher, dispatcher);
    assert.equal(c.init.headers["User-Agent"], "ThreatWatcher/2 (brand monitoring)");
  }
});

test("onion.read refuses a non-onion host and fails on a seed redirect", async () => {
  const s = server({});
  const r = await onionRead(
    { url: "https://example.com/" },
    { fetchImpl: s.fetchImpl, dispatcher: {}, buckets }
  );
  assert.equal(r.error, "not_onion");
  assert.equal(s.calls.length, 0);
  const red = server({ "/": { status: 301, headers: { location: "http://x.onion/" } } });
  const r2 = await onionRead(
    { url: "http://abcdefghij234567.onion/" },
    { fetchImpl: red.fetchImpl, dispatcher: {}, buckets }
  );
  assert.equal(r2.error, "redirect_301");
});

test("web.read returns robots_disallowed for a disallowed seed page without fetching it", async () => {
  const s = server({
    "/private/seed": page("Seed", "t"),
    "/robots.txt": "User-agent: *\nDisallow: /private\n",
  });
  const r = await webRead(
    { url: "https://a.example/private/seed" },
    { fetchImpl: s.fetchImpl, resolver, buckets, robotsCache: new Map() }
  );
  assert.deepEqual(r, { items: [], error: "robots_disallowed" });
  assert.ok(!s.calls.some((c) => c.url.endsWith("/private/seed")));
});
