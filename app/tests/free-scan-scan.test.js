require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { runFreeScan, executeScan } = require("../src/services/free-scan/scan");
const { LIMITS } = require("../src/services/free-scan/limits");

const notFound = () => Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });

/** Resolver over a table; records every name asked for A. */
function stubResolver(table) {
  const asked = [];
  const answer = (kind) => async (name) => {
    if (kind === "a") asked.push(name);
    const v = table[`${kind}:${name}`];
    if (!v) throw notFound();
    return v;
  };
  return {
    asked,
    resolve4: answer("a"),
    resolve6: answer("aaaa"),
    resolveMx: answer("mx"),
    resolveNs: answer("ns"),
    resolveTxt: answer("txt"),
  };
}

/** fetch over a host → html table; records hosts. */
function stubFetch(pages) {
  const hosts = [];
  const urls = [];
  const fn = async (url) => {
    urls.push(String(url));
    const host = new URL(url).hostname;
    hosts.push(host);
    if (!(host in pages)) throw Object.assign(new Error("refused"), { code: "ECONNREFUSED" });
    return new Response(pages[host], { status: 200, headers: { "content-type": "text/html" } });
  };
  return Object.assign(fn, { hosts, urls });
}

const OWN =
  "<html><title>Acme</title><body>Welcome to Acme Corp, industrial widgets since 1950.</body></html>";

test("counts lookalikes, live clones and mail-ready names, and grades posture", async () => {
  const resolver = stubResolver({
    "a:acme.com": ["93.184.216.34"],
    "txt:acme.com": [["v=spf1 include:_spf.google.com -all"]],
    "txt:_dmarc.acme.com": [["v=DMARC1; p=reject; rua=mailto:d@acme.com"]],
    "txt:google._domainkey.acme.com": [["v=DKIM1; p=abc"]],
    "a:acrne.com": ["203.0.113.5"],
    "mx:acrne.com": [{ exchange: "mx.acrne.com", priority: 10 }],
    "a:acme.net": ["203.0.113.6"],
    "txt:acme.net": [["v=spf1 include:sendgrid.net ~all"]],
    "a:acmee.com": ["203.0.113.7"],
    "txt:acmee.com": [["v=spf1 -all"]],
  });
  const fetchImpl = stubFetch({
    "acme.com": OWN,
    "acrne.com":
      '<html><title>Sign in</title><body>Acme login <form><input type="password"></form></body></html>',
    "acme.net": "<html><title>Shop</title><body>Buy shoes</body></html>",
  });
  const worker = {
    permute: async () => ["acrne.com", "acme.net", "acmee.com", "acme.local", "ACME.COM"],
  };

  const out = await runFreeScan("acme.com", { worker, resolver, fetchImpl });

  assert.deepEqual(
    { ...out.counts, candidates: undefined },
    { candidates: undefined, lookalikes: 3, liveClones: 1, mailReady: 2 }
  );
  assert.equal(out.posture.grade, "A");
  const byName = Object.fromEntries(out.details.map((d) => [d.name, d]));
  assert.equal(byName["acrne.com"].clone, true);
  assert.equal(byName["acrne.com"].mailReady, true);
  assert.equal(byName["acme.net"].live, true);
  assert.equal(byName["acme.net"].clone, false);
  assert.equal(byName["acme.net"].mailReady, true);
  assert.equal(byName["acmee.com"].live, false);
  assert.equal(byName["acmee.com"].mailReady, false, "v=spf1 -all sends no mail");
  assert.ok(!resolver.asked.includes("acme.local"), "reserved TLDs never reach DNS");
});

test("a page as similar as the real site counts as a clone without a login form", async () => {
  const resolver = stubResolver({
    "a:acme.com": ["93.184.216.34"],
    "a:acme-secure.com": ["203.0.113.9"],
  });
  const fetchImpl = stubFetch({ "acme.com": OWN, "acme-secure.com": OWN });
  const out = await runFreeScan("acme.com", {
    worker: { permute: async () => ["acme-secure.com"] },
    resolver,
    fetchImpl,
  });
  assert.equal(out.counts.liveClones, 1);
});

test("candidates to DNS are capped and pages are capped", async () => {
  const names = Array.from({ length: 1000 }, (_, i) => `acme${i}.com`);
  const table = { "a:acme.com": ["93.184.216.34"] };
  const pages = { "acme.com": OWN };
  for (const n of names) {
    table[`a:${n}`] = ["203.0.113.10"];
    pages[n] = "<html><body>hi</body></html>";
  }
  const resolver = stubResolver(table);
  const fetchImpl = stubFetch(pages);
  const out = await runFreeScan("acme.com", {
    worker: { permute: async () => names },
    resolver,
    fetchImpl,
  });
  const lookalikesAsked = new Set(
    resolver.asked.filter((n) => /^acme/.test(n) && n !== "acme.com")
  );
  // combosquats are in the same pool, so the cap covers them too
  assert.ok(lookalikesAsked.size <= LIMITS.maxCandidates, `asked ${lookalikesAsked.size}`);
  assert.equal(out.counts.candidates, LIMITS.maxCandidates);
  const fetched = new Set(fetchImpl.hosts.filter((h) => h !== "acme.com"));
  assert.ok(fetched.size <= LIMITS.maxPages, `fetched ${fetched.size}`);
});

test("a worker failure falls back to combosquats and never calls a third-party API", async () => {
  const resolver = stubResolver({
    "a:acme.com": ["93.184.216.34"],
    "a:acme-login.com": ["203.0.113.11"],
  });
  const fetchImpl = stubFetch({ "acme.com": OWN });
  const out = await runFreeScan("acme.com", {
    worker: {
      permute: async () => {
        throw new Error("worker down");
      },
    },
    resolver,
    fetchImpl,
  });
  assert.equal(out.counts.lookalikes, 1);
  assert.ok(!fetchImpl.urls.some((u) => /dnstwister/.test(u)));
});

test("a lookalike that resolves inside a network is never fetched", async () => {
  const resolver = stubResolver({
    "a:acme.com": ["93.184.216.34"],
    "a:acme-portal.com": ["10.0.0.5"],
  });
  const fetchImpl = stubFetch({ "acme.com": OWN, "acme-portal.com": OWN });
  const out = await runFreeScan("acme.com", {
    worker: { permute: async () => ["acme-portal.com"] },
    resolver,
    fetchImpl,
  });
  assert.ok(!fetchImpl.hosts.includes("acme-portal.com"));
  assert.equal(out.counts.liveClones, 0);
});

test("executeScan stores the result and a deadline marks the scan failed", async (t) => {
  const { FreeScan } = await withDb(t);
  const resolver = stubResolver({ "a:acme.com": ["93.184.216.34"] });
  const fetchImpl = stubFetch({ "acme.com": OWN });
  const now = new Date("2026-11-29T12:00:00Z");
  await FreeScan.create({ domain: "acme.com", expiresAt: new Date(now.getTime() + 1000) });
  await executeScan("acme.com", {
    worker: { permute: async () => [] },
    resolver,
    fetchImpl,
    now: () => now,
  });
  const done = await FreeScan.findOne({ domain: "acme.com" }).lean();
  assert.equal(done.status, "done");
  assert.equal(done.counts.lookalikes, 0);
  assert.equal(done.expiresAt.getTime(), now.getTime() + LIMITS.cacheMs);

  await FreeScan.create({ domain: "slow.com", expiresAt: new Date(now.getTime() + 1000) });
  await executeScan("slow.com", {
    worker: { permute: () => new Promise(() => {}) },
    resolver,
    fetchImpl,
    now: () => now,
    deadlineMs: 20,
  });
  const slow = await FreeScan.findOne({ domain: "slow.com" }).lean();
  assert.equal(slow.status, "failed");
  assert.equal(slow.error, "timeout");
  assert.equal(slow.expiresAt.getTime(), now.getTime() + LIMITS.failedCacheMs);
});
