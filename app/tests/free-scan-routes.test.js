require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const freeScan = require("../src/services/free-scan");
const { windows, queue, resetAll, LIMITS } = require("../src/services/free-scan/limits");

const notFound = () => Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });

const OWN = "<html><body>Welcome to Acme Corp, industrial widgets since 1950.</body></html>";
const CLONE =
  '<html><title>Sign in</title><body>Acme login <form><input type="password"></form></body></html>';

function world() {
  const table = {
    "a:acme.com": ["93.184.216.34"],
    "a:other.com": ["93.184.216.35"],
    "a:third.com": ["93.184.216.36"],
    "a:fourth.com": ["93.184.216.37"],
    "a:inside.com": ["10.0.0.8"],
    "a:acrne.com": ["203.0.113.5"],
    "mx:acrne.com": [{ exchange: "mx.acrne.com", priority: 10 }],
    "a:acme-login.com": ["203.0.113.6"],
  };
  const calls = { a: 0, fetch: 0 };
  const answer = (kind) => async (name) => {
    if (kind === "a") calls.a += 1;
    const v = table[`${kind}:${name}`];
    if (!v) throw notFound();
    return v;
  };
  const pages = { "acme.com": OWN, "acrne.com": CLONE };
  const fetchImpl = async (url) => {
    calls.fetch += 1;
    const host = new URL(url).hostname;
    if (!(host in pages)) throw Object.assign(new Error("refused"), { code: "ECONNREFUSED" });
    return new Response(pages[host], { status: 200, headers: { "content-type": "text/html" } });
  };
  return {
    table,
    calls,
    deps: {
      worker: { permute: async () => ["acrne.com", "acme-login.com", "acme.local"] },
      resolver: {
        resolve4: answer("a"),
        resolve6: answer("aaaa"),
        resolveMx: answer("mx"),
        resolveNs: answer("ns"),
        resolveTxt: answer("txt"),
      },
      fetchImpl,
    },
  };
}

let restore;
beforeEach(() => {
  resetAll();
  if (restore) restore();
});

async function setup(t) {
  await withDb(t);
  const w = world();
  restore = freeScan.setDeps(w.deps);
  const app = await startApp(t);
  return { ...w, ...app };
}

const html = (res) => res.text();

test("the scan page loads without signing in", async (t) => {
  const { fetchWithCookies } = await setup(t);
  const res = await fetchWithCookies("/scan");
  assert.equal(res.status, 200);
  const body = await html(res);
  assert.match(body, /name="domain"/);
  assert.doesNotMatch(body, /tw-sidebar/);
});

test("bad, internal and private names are refused with the reason", async (t) => {
  const { post } = await setup(t);
  const cases = [
    ["10.0.0.1", /not an IP address/],
    ["printer.local", /not on the public internet/],
    ["localhost", /not on the public internet/],
    ["inside.com", /private network/],
    ["nothing-here.com", /no DNS records/],
    ["mail.acmecorp.com", /not a subdomain/],
  ];
  for (const [domain, msg] of cases) {
    const res = await post("/scan", { domain });
    assert.equal(res.status, 400, domain);
    assert.match(await html(res), msg, domain);
  }
});

test("a scan shows the four counts and no lookalike name", async (t) => {
  const { post, fetchWithCookies, deps } = await setup(t);
  let open;
  const gate = new Promise((r) => (open = r));
  freeScan.setDeps({ worker: { permute: async () => (await gate, deps.worker.permute()) } });
  const res = await post("/scan", { domain: "https://www.ACME.com/login" });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get("location"), "/scan/acme.com");
  const running = await html(await fetchWithCookies("/scan/acme.com"));
  assert.match(running, /http-equiv="refresh"/);
  open();
  await queue.drain();
  const body = await html(await fetchWithCookies("/scan/acme.com"));
  assert.doesNotMatch(body, /http-equiv="refresh"/);
  assert.match(body, /data-count="lookalikes"[^>]*>\s*2\s*</);
  assert.match(body, /data-count="liveClones"[^>]*>\s*1\s*</);
  assert.match(body, /data-count="mailReady"[^>]*>\s*1\s*</);
  assert.match(body, /data-grade="F"/);
  assert.doesNotMatch(body, /acrne\.com/);
  assert.doesNotMatch(body, /acme-login\.com/);
});

test("a cached result does no new lookups", async (t) => {
  const { post, calls } = await setup(t);
  await post("/scan", { domain: "acme.com" });
  await queue.drain();
  const before = { ...calls };
  const again = await post("/scan", { domain: "acme.com" });
  assert.equal(again.status, 303);
  await queue.drain();
  assert.deepEqual(calls, before);
});

test("per-IP limits: fresh scans first, then every request", async (t) => {
  const { post } = await setup(t);
  for (const d of ["acme.com", "other.com", "third.com"]) {
    assert.equal((await post("/scan", { domain: d })).status, 303, d);
  }
  const fourth = await post("/scan", { domain: "fourth.com" });
  assert.equal(fourth.status, 429);
  assert.match(await html(fourth), /Too many scans/);
  await queue.drain();
  // cache hits still work until the request window is used up
  for (let i = 4; i < LIMITS.scanPerIp; i++) {
    assert.equal((await post("/scan", { domain: "acme.com" })).status, 303);
  }
  assert.equal((await post("/scan", { domain: "acme.com" })).status, 429);
});

test("the global hourly limit answers 429 for everyone", async (t) => {
  const { post } = await setup(t);
  for (let i = 0; i < LIMITS.freshGlobal; i++) windows.freshGlobal.hit("all");
  const res = await post("/scan", { domain: "acme.com" });
  assert.equal(res.status, 429);
  assert.match(await html(res), /capacity/);
});

test("a full queue answers 503", async (t) => {
  const { post } = await setup(t);
  let open;
  const gate = new Promise((r) => (open = r));
  for (let i = 0; i < LIMITS.queueMax; i++) queue.push(() => gate);
  const res = await post("/scan", { domain: "acme.com" });
  assert.equal(res.status, 503);
  open();
  await queue.drain();
});

test("an unknown scan page offers to run one", async (t) => {
  const { fetchWithCookies } = await setup(t);
  const res = await fetchWithCookies("/scan/acme.com");
  assert.equal(res.status, 404);
  assert.match(await html(res), /action="\/scan"/);
  assert.equal((await fetchWithCookies("/scan/10.0.0.1")).status, 404);
});

test("TXT verification shows the names to that visitor only", async (t) => {
  const { post, fetchWithCookies, table, base } = await setup(t);
  await post("/scan", { domain: "acme.com" });
  await queue.drain();

  const claim = await post("/scan/acme.com/claim", {});
  assert.equal(claim.status, 303);
  const page = await html(await fetchWithCookies("/scan/acme.com"));
  const record = /threat-watcher-verify=[0-9a-f]{32}/.exec(page)[0];

  const early = await post("/scan/acme.com/claim/check", {});
  assert.equal(early.status, 303);
  assert.match(early.headers.get("location"), /check=not_in_dns/);
  assert.doesNotMatch(await html(await fetchWithCookies("/scan/acme.com")), /acrne\.com/);

  table["txt:acme.com"] = [[record]];
  const ok = await post("/scan/acme.com/claim/check", {});
  assert.match(ok.headers.get("location"), /check=ok/);
  const details = await html(await fetchWithCookies("/scan/acme.com"));
  assert.match(details, /acrne\.com/);
  assert.match(details, /acme-login\.com/);

  // another visitor (no cookie) who reads the TXT record sees counts only
  const stranger = await fetch(`${base}/scan/acme.com`);
  assert.doesNotMatch(await stranger.text(), /acrne\.com/);
});

test("claims need a finished scan and are rate limited per IP", async (t) => {
  const { post } = await setup(t);
  assert.equal((await post("/scan/acme.com/claim", {})).status, 404);
  await post("/scan", { domain: "acme.com" });
  await queue.drain();
  for (let i = 0; i < LIMITS.claimPerIp; i++) {
    assert.equal((await post("/scan/acme.com/claim", {})).status, 303);
  }
  assert.equal((await post("/scan/acme.com/claim", {})).status, 429);
});

test("the PDF downloads; names only when verified; the white label is checked", async (t) => {
  const { post, fetchWithCookies, table } = await setup(t);
  await post("/scan", { domain: "acme.com" });
  await queue.drain();

  const pdf = await fetchWithCookies("/scan/acme.com/report.pdf");
  assert.equal(pdf.status, 200);
  assert.equal(pdf.headers.get("content-type"), "application/pdf");
  assert.match(
    pdf.headers.get("content-disposition"),
    /attachment; filename="acme\.com-lookalike-scan-\d{4}-\d\d-\d\d\.pdf"/
  );
  assert.equal(pdf.headers.get("cache-control"), "no-store");
  const counts = Buffer.from(await pdf.arrayBuffer()).toString("latin1");
  assert.ok(counts.startsWith("%PDF-1.4"));
  assert.ok(!counts.includes("acrne.com"));

  const label = await fetchWithCookies(
    `/scan/acme.com/report.pdf?by=${encodeURIComponent("Northwind IT")}`
  );
  const labelled = Buffer.from(await label.arrayBuffer()).toString("latin1");
  assert.ok(labelled.includes("Prepared by Northwind IT"));
  assert.doesNotMatch(labelled, /threat[\s-]*watcher/i);

  const bad = await fetchWithCookies(`/scan/acme.com/report.pdf?by=${"x".repeat(61)}`);
  assert.equal(bad.status, 400);
  const ctrl = await fetchWithCookies(
    `/scan/acme.com/report.pdf?by=${encodeURIComponent("a\u0007b")}`
  );
  assert.equal(ctrl.status, 400);

  await post("/scan/acme.com/claim", {});
  const page = await html(await fetchWithCookies("/scan/acme.com"));
  table["txt:acme.com"] = [[/threat-watcher-verify=[0-9a-f]{32}/.exec(page)[0]]];
  await post("/scan/acme.com/claim/check", {});
  const full = await fetchWithCookies("/scan/acme.com/report.pdf");
  assert.ok(
    Buffer.from(await full.arrayBuffer())
      .toString("latin1")
      .includes("acrne.com")
  );

  assert.equal((await fetchWithCookies("/scan/nothing.com/report.pdf")).status, 404);
});

test("PDF downloads are rate limited per IP", async (t) => {
  const { post, fetchWithCookies } = await setup(t);
  await post("/scan", { domain: "acme.com" });
  await queue.drain();
  for (let i = 0; i < LIMITS.pdfPerIp; i++) windows.pdfIp.hit("::ffff:127.0.0.1");
  for (let i = 0; i < LIMITS.pdfPerIp; i++) windows.pdfIp.hit("127.0.0.1");
  assert.equal((await fetchWithCookies("/scan/acme.com/report.pdf")).status, 429);
});
