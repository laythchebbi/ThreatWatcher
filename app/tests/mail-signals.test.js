require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  parseSpfSenders,
  checkDkim,
  verificationsOf,
  lookupTenant,
  checkMailSignals,
  checkMailBatch,
  isReady,
} = require("../src/services/watch/mail");
const { createCache } = require("../src/services/watch/providers");

const TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47";

/** Stub resolver: TXT and CNAME tables; login.microsoftonline.com resolves publicly. */
function makeResolver({ txt = {}, cname = {} } = {}) {
  const queries = [];
  return {
    queries,
    resolve4: async (n) => {
      if (n === "login.microsoftonline.com") return ["20.190.151.68"];
      throw new Error("ENOTFOUND");
    },
    resolve6: async () => {
      throw new Error("ENODATA");
    },
    resolveTxt: async (n) => {
      queries.push(n);
      if (n in txt) return txt[n].map((s) => [s]);
      throw Object.assign(new Error("ENODATA"), { code: "ENODATA" });
    },
    resolveCname: async (n) => {
      if (n in cname) return [cname[n]];
      throw Object.assign(new Error("ENODATA"), { code: "ENODATA" });
    },
  };
}

function makeBuckets() {
  const b = { taken: 0, m365: { take: async () => void b.taken++ } };
  return b;
}

const oidcOk = (tenant = TENANT, extra = {}) =>
  new Response(
    JSON.stringify({
      issuer: `https://login.microsoftonline.com/${tenant}/v2.0`,
      tenant_region_scope: "NA",
      ...extra,
    }),
    { status: 200, headers: { "content-type": "application/json" } }
  );
const oidcUnknown = () =>
  new Response(
    JSON.stringify({
      error: "invalid_tenant",
      error_description: "AADSTS90002: Tenant 'acme-c0rp.com' not found.",
      error_codes: [90002],
    }),
    { status: 400 }
  );

test("parseSpfSenders names the mail providers in the includes", () => {
  const r = parseSpfSenders([
    "google-site-verification=abc",
    "v=spf1 include:_spf.google.com include:spf.protection.outlook.com include:sendgrid.net include:amazonses.com include:mailgun.org include:other.example ~all",
  ]);
  assert.equal(r.present, true);
  assert.equal(r.nullPolicy, false);
  assert.deepEqual(r.providers, ["google", "microsoft", "sendgrid", "ses", "mailgun"]);
  assert.deepEqual(r.includes.slice(-1), ["other.example"]);
});

test("parseSpfSenders matches subdomains of a provider and nothing that only ends alike", () => {
  const r = parseSpfSenders(["v=spf1 include:eu.mailgun.org include:notsendgrid.net -all"]);
  assert.deepEqual(r.providers, ["mailgun"]);
});

test("parseSpfSenders flags a null SPF and a missing one", () => {
  assert.deepEqual(parseSpfSenders(["v=spf1 -all"]), {
    present: true,
    nullPolicy: true,
    providers: [],
    includes: [],
  });
  assert.equal(parseSpfSenders([]).present, false);
  assert.equal(parseSpfSenders(["v=spf1 ip4:203.0.113.5 -all"]).nullPolicy, false);
});

test("parseSpfSenders keeps at most ten includes", () => {
  const many = Array.from({ length: 14 }, (_, i) => `include:s${i}.example`).join(" ");
  assert.equal(parseSpfSenders([`v=spf1 ${many} -all`]).includes.length, 10);
});

test("checkDkim finds keys and names the provider from the CNAME target", async () => {
  const resolver = makeResolver({
    txt: {
      "selector1._domainkey.acme-c0rp.com": ["v=DKIM1; k=rsa; p=MIIBIjAN"],
      "s1._domainkey.acme-c0rp.com": ["k=rsa; p=MIGfMA0"],
      "google._domainkey.acme-c0rp.com": ["v=DKIM1; k=rsa; p=MIIBIj"],
      "k1._domainkey.acme-c0rp.com": ["v=DKIM1; p="], // revoked key
    },
    cname: {
      "selector1._domainkey.acme-c0rp.com":
        "selector1-acme-c0rp-com._domainkey.acmec0rp.n-v1.dkim.mail.microsoft",
      "s1._domainkey.acme-c0rp.com": "s1.domainkey.u123.wl.sendgrid.net",
    },
  });
  const r = await checkDkim("acme-c0rp.com", { resolver });
  assert.deepEqual(r.selectors, ["google", "selector1", "s1"]);
  assert.deepEqual(r.providers, ["google", "microsoft", "sendgrid"]);
});

test("checkDkim attributes the old onmicrosoft.com format and SES", async () => {
  const resolver = makeResolver({
    txt: {
      "selector2._domainkey.x.com": ["v=DKIM1; p=AAA"],
      "mail._domainkey.x.com": ["v=DKIM1; p=BBB"],
    },
    cname: {
      "selector2._domainkey.x.com": "selector2-x-com._domainkey.x.onmicrosoft.com",
      "mail._domainkey.x.com": "abc.dkim.amazonses.com",
    },
  });
  const r = await checkDkim("x.com", { resolver });
  assert.deepEqual(r.providers, ["microsoft", "ses"]);
});

test("verificationsOf reads MS=, Google and the SES record", () => {
  assert.deepEqual(
    verificationsOf(["MS=ms12345678", "google-site-verification=abcdef"], ["tokenvalue"]),
    ["microsoft", "google", "ses"]
  );
  assert.deepEqual(verificationsOf(["v=spf1 -all", "ms=nothing"], []), []);
});

test("lookupTenant reads the tenant ID from the issuer and caches it", async () => {
  const urls = [];
  const fetchImpl = async (url) => {
    urls.push(String(url));
    return oidcOk();
  };
  const cache = createCache({ ttlMs: 60_000 });
  const buckets = makeBuckets();
  const deps = { fetchImpl, resolver: makeResolver(), cache, buckets };
  const r = await lookupTenant("acme-c0rp.com", deps);
  assert.deepEqual(r, { tenantId: TENANT, region: "NA" });
  assert.deepEqual(urls, [
    "https://login.microsoftonline.com/acme-c0rp.com/v2.0/.well-known/openid-configuration",
  ]);
  assert.equal(buckets.taken, 1);
  const again = await lookupTenant("acme-c0rp.com", deps);
  assert.deepEqual(again, r);
  assert.equal(urls.length, 1, "second lookup comes from the cache");
  assert.equal(buckets.taken, 1, "a cache hit costs no token");
});

test("lookupTenant reads AADSTS90002 as no tenant and caches that too", async () => {
  let calls = 0;
  const deps = {
    fetchImpl: async () => {
      calls++;
      return oidcUnknown();
    },
    resolver: makeResolver(),
    cache: createCache({ ttlMs: 60_000 }),
    buckets: makeBuckets(),
  };
  assert.deepEqual(await lookupTenant("acme-c0rp.com", deps), { tenantId: null, region: null });
  await lookupTenant("acme-c0rp.com", deps);
  assert.equal(calls, 1);
});

test("lookupTenant reports other answers as errors and does not cache them", async () => {
  let calls = 0;
  const deps = {
    fetchImpl: async () => {
      calls++;
      return new Response("busy", { status: 503 });
    },
    resolver: makeResolver(),
    cache: createCache({ ttlMs: 60_000 }),
    buckets: makeBuckets(),
  };
  assert.deepEqual(await lookupTenant("acme-c0rp.com", deps), {
    tenantId: null,
    region: null,
    error: "http_503",
  });
  await lookupTenant("acme-c0rp.com", deps);
  assert.equal(calls, 2);
});

test("lookupTenant refuses an issuer without a tenant GUID", async () => {
  const deps = {
    fetchImpl: async () =>
      new Response(JSON.stringify({ issuer: "https://evil.example/{tenantid}/v2.0" }), {
        status: 200,
      }),
    resolver: makeResolver(),
    cache: createCache({ ttlMs: 60_000 }),
    buckets: makeBuckets(),
  };
  const r = await lookupTenant("acme-c0rp.com", deps);
  assert.equal(r.tenantId, null);
  assert.equal(r.error, "bad_issuer");
});

test("lookupTenant never fetches for a name that is not a hostname", async () => {
  let calls = 0;
  const buckets = makeBuckets();
  const deps = {
    fetchImpl: async () => {
      calls++;
      return oidcOk();
    },
    resolver: makeResolver(),
    cache: createCache({ ttlMs: 60_000 }),
    buckets,
  };
  for (const bad of ["../common", "a/b.com", "common", "x.com?y=1", ""]) {
    const r = await lookupTenant(bad, deps);
    assert.equal(r.error, "bad_name", bad);
  }
  assert.equal(calls, 0);
  assert.equal(buckets.taken, 0);
});

test("checkMailSignals puts every signal together and marks the lookalike ready", async () => {
  const resolver = makeResolver({
    txt: {
      "acme-c0rp.com": ["v=spf1 include:spf.protection.outlook.com -all", "MS=ms87654321"],
      "_dmarc.acme-c0rp.com": ["v=DMARC1; p=none; rua=mailto:x@acme-c0rp.com"],
      "selector1._domainkey.acme-c0rp.com": ["v=DKIM1; p=MIIB"],
    },
    cname: {
      "selector1._domainkey.acme-c0rp.com":
        "selector1-acme-c0rp-com._domainkey.acmec0rp.onmicrosoft.com",
    },
  });
  const now = new Date("2026-11-29T10:00:00Z");
  const facts = await checkMailSignals("acme-c0rp.com", {
    resolver,
    fetchImpl: async () => oidcOk(),
    cache: createCache({ ttlMs: 60_000 }),
    buckets: makeBuckets(),
    now: () => now,
  });
  assert.equal(facts.checkedAt, now);
  assert.equal(facts.ready, true);
  assert.deepEqual(facts.providers, ["microsoft"]);
  assert.deepEqual(facts.spf.providers, ["microsoft"]);
  assert.deepEqual(facts.dmarc, { present: true, policy: "none" });
  assert.deepEqual(facts.dkim.selectors, ["selector1"]);
  assert.deepEqual(facts.verifications, ["microsoft"]);
  assert.deepEqual(facts.m365, { tenantId: TENANT, region: "NA" });
});

test("checkMailSignals: nothing published means not ready", async () => {
  const facts = await checkMailSignals("acme-c0rp.com", {
    resolver: makeResolver(),
    fetchImpl: async () => oidcUnknown(),
    cache: createCache({ ttlMs: 60_000 }),
    buckets: makeBuckets(),
  });
  assert.equal(facts.ready, false);
  assert.deepEqual(facts.providers, []);
  assert.equal(facts.spf.present, false);
  assert.equal(facts.dmarc.present, false);
  assert.equal(facts.m365.tenantId, null);
});

test("isReady: DMARC or a verification record alone is not ready", () => {
  const base = {
    spf: { providers: [] },
    dkim: { selectors: [] },
    m365: { tenantId: null },
    dmarc: { present: true },
    verifications: ["google"],
  };
  assert.equal(isReady(base), false);
  assert.equal(isReady({ ...base, spf: { providers: ["google"] } }), true);
  assert.equal(isReady({ ...base, dkim: { selectors: ["s1"] } }), true);
  assert.equal(isReady({ ...base, m365: { tenantId: TENANT } }), true);
  assert.equal(isReady(null), false);
});

test("checkMailBatch returns a map keyed by name and survives a failing name", async () => {
  const resolver = makeResolver({ txt: { "a.com": ["v=spf1 include:_spf.google.com ~all"] } });
  const map = await checkMailBatch(
    ["a.com", "b.com"],
    {
      resolver,
      fetchImpl: async (url) => {
        if (String(url).includes("/b.com/")) throw new Error("boom");
        return oidcUnknown();
      },
      cache: createCache({ ttlMs: 60_000 }),
      buckets: makeBuckets(),
    },
    { mxOf: (n) => (n === "b.com" ? ["mx.b.com"] : []) }
  );
  assert.deepEqual([...map.keys()], ["a.com", "b.com"]);
  assert.equal(map.get("a.com").ready, true);
  assert.equal(map.get("b.com").m365.error, "Error");
});

test("a name with no mail record at all skips the tenant lookup", async () => {
  let calls = 0;
  const buckets = makeBuckets();
  const deps = {
    resolver: makeResolver({ txt: { "parked.com": ["v=spf1 -all"] } }),
    fetchImpl: async () => {
      calls++;
      return oidcOk();
    },
    cache: createCache({ ttlMs: 60_000 }),
    buckets,
  };
  const facts = await checkMailSignals("parked.com", deps);
  assert.equal(facts.m365.skipped, true);
  assert.equal(facts.ready, false);
  assert.equal(calls, 0);
  assert.equal(buckets.taken, 0);
  const withMx = await checkMailSignals("parked.com", { ...deps, mx: ["mx.parked.com"] });
  assert.equal(withMx.m365.tenantId, TENANT, "an MX alone is enough to look");
  assert.equal(withMx.ready, true);
  assert.equal(calls, 1);
});
