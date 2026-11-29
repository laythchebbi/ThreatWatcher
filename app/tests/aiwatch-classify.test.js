require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  registrableName,
  isOwned,
  isCommon,
  checkRegistration,
  loadCommonHosts,
} = require("../src/services/aiwatch/classify");

const noBucket = { rdap: { take: async () => {} } };

test("registrable name is the last two labels, or three under a two-part suffix", () => {
  assert.equal(registrableName("login.acme-corp.com"), "acme-corp.com");
  assert.equal(registrableName("acme.com"), "acme.com");
  assert.equal(registrableName("a.b.acme.co.uk"), "acme.co.uk");
  assert.equal(registrableName("shop.acme.com.au"), "acme.com.au");
  assert.equal(registrableName("acme.com.tn"), "acme.com.tn");
});

test("owned: the protected domain, its subdomains and the user's other domains", () => {
  const own = ["acme-corp.com", "acme.ca"];
  assert.equal(isOwned("acme-corp.com", own), true);
  assert.equal(isOwned("login.acme-corp.com", own), true);
  assert.equal(isOwned("www.acme.ca", own), true);
  assert.equal(isOwned("acme-corp.com.evil.io", own), false);
  assert.equal(isOwned("notacme-corp.com", own), false);
});

test("common platforms match on the registrable name", () => {
  const common = loadCommonHosts();
  assert.ok(common.size > 10);
  assert.equal(isCommon("support.google.com", common), true);
  assert.equal(isCommon("apps.apple.com", common), true);
  assert.equal(isCommon("acme-login.com", common), false);
});

function resolver(nsTable) {
  return {
    resolveNs: async (name) => {
      const v = nsTable[name];
      if (v instanceof Error) throw v;
      if (!v) {
        const err = /** @type {any} */ (new Error("queryNs ENOTFOUND"));
        err.code = "ENOTFOUND";
        throw err;
      }
      return v;
    },
  };
}

test("a name with name servers is registered without an RDAP call", async () => {
  let calls = 0;
  const out = await checkRegistration("login.acme-help.com", {
    resolver: resolver({ "acme-help.com": ["ns1.host.net"] }),
    fetchImpl: async () => {
      calls += 1;
      throw new Error("no");
    },
    buckets: noBucket,
  });
  assert.equal(out, "registered");
  assert.equal(calls, 0);
});

test("NXDOMAIN plus RDAP 404 is unregistered; RDAP 200 is registered", async () => {
  const urls = [];
  const fetch404 = async (url) => {
    urls.push(url);
    return new Response("{}", { status: 404 });
  };
  assert.equal(
    await checkRegistration("acme-secure-login.com", {
      resolver: resolver({}),
      fetchImpl: fetch404,
      buckets: noBucket,
    }),
    "unregistered"
  );
  assert.equal(urls[0], "https://rdap.org/domain/acme-secure-login.com");
  assert.equal(
    await checkRegistration("held.com", {
      resolver: resolver({}),
      fetchImpl: async () => new Response("{}", { status: 200 }),
      buckets: noBucket,
    }),
    "registered"
  );
});

test("anything else is unknown, never unregistered", async () => {
  const timeout = /** @type {any} */ (new Error("queryNs ETIMEOUT"));
  timeout.code = "ETIMEOUT";
  assert.equal(
    await checkRegistration("x-acme.com", {
      resolver: resolver({ "x-acme.com": timeout }),
      fetchImpl: async () => new Response("{}", { status: 404 }),
      buckets: noBucket,
    }),
    "unknown"
  );
  assert.equal(
    await checkRegistration("y-acme.com", {
      resolver: resolver({}),
      fetchImpl: async () => new Response("", { status: 503 }),
      buckets: noBucket,
    }),
    "unknown"
  );
  assert.equal(
    await checkRegistration("z-acme.com", {
      resolver: resolver({}),
      fetchImpl: async () => {
        throw new Error("network down");
      },
      buckets: noBucket,
    }),
    "unknown"
  );
});
