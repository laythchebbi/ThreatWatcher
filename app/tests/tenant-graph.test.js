require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createGraph, GraphError, isLicenceError } = require("../src/services/tenant/graph");

const TENANT = "84841066-274d-4ec0-a5c1-276be684bdd3";

/** A fetch stub that answers from a list of [matcher, response] pairs and records calls. */
function stubFetch(routes) {
  const calls = [];
  async function fetch(url, init = {}) {
    calls.push({ url: String(url), init });
    for (const [match, reply] of routes) {
      if (typeof match === "string" ? String(url).startsWith(match) : match.test(String(url))) {
        const r = typeof reply === "function" ? reply(String(url), init) : reply;
        return new Response(JSON.stringify(r.body ?? {}), {
          status: r.status ?? 200,
          headers: { "content-type": "application/json", ...(r.headers || {}) },
        });
      }
    }
    throw new Error(`unexpected fetch ${url}`);
  }
  fetch.calls = calls;
  return fetch;
}

function memoryCache() {
  let v = null;
  return { get: async () => v, set: async (t) => (v = t), peek: () => v };
}

const TOKEN_URL = `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`;

test("client-credentials token request and cache reuse", async () => {
  const fetch = stubFetch([
    [TOKEN_URL, { body: { access_token: "tok-1", expires_in: 3599, token_type: "Bearer" } }],
    ["https://graph.microsoft.com/v1.0/organization", { body: { value: [{ id: TENANT }] } }],
  ]);
  const cache = memoryCache();
  const g = createGraph({
    tenantId: TENANT,
    clientId: "cid",
    clientSecret: "sec",
    fetch,
    cache,
    now: () => 1_000_000,
  });
  await g.get("/v1.0/organization");
  await g.get("/v1.0/organization");
  const tokenCalls = fetch.calls.filter((c) => c.url === TOKEN_URL);
  assert.equal(tokenCalls.length, 1, "second call reuses the cached token");
  const body = new URLSearchParams(String(tokenCalls[0].init.body));
  assert.equal(body.get("grant_type"), "client_credentials");
  assert.equal(body.get("client_id"), "cid");
  assert.equal(body.get("client_secret"), "sec");
  assert.equal(body.get("scope"), "https://graph.microsoft.com/.default");
  const api = fetch.calls.find((c) => c.url.includes("/organization"));
  assert.equal(api.init.headers.authorization, "Bearer tok-1");
  assert.deepEqual(cache.peek(), { token: "tok-1", expiresAt: 1_000_000 + 3599 * 1000 });
});

test("a token within five minutes of expiry is refreshed", async () => {
  const fetch = stubFetch([
    [TOKEN_URL, { body: { access_token: "fresh", expires_in: 3599 } }],
    ["https://graph.microsoft.com/", { body: {} }],
  ]);
  const cache = memoryCache();
  await cache.set({ token: "old", expiresAt: 1_000_000 + 60_000 });
  const g = createGraph({
    tenantId: TENANT,
    clientId: "c",
    clientSecret: "s",
    fetch,
    cache,
    now: () => 1_000_000,
  });
  assert.equal(await g.token(), "fresh");
});

test("AADSTS700016 from the token endpoint means the consent is gone", async () => {
  const fetch = stubFetch([
    [
      TOKEN_URL,
      {
        status: 400,
        body: {
          error: "unauthorized_client",
          error_description:
            "AADSTS700016: Application with identifier 'cid' was not found in the directory 'x'.",
        },
      },
    ],
  ]);
  const g = createGraph({
    tenantId: TENANT,
    clientId: "cid",
    clientSecret: "s",
    fetch,
    cache: memoryCache(),
  });
  await assert.rejects(g.token(), (err) => {
    assert.ok(err instanceof GraphError);
    assert.equal(err.code, "consent_missing");
    assert.equal(err.status, 400);
    return true;
  });
});

test("a bad client secret is a token failure, not missing consent", async () => {
  const fetch = stubFetch([
    [
      TOKEN_URL,
      {
        status: 401,
        body: {
          error: "invalid_client",
          error_description: "AADSTS7000215: Invalid client secret provided.",
        },
      },
    ],
  ]);
  const g = createGraph({
    tenantId: TENANT,
    clientId: "cid",
    clientSecret: "s",
    fetch,
    cache: memoryCache(),
  });
  await assert.rejects(g.token(), (err) => err.code === "token_failed");
});

test("list follows @odata.nextLink, caps pages, and refuses links to other hosts", async () => {
  const fetch = stubFetch([
    [TOKEN_URL, { body: { access_token: "t", expires_in: 3599 } }],
    [
      /skiptoken=2/,
      {
        body: {
          value: [{ id: 2 }],
          "@odata.nextLink": "https://graph.microsoft.com/v1.0/things?$skiptoken=3",
        },
      },
    ],
    [/skiptoken=3/, { body: { value: [{ id: 3 }] } }],
    [
      "https://graph.microsoft.com/v1.0/things",
      {
        body: {
          value: [{ id: 1 }],
          "@odata.nextLink": "https://graph.microsoft.com/v1.0/things?$skiptoken=2",
        },
      },
    ],
    [
      "https://graph.microsoft.com/v1.0/evil",
      { body: { value: [{ id: 1 }], "@odata.nextLink": "https://attacker.example/steal" } },
    ],
  ]);
  const g = createGraph({
    tenantId: TENANT,
    clientId: "c",
    clientSecret: "s",
    fetch,
    cache: memoryCache(),
  });
  assert.deepEqual(
    (await g.list("/v1.0/things")).map((x) => x.id),
    [1, 2, 3]
  );
  assert.deepEqual(
    (await g.list("/v1.0/things", { maxPages: 2 })).map((x) => x.id),
    [1, 2]
  );
  await assert.rejects(g.list("/v1.0/evil"), /nextLink/);
  assert.ok(!fetch.calls.some((c) => c.url.includes("attacker")));
});

test("Graph errors carry status and code; the premium-licence 403 is recognised", async () => {
  const fetch = stubFetch([
    [TOKEN_URL, { body: { access_token: "t", expires_in: 3599 } }],
    [
      "https://graph.microsoft.com/beta/auditLogs/signIns",
      {
        status: 403,
        body: {
          error: {
            code: "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
            message: "Neither tenant is B2C or tenant doesn't have premium license",
          },
        },
      },
    ],
    [
      "https://graph.microsoft.com/v1.0/identity",
      {
        status: 403,
        body: {
          error: {
            code: "Authorization_RequestDenied",
            message: "Insufficient privileges to complete the operation.",
          },
        },
      },
    ],
    [
      "https://graph.microsoft.com/v1.0/throttled",
      {
        status: 429,
        headers: { "retry-after": "12" },
        body: { error: { code: "TooManyRequests", message: "slow down" } },
      },
    ],
  ]);
  const g = createGraph({
    tenantId: TENANT,
    clientId: "c",
    clientSecret: "s",
    fetch,
    cache: memoryCache(),
  });
  const lic = await g.get("/beta/auditLogs/signIns").catch((e) => e);
  assert.equal(lic.status, 403);
  assert.equal(isLicenceError(lic), true);
  const denied = await g.get("/v1.0/identity/conditionalAccess/policies").catch((e) => e);
  assert.equal(denied.code, "Authorization_RequestDenied");
  assert.equal(isLicenceError(denied), false);
  const slow = await g.get("/v1.0/throttled").catch((e) => e);
  assert.equal(slow.status, 429);
  assert.equal(slow.retryAfter, 12);
});

test("paths must be Graph-relative", async () => {
  const g = createGraph({
    tenantId: TENANT,
    clientId: "c",
    clientSecret: "s",
    fetch: stubFetch([]),
    cache: memoryCache(),
  });
  await assert.rejects(g.get("https://attacker.example/x"), /path/);
  await assert.rejects(g.get("/v2/x"), /path/);
});

test("a tenant id that is not a GUID is refused before any call", () => {
  assert.throws(
    () =>
      createGraph({
        tenantId: "../common",
        clientId: "c",
        clientSecret: "s",
        fetch: stubFetch([]),
        cache: memoryCache(),
      }),
    /tenant/
  );
});
