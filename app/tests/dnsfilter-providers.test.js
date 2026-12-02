require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const providers = require("../src/services/dnsfilter/providers");
const { ProviderError } = require("../src/services/dnsfilter/providers/http");
const umbrella = require("../src/services/dnsfilter/providers/umbrella");

/** A fetch stub: records each call and answers with handler(call) -> { status, body }. */
function stubFetch(handler) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    const call = {
      url: String(url),
      method: init.method || "GET",
      headers: Object.fromEntries(Object.entries(init.headers || {})),
      body: init.body === undefined ? undefined : String(init.body),
    };
    calls.push(call);
    const { status = 200, body = {}, headers = {} } = (await handler(call)) || {};
    const text = status === 204 ? null : typeof body === "string" ? body : JSON.stringify(body);
    return new Response(text, {
      status,
      headers: { "content-type": "application/json", ...headers },
    });
  };
  return { fetch, calls };
}

const CF = {
  accountId: "0123456789abcdef0123456789abcdef",
  listId: "3f6f3c1e-4a51-4c3f-9a5e-1d2c3b4a5f60",
  token: "cf-token",
};

beforeEach(() => umbrella._resetTokens());

test("registry lists the three API providers", () => {
  assert.deepEqual(Object.keys(providers.API), ["cloudflare", "umbrella", "nextdns"]);
  for (const p of Object.values(providers.API)) {
    assert.equal(typeof p.list, "function");
    assert.equal(typeof p.add, "function");
    assert.equal(typeof p.remove, "function");
    assert.ok(p.maxPerTick > 0);
  }
});

test("cloudflare: list pages through items with a bearer token", async () => {
  const { fetch, calls } = stubFetch((c) => {
    const page = Number(new URL(c.url).searchParams.get("page"));
    return {
      body: {
        success: true,
        errors: [],
        result: page === 1 ? [{ value: "a-login.com" }] : [{ value: "b-login.com" }],
        result_info: { page, per_page: 1000, total_pages: 2, count: 1, total_count: 2 },
      },
    };
  });
  const values = await providers.API.cloudflare.list(CF, { fetch });
  assert.deepEqual([...values].sort(), ["a-login.com", "b-login.com"]);
  assert.equal(calls.length, 2);
  assert.equal(
    calls[0].url,
    `https://api.cloudflare.com/client/v4/accounts/${CF.accountId}/gateway/lists/${CF.listId}/items?page=1&per_page=1000`
  );
  assert.equal(calls[0].headers.authorization, "Bearer cf-token");
});

test("cloudflare: add and remove use one PATCH with append or remove, never PUT", async () => {
  const { fetch, calls } = stubFetch(() => ({ body: { success: true, errors: [], result: {} } }));
  await providers.API.cloudflare.add(
    CF,
    [{ host: "a-login.com", comment: "TW until 2026-12-29" }],
    {
      fetch,
    }
  );
  await providers.API.cloudflare.remove(CF, ["a-login.com", "b-login.com"], { fetch });
  assert.deepEqual(
    calls.map((c) => c.method),
    ["PATCH", "PATCH"]
  );
  assert.equal(
    calls[0].url,
    `https://api.cloudflare.com/client/v4/accounts/${CF.accountId}/gateway/lists/${CF.listId}`
  );
  assert.deepEqual(JSON.parse(calls[0].body), {
    append: [{ value: "a-login.com", description: "TW until 2026-12-29" }],
  });
  assert.deepEqual(JSON.parse(calls[1].body), { remove: ["a-login.com", "b-login.com"] });
  assert.equal(calls[0].headers["content-type"], "application/json");
});

test("cloudflare: success false or a 429 becomes a ProviderError", async () => {
  const bad = stubFetch(() => ({
    status: 200,
    body: { success: false, errors: [{ code: 1000, message: "nope" }] },
  }));
  await assert.rejects(providers.API.cloudflare.remove(CF, ["x.com"], bad), (err) => {
    assert.ok(err instanceof ProviderError);
    assert.match(err.message, /nope/);
    return true;
  });
  const limited = stubFetch(() => ({
    status: 429,
    body: { success: false, errors: [] },
    headers: { "retry-after": "120" },
  }));
  await assert.rejects(providers.API.cloudflare.list(CF, limited), (err) => {
    assert.equal(err.status, 429);
    assert.equal(err.rateLimited, true);
    assert.equal(err.retryAfter, 120);
    return true;
  });
});

test("cloudflare: ids that are not a 32-hex account and a uuid list are refused before any call", async () => {
  const { fetch, calls } = stubFetch(() => ({ body: {} }));
  await assert.rejects(
    providers.API.cloudflare.list({ ...CF, accountId: "../../user" }, { fetch }),
    /account/
  );
  await assert.rejects(
    providers.API.cloudflare.list({ ...CF, listId: "x/../y" }, { fetch }),
    /list/
  );
  assert.equal(calls.length, 0);
});

const UM = { apiKey: "um-key", apiSecret: "um-secret", listId: "123456" };

function umbrellaStub(pages = [[{ id: "11", destination: "a-login.com", type: "domain" }]]) {
  return stubFetch((c) => {
    if (c.url === "https://api.umbrella.com/auth/v2/token")
      return { body: { token_type: "bearer", access_token: "tok-1", expires_in: 3600 } };
    if (c.method === "GET") {
      const page = Number(new URL(c.url).searchParams.get("page"));
      const total = pages.flat().length;
      return {
        body: {
          status: { code: 200, text: "OK" },
          meta: { page, limit: 100, total },
          data: pages[page - 1] || [],
        },
      };
    }
    return { body: { status: { code: 200, text: "OK" }, data: { id: 123456 } } };
  });
}

test("umbrella: client-credentials token with Basic auth, reused until it nearly expires", async () => {
  const s = umbrellaStub();
  const now = { t: Date.parse("2026-11-29T00:00:00Z") };
  const deps = { fetch: s.fetch, now: () => now.t };
  await providers.API.umbrella.list(UM, deps);
  await providers.API.umbrella.list(UM, deps);
  const tokenCalls = s.calls.filter((c) => c.url.endsWith("/auth/v2/token"));
  assert.equal(tokenCalls.length, 1);
  assert.equal(tokenCalls[0].method, "POST");
  assert.equal(
    tokenCalls[0].headers.authorization,
    `Basic ${Buffer.from("um-key:um-secret").toString("base64")}`
  );
  assert.equal(tokenCalls[0].headers["content-type"], "application/x-www-form-urlencoded");
  assert.equal(tokenCalls[0].body, "grant_type=client_credentials");
  now.t += 3600 * 1000;
  await providers.API.umbrella.list(UM, deps);
  assert.equal(s.calls.filter((c) => c.url.endsWith("/auth/v2/token")).length, 2);
});

test("umbrella: list pages by limit 100 and add posts a bare array of destinations", async () => {
  const many = Array.from({ length: 100 }, (_, i) => ({
    id: String(i + 1),
    destination: `h${i}.example`,
    type: "domain",
  }));
  const s = umbrellaStub([many, [{ id: "999", destination: "last.example", type: "domain" }]]);
  const listed = await providers.API.umbrella.list(UM, { fetch: s.fetch });
  assert.equal(listed.size, 101);
  const gets = s.calls.filter((c) => c.method === "GET");
  assert.equal(
    gets[0].url,
    "https://api.umbrella.com/policies/v2/destinationlists/123456/destinations?page=1&limit=100"
  );
  assert.equal(gets[0].headers.authorization, "Bearer tok-1");
  await providers.API.umbrella.add(UM, [{ host: "a-login.com", comment: "TW" }], {
    fetch: s.fetch,
  });
  const post = s.calls.find(
    (c) => c.method === "POST" && c.url.endsWith("/destinationlists/123456/destinations")
  );
  assert.deepEqual(JSON.parse(post.body), [{ destination: "a-login.com", comment: "TW" }]);
});

test("umbrella: remove looks ids up and deletes them as integers; unknown hosts are skipped", async () => {
  const s = umbrellaStub([[{ id: "11", destination: "a-login.com", type: "domain" }]]);
  await providers.API.umbrella.remove(UM, ["a-login.com", "gone.example"], { fetch: s.fetch });
  const del = s.calls.find((c) => c.method === "DELETE");
  assert.equal(
    del.url,
    "https://api.umbrella.com/policies/v2/destinationlists/123456/destinations/remove"
  );
  assert.deepEqual(JSON.parse(del.body), [11]);
  const none = umbrellaStub([[]]);
  await providers.API.umbrella.remove(UM, ["gone.example"], { fetch: none.fetch });
  assert.equal(none.calls.filter((c) => c.method === "DELETE").length, 0);
});

test("umbrella: more than 500 in one call is refused, a non-numeric list id too", async () => {
  const s = umbrellaStub();
  const hosts = Array.from({ length: 501 }, (_, i) => ({ host: `h${i}.example`, comment: "" }));
  await assert.rejects(providers.API.umbrella.add(UM, hosts, { fetch: s.fetch }), /500/);
  await assert.rejects(
    providers.API.umbrella.list({ ...UM, listId: "12/../3" }, { fetch: s.fetch }),
    /list/
  );
});

const ND = { profile: "abc123", apiKey: "nd-key" };

test("nextdns: list, add one POST per host and remove by id with X-Api-Key", async () => {
  const s = stubFetch((c) => {
    if (c.method === "GET")
      return { body: { data: [{ id: "a-login.com", active: true }], meta: {} } };
    if (c.method === "POST") return { body: {} };
    return { status: 204, body: "" };
  });
  const listed = await providers.API.nextdns.list(ND, { fetch: s.fetch });
  assert.deepEqual([...listed], ["a-login.com"]);
  await providers.API.nextdns.add(
    ND,
    [
      { host: "b-login.com", comment: "" },
      { host: "c-login.com", comment: "" },
    ],
    { fetch: s.fetch }
  );
  await providers.API.nextdns.remove(ND, ["a-login.com"], { fetch: s.fetch });
  assert.equal(s.calls[0].url, "https://api.nextdns.io/profiles/abc123/denylist");
  assert.equal(s.calls[0].headers["x-api-key"], "nd-key");
  const posts = s.calls.filter((c) => c.method === "POST");
  assert.equal(posts.length, 2);
  assert.deepEqual(JSON.parse(posts[0].body), { id: "b-login.com", active: true });
  const del = s.calls.find((c) => c.method === "DELETE");
  assert.equal(del.url, "https://api.nextdns.io/profiles/abc123/denylist/a-login.com");
});

test("nextdns: errors returned with HTTP 200 are failures; 404 on delete means already gone", async () => {
  const s = stubFetch((c) =>
    c.method === "POST"
      ? { status: 200, body: { errors: [{ code: "invalid", detail: "Invalid domain" }] } }
      : { status: 404, body: { errors: [{ code: "notFound" }] } }
  );
  await assert.rejects(
    providers.API.nextdns.add(ND, [{ host: "b-login.com", comment: "" }], { fetch: s.fetch }),
    /invalid/i
  );
  await providers.API.nextdns.remove(ND, ["b-login.com"], { fetch: s.fetch });
});

test("nextdns: a profile id with a slash is refused, and so is a host that is not one", async () => {
  const s = stubFetch(() => ({ body: { data: [] } }));
  await assert.rejects(providers.API.nextdns.list({ ...ND, profile: "a/b" }, s), /profile/);
  await assert.rejects(providers.API.nextdns.remove(ND, ["../x"], s), /host/);
  assert.equal(s.calls.length, 0);
});

test("a hung vendor is cut off by the timeout", async () => {
  const fetch = (_url, init) =>
    new Promise((_resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(init.signal.reason));
    });
  // AbortSignal.timeout's timer is unref'd and this stub opens no socket, so nothing else
  // keeps the event loop alive: on Node 22 the runner cancels the test before the abort.
  const keepAlive = setInterval(() => {}, 1000);
  try {
    await assert.rejects(
      providers.API.nextdns.list(ND, { fetch, timeoutMs: 20 }),
      (err) => err instanceof ProviderError && /timed out|abort/i.test(err.message)
    );
  } finally {
    clearInterval(keepAlive);
  }
});
