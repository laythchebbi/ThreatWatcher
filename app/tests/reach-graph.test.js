require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createGraphClient, GraphError } = require("../src/services/reach/graph");

const CREDS = {
  tenantId: "11111111-1111-1111-1111-111111111111",
  clientId: "22222222-2222-2222-2222-222222222222",
  clientSecret: "Very~Secret.Value-123",
};

const json = (status, body, headers = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });

/** A scripted fetch: each call takes the next handler, and calls are recorded. */
function scripted(handlers) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    const h = handlers.shift();
    if (!h) throw new Error(`unexpected call ${url}`);
    return h(String(url), init);
  };
  return { fetchImpl, calls };
}

const tokenOk = () => json(200, { access_token: "tok-1", expires_in: 3600, token_type: "Bearer" });

test("gets a client-credentials token for Graph and reuses it until it expires", async () => {
  let t = 1_000_000;
  const { fetchImpl, calls } = scripted([
    tokenOk,
    () => json(200, { value: [1] }),
    () => json(200, { value: [2] }),
    tokenOk,
    () => json(200, { value: [3] }),
  ]);
  const g = createGraphClient(CREDS, { fetchImpl, now: () => t, sleep: async () => {} });
  assert.deepEqual((await g.get("/v1.0/admin/exchange/tracing/messageTraces")).value, [1]);
  assert.deepEqual((await g.get("/v1.0/x")).value, [2]);
  t += 3600_000; // expired
  assert.deepEqual((await g.get("/v1.0/y")).value, [3]);

  const tokenCall = calls[0];
  assert.equal(
    tokenCall.url,
    `https://login.microsoftonline.com/${CREDS.tenantId}/oauth2/v2.0/token`
  );
  const form = new URLSearchParams(tokenCall.init.body);
  assert.equal(form.get("grant_type"), "client_credentials");
  assert.equal(form.get("scope"), "https://graph.microsoft.com/.default");
  assert.equal(form.get("client_id"), CREDS.clientId);
  assert.equal(form.get("client_secret"), CREDS.clientSecret);
  assert.equal(
    calls[1].url,
    "https://graph.microsoft.com/v1.0/admin/exchange/tracing/messageTraces"
  );
  assert.equal(calls[1].init.headers.authorization, "Bearer tok-1");
  assert.equal(calls.filter((c) => c.url.includes("login.microsoftonline.com")).length, 2);
});

test("retries 429 after Retry-After, then gives up as throttled", async () => {
  const waits = [];
  const { fetchImpl } = scripted([
    tokenOk,
    () => json(429, { error: { code: "TooManyRequests" } }, { "retry-after": "7" }),
    () => json(200, { value: ["ok"] }),
  ]);
  const g = createGraphClient(CREDS, { fetchImpl, sleep: async (ms) => waits.push(ms) });
  assert.deepEqual((await g.get("/v1.0/z")).value, ["ok"]);
  assert.deepEqual(waits, [7000]);

  const many = scripted([tokenOk, ...Array(4).fill(() => json(429, {}, { "retry-after": "999" }))]);
  const waits2 = [];
  const g2 = createGraphClient(CREDS, {
    fetchImpl: many.fetchImpl,
    sleep: async (ms) => waits2.push(ms),
  });
  await assert.rejects(g2.get("/v1.0/z"), (e) => e instanceof GraphError && e.code === "throttled");
  assert.ok(
    waits2.every((ms) => ms <= 60_000),
    "waits are capped at 60 s"
  );
});

test("maps 401 and 403 to codes and never puts the secret in an error", async () => {
  const bad = scripted([
    () => json(401, { error: "invalid_client", error_description: `bad ${CREDS.clientSecret}` }),
  ]);
  const g = createGraphClient(CREDS, { fetchImpl: bad.fetchImpl, sleep: async () => {} });
  await assert.rejects(g.get("/v1.0/a"), (e) => {
    assert.equal(e.code, "unauthorized");
    assert.ok(!String(e.message).includes(CREDS.clientSecret));
    assert.ok(!JSON.stringify(e).includes(CREDS.clientSecret));
    return true;
  });

  const forbidden = scripted([
    tokenOk,
    () => json(403, { error: { code: "Authorization_RequestDenied" } }),
  ]);
  const g2 = createGraphClient(CREDS, { fetchImpl: forbidden.fetchImpl, sleep: async () => {} });
  await assert.rejects(g2.get("/v1.0/a"), (e) => e.code === "forbidden" && e.status === 403);

  const unauth = scripted([
    tokenOk,
    () => json(401, { error: { code: "InvalidAuthenticationToken" } }),
  ]);
  const g3 = createGraphClient(CREDS, { fetchImpl: unauth.fetchImpl, sleep: async () => {} });
  await assert.rejects(g3.get("/v1.0/a"), (e) => e.code === "unauthorized");
});

test("follows only Graph links, so the token never goes to another host", async () => {
  const { fetchImpl, calls } = scripted([tokenOk]);
  const g = createGraphClient(CREDS, { fetchImpl, sleep: async () => {} });
  await assert.rejects(g.get("https://evil.example/steal"), (e) => e.code === "bad_link");
  await assert.rejects(g.get("http://graph.microsoft.com/v1.0/a"), (e) => e.code === "bad_link");
  await assert.rejects(
    g.get("https://graph.microsoft.com.evil.example/v1.0/a"),
    (e) => e.code === "bad_link"
  );
  assert.equal(calls.length, 0);
});

test("post sends JSON with the bearer token", async () => {
  const { fetchImpl, calls } = scripted([tokenOk, () => json(200, { results: [] })]);
  const g = createGraphClient(CREDS, { fetchImpl, sleep: async () => {} });
  await g.post("/v1.0/security/runHuntingQuery", { Query: "UrlClickEvents | take 1" });
  assert.equal(calls[1].init.method, "POST");
  assert.equal(calls[1].init.headers["content-type"], "application/json; charset=utf-8");
  assert.deepEqual(JSON.parse(calls[1].init.body), { Query: "UrlClickEvents | take 1" });
});

test("a network failure is a failed GraphError without the secret", async () => {
  const fetchImpl = async () => {
    throw new Error("ECONNRESET");
  };
  const g = createGraphClient(CREDS, { fetchImpl, sleep: async () => {} });
  await assert.rejects(g.get("/v1.0/a"), (e) => e instanceof GraphError && e.code === "failed");
});
