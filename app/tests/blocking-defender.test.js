require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  createDefenderClient,
  indicatorFor,
  DefenderError,
} = require("../src/services/blocking/defender");

const TENANT = "8f2b1c6e-1a2b-4c3d-9e8f-0a1b2c3d4e5f";
const CLIENT = "11111111-2222-3333-4444-555555555555";

/** A fake fetch that records calls and answers from a queue of handlers. */
function fakeFetch(handlers) {
  const calls = [];
  const fn = async (url, init = {}) => {
    calls.push({
      url: String(url),
      method: init.method || "GET",
      headers: init.headers || {},
      body: init.body,
    });
    const h = handlers.shift();
    if (!h) throw new Error(`unexpected call ${url}`);
    return h(String(url), init);
  };
  fn.calls = calls;
  return fn;
}

const json = (status, body, headers = {}) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
const tokenOk = () => json(200, { token_type: "Bearer", expires_in: 3599, access_token: "tok-1" });

test("token request uses client credentials and the securitycenter scope, then is cached", async () => {
  const f = fakeFetch([tokenOk, () => json(200, { id: "101" }), () => json(200, { id: "102" })]);
  const c = createDefenderClient({ fetch: f, clientId: CLIENT, clientSecret: "s3cret" });
  await c.submit(TENANT, { indicatorValue: "a.com" });
  await c.submit(TENANT, { indicatorValue: "b.com" });
  assert.equal(f.calls.length, 3, "one token for two submits");
  const t = f.calls[0];
  assert.equal(t.url, `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`);
  assert.equal(t.method, "POST");
  const form = new URLSearchParams(String(t.body));
  assert.equal(form.get("grant_type"), "client_credentials");
  assert.equal(form.get("client_id"), CLIENT);
  assert.equal(form.get("client_secret"), "s3cret");
  assert.equal(form.get("scope"), "https://api.securitycenter.microsoft.com/.default");
});

test("submit posts JSON to the indicators API with the bearer token and returns the id", async () => {
  const f = fakeFetch([tokenOk, () => json(200, { id: 995, indicatorValue: "acme-c0rp.com" })]);
  const c = createDefenderClient({ fetch: f, clientId: CLIENT, clientSecret: "s" });
  const r = await c.submit(TENANT, {
    indicatorValue: "acme-c0rp.com",
    indicatorType: "DomainName",
  });
  assert.deepEqual(r, { id: "995" });
  const call = f.calls[1];
  assert.equal(call.url, "https://api.security.microsoft.com/api/indicators");
  assert.equal(call.method, "POST");
  assert.equal(call.headers.authorization, "Bearer tok-1");
  assert.equal(call.headers["content-type"], "application/json");
  assert.equal(JSON.parse(String(call.body)).indicatorType, "DomainName");
});

test("remove deletes by id; 204 and 404 both count as gone", async () => {
  const f = fakeFetch([
    tokenOk,
    () => new Response(null, { status: 204 }),
    () => json(404, { error: { code: "NotFound" } }),
  ]);
  const c = createDefenderClient({ fetch: f, clientId: CLIENT, clientSecret: "s" });
  assert.equal(await c.remove(TENANT, "995"), true);
  assert.equal(await c.remove(TENANT, "996"), true);
  assert.equal(f.calls[1].url, "https://api.security.microsoft.com/api/indicators/995");
  assert.equal(f.calls[1].method, "DELETE");
  await assert.rejects(
    c.remove(TENANT, "../x"),
    (e) => e instanceof DefenderError && e.code === "bad_id"
  );
});

test("429 becomes a rate_limited error with Retry-After; 401/403 drop the cached token", async () => {
  const f = fakeFetch([
    tokenOk,
    () => json(429, { error: {} }, { "retry-after": "30" }),
    () => json(403, { error: { code: "Forbidden" } }),
    tokenOk,
    () => json(200, { id: "1" }),
  ]);
  const c = createDefenderClient({ fetch: f, clientId: CLIENT, clientSecret: "s" });
  await assert.rejects(
    c.submit(TENANT, {}),
    (e) => e.code === "rate_limited" && e.retryAfter === 30
  );
  await assert.rejects(c.submit(TENANT, {}), (e) => e.code === "forbidden" && e.status === 403);
  await c.submit(TENANT, {});
  assert.equal(
    f.calls.filter((x) => x.url.includes("/oauth2/")).length,
    2,
    "token fetched again after 403"
  );
});

test("a failed token request names the Entra error, never the secret", async () => {
  const f = fakeFetch([
    () =>
      json(400, {
        error: "invalid_client",
        error_description: "AADSTS7000215: bad secret s3cret?",
      }),
  ]);
  const c = createDefenderClient({ fetch: f, clientId: CLIENT, clientSecret: "s3cret" });
  await assert.rejects(c.submit(TENANT, {}), (e) => {
    assert.equal(e.code, "token_failed");
    assert.match(e.message, /invalid_client/);
    assert.doesNotMatch(e.message, /s3cret/);
    return true;
  });
});

test("no client configured or a non-GUID tenant fails before any call", async () => {
  const f = fakeFetch([]);
  await assert.rejects(
    createDefenderClient({ fetch: f }).submit(TENANT, {}),
    (e) => e.code === "not_configured"
  );
  const c = createDefenderClient({ fetch: f, clientId: CLIENT, clientSecret: "s" });
  await assert.rejects(c.submit("contoso.com", {}), (e) => e.code === "bad_tenant");
  assert.equal(f.calls.length, 0);
});

test("the per-tenant budget stops at 90 calls a minute without calling out", async () => {
  let t = 0;
  const handlers = [tokenOk, ...Array.from({ length: 90 }, () => () => json(200, { id: "1" }))];
  const f = fakeFetch(handlers);
  const c = createDefenderClient({ fetch: f, clientId: CLIENT, clientSecret: "s", now: () => t });
  for (let i = 0; i < 90; i += 1) await c.submit(TENANT, {});
  await assert.rejects(c.submit(TENANT, {}), (e) => e.code === "rate_limited" && e.local === true);
  t += 61_000;
  f.calls.length = 0;
  handlers.push(() => json(200, { id: "2" }));
  await c.submit(TENANT, {});
  assert.equal(f.calls.length, 1);
});

test("indicatorFor builds Block indicators with an expiry, for the domain and the page URL", () => {
  const entry = {
    _id: "6750aa00aa00aa00aa00aa00",
    host: "acme-c0rp.com",
    url: "https://acme-c0rp.com/login",
    severity: "critical",
    expiresAt: new Date("2026-12-30T12:00:00Z"),
  };
  const d = indicatorFor(entry, "domain", "acme-corp.com");
  assert.equal(d.indicatorValue, "acme-c0rp.com");
  assert.equal(d.indicatorType, "DomainName");
  assert.equal(d.action, "Block");
  assert.equal(d.generateAlert, true);
  assert.equal(d.severity, "High");
  assert.equal(d.expirationTime, "2026-12-30T12:00:00.000Z");
  assert.match(d.title, /acme-corp\.com/);
  assert.ok(d.description.length > 0);
  const u = indicatorFor(entry, "url", "acme-corp.com");
  assert.equal(u.indicatorType, "Url");
  assert.equal(u.indicatorValue, "https://acme-c0rp.com/login");
  assert.equal(indicatorFor({ ...entry, severity: "low" }, "domain", "x.com").severity, "Low");
});

test("the per-tenant budget also stops at 1,400 calls an hour", async () => {
  let t = 0;
  const f = async (url) =>
    String(url).includes("/oauth2/")
      ? json(200, { token_type: "Bearer", expires_in: 7200, access_token: "tok" })
      : json(200, { id: "1" });
  const c = createDefenderClient({ fetch: f, clientId: CLIENT, clientSecret: "s", now: () => t });
  for (let i = 0; i < 1400; i += 1) {
    if (i && i % 90 === 0) t += 61_000;
    await c.submit(TENANT, {});
  }
  t += 61_000;
  await assert.rejects(
    c.submit(TENANT, {}),
    (e) => e.code === "rate_limited" && /hour/.test(e.message)
  );
  t = 3_600_001;
  await c.submit(TENANT, {});
});
