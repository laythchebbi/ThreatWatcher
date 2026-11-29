require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");

const box = require("../src/services/intel/secret-box");
const entra = require("../src/services/intel/entra-token");

const CREDS = {
  tenantId: "11111111-2222-4333-8444-555555555555",
  clientId: "66666666-7777-4888-9999-000000000000",
  clientSecret: "s3cr3t~value",
};

/** Records calls and answers with the queued responses. */
function stubFetch(responses) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url: String(url), init });
    const r = responses.shift();
    if (!r) throw new Error("unexpected fetch");
    if (r instanceof Error) throw r;
    return new Response(r.body === undefined ? "" : JSON.stringify(r.body), {
      status: r.status ?? 200,
      headers: r.headers || { "content-type": "application/json" },
    });
  };
  fn.calls = calls;
  return fn;
}

test("secret box round-trips and detects tampering", () => {
  const sealed = box.seal("client-secret-value");
  assert.ok(!sealed.includes("client-secret-value"));
  assert.notEqual(box.seal("client-secret-value"), sealed, "random IV per seal");
  assert.equal(box.open(sealed), "client-secret-value");
  const parts = sealed.split(".");
  const flipped = Buffer.from(parts[3], "base64url");
  flipped[0] ^= 1;
  parts[3] = flipped.toString("base64url");
  assert.equal(box.open(parts.join(".")), null);
  assert.equal(box.open("garbage"), null);
  assert.equal(box.open(undefined), null);
});

test("token request uses the client-credentials form and the given scope", async () => {
  entra._reset();
  const fetch = stubFetch([{ body: { access_token: "tok-1", expires_in: 3599 } }]);
  const tok = await entra.getToken({ ...CREDS, scope: entra.SCOPES.monitor }, { fetch });
  assert.equal(tok, "tok-1");
  const { url, init } = fetch.calls[0];
  assert.equal(url, `https://login.microsoftonline.com/${CREDS.tenantId}/oauth2/v2.0/token`);
  assert.equal(init.method, "POST");
  assert.equal(init.headers["content-type"], "application/x-www-form-urlencoded");
  const body = new URLSearchParams(init.body);
  assert.equal(body.get("grant_type"), "client_credentials");
  assert.equal(body.get("client_id"), CREDS.clientId);
  assert.equal(body.get("client_secret"), CREDS.clientSecret);
  assert.equal(body.get("scope"), "https://monitor.azure.com/.default");
});

test("scopes match Microsoft Learn for both APIs", () => {
  assert.equal(entra.SCOPES.monitor, "https://monitor.azure.com/.default");
  assert.equal(entra.SCOPES.sentinel, "https://management.azure.com/.default");
});

test("tokens are cached per scope until five minutes before expiry", async () => {
  entra._reset();
  let t = 1_000_000;
  const now = () => t;
  const fetch = stubFetch([
    { body: { access_token: "a", expires_in: 3600 } },
    { body: { access_token: "b", expires_in: 3600 } },
    { body: { access_token: "c", expires_in: 3600 } },
  ]);
  const m = { ...CREDS, scope: entra.SCOPES.monitor };
  assert.equal(await entra.getToken(m, { fetch, now }), "a");
  assert.equal(await entra.getToken(m, { fetch, now }), "a");
  assert.equal(
    await entra.getToken({ ...CREDS, scope: entra.SCOPES.sentinel }, { fetch, now }),
    "b"
  );
  t += 3600_000 - 299_000;
  assert.equal(await entra.getToken(m, { fetch, now }), "c");
  assert.equal(fetch.calls.length, 3);
});

test("a failed token request throws without the secret in the message", async () => {
  entra._reset();
  const fetch = stubFetch([
    { status: 401, body: { error: "invalid_client", error_description: "AADSTS7000215: bad" } },
  ]);
  await assert.rejects(
    entra.getToken({ ...CREDS, scope: entra.SCOPES.monitor }, { fetch }),
    (err) => {
      assert.equal(err.status, 401);
      assert.match(err.message, /invalid_client/);
      assert.ok(!err.message.includes(CREDS.clientSecret));
      return true;
    }
  );
});

test("a tenant id that is not a GUID is refused before any request", async () => {
  entra._reset();
  const fetch = stubFetch([]);
  await assert.rejects(
    entra.getToken({ ...CREDS, tenantId: "evil.com/x?", scope: entra.SCOPES.monitor }, { fetch }),
    /tenant/
  );
  assert.equal(fetch.calls.length, 0);
});
