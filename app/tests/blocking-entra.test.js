require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const entra = require("../src/services/blocking/entra");

const CLIENT = "11111111-2222-3333-4444-555555555555";
const TID = "8f2b1c6e-1a2b-4c3d-9e8f-0a1b2c3d4e5f";
const GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10";
const SECURITY_ADMIN = "194ae4cb-b126-40b2-bd5b-6091b380977d";
const NOW = Date.parse("2026-11-29T12:00:00Z");

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
function idToken(over = {}) {
  const claims = {
    aud: CLIENT,
    iss: `https://login.microsoftonline.com/${TID}/v2.0`,
    tid: TID,
    oid: "aaaaaaaa-0000-1111-2222-bbbbbbbbbbbb",
    nonce: "n-1",
    exp: NOW / 1000 + 3600,
    wids: [SECURITY_ADMIN],
    ...over,
  };
  return `${b64({ alg: "RS256" })}.${b64(claims)}.sig`;
}

test("the sign-in URL is an OpenID Connect code request with state and nonce", () => {
  const u = new URL(
    entra.signInUrl({
      clientId: CLIENT,
      redirectUri: "https://tw.example/cb",
      state: "s",
      nonce: "n",
    })
  );
  assert.equal(
    u.origin + u.pathname,
    "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize"
  );
  for (const [k, v] of Object.entries({
    client_id: CLIENT,
    response_type: "code",
    scope: "openid",
    redirect_uri: "https://tw.example/cb",
    state: "s",
    nonce: "n",
  }))
    assert.equal(u.searchParams.get(k), v, k);
});

test("the consent URL targets the bound tenant and the Defender scope", () => {
  const u = new URL(
    entra.consentUrl({ clientId: CLIENT, tenantId: TID, redirectUri: "https://tw.example/done" })
  );
  assert.equal(u.origin + u.pathname, `https://login.microsoftonline.com/${TID}/v2.0/adminconsent`);
  assert.equal(u.searchParams.get("scope"), "https://api.securitycenter.microsoft.com/.default");
  assert.equal(u.searchParams.get("client_id"), CLIENT);
});

test("an admin's ID token gives the tenant; anything off is refused", () => {
  const opts = { clientId: CLIENT, nonce: "n-1", now: NOW };
  assert.deepEqual(entra.checkIdToken(idToken(), opts), {
    ok: true,
    tenantId: TID,
    oid: "aaaaaaaa-0000-1111-2222-bbbbbbbbbbbb",
    role: "Security Administrator",
  });
  assert.equal(
    entra.checkIdToken(idToken({ wids: [GLOBAL_ADMIN] }), opts).role,
    "Global Administrator"
  );
  assert.equal(entra.checkIdToken(idToken({ wids: [] }), opts).reason, "not_admin");
  assert.equal(entra.checkIdToken(idToken({ wids: undefined }), opts).reason, "not_admin");
  for (const bad of [
    { aud: "someone-else" },
    { nonce: "n-2" },
    { iss: "https://login.microsoftonline.com/0f0f0f0f-1a2b-4c3d-9e8f-0a1b2c3d4e5f/v2.0" },
    { tid: "contoso" },
    { exp: NOW / 1000 - 1 },
  ])
    assert.equal(entra.checkIdToken(idToken(bad), opts).reason, "bad_token", JSON.stringify(bad));
  assert.equal(entra.checkIdToken("garbage", opts).reason, "bad_token");
  assert.equal(entra.checkIdToken(idToken(), { ...opts, nonce: "" }).reason, "bad_token");
});

test("redeeming a code posts to the token endpoint with the client secret", async () => {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, body: new URLSearchParams(init.body) });
    return new Response(JSON.stringify({ id_token: "x.y.z" }), { status: 200 });
  };
  const tok = await entra.redeemCode({
    fetch,
    clientId: CLIENT,
    clientSecret: "s3",
    code: "c",
    redirectUri: "https://tw/cb",
  });
  assert.equal(tok, "x.y.z");
  assert.equal(calls[0].url, "https://login.microsoftonline.com/organizations/oauth2/v2.0/token");
  assert.equal(calls[0].body.get("grant_type"), "authorization_code");
  assert.equal(calls[0].body.get("client_secret"), "s3");
  assert.equal(calls[0].body.get("redirect_uri"), "https://tw/cb");
  const failing = async () =>
    new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 });
  await assert.rejects(
    entra.redeemCode({
      fetch: failing,
      clientId: CLIENT,
      clientSecret: "s3",
      code: "c",
      redirectUri: "x",
    }),
    /invalid_grant/
  );
});
