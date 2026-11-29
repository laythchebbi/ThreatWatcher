require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const consent = require("../src/services/tenant/consent");

const TENANT = "84841066-274d-4ec0-a5c1-276be684bdd3";

test("the admin consent URL uses organizations, .default and the exact redirect", () => {
  const u = new URL(
    consent.consentUrl({
      clientId: "cid",
      redirectUri: "https://tw.example/tenant/callback",
      state: "abc",
    })
  );
  assert.equal(
    u.origin + u.pathname,
    "https://login.microsoftonline.com/organizations/v2.0/adminconsent"
  );
  assert.equal(u.searchParams.get("client_id"), "cid");
  assert.equal(u.searchParams.get("scope"), "https://graph.microsoft.com/.default");
  assert.equal(u.searchParams.get("redirect_uri"), "https://tw.example/tenant/callback");
  assert.equal(u.searchParams.get("state"), "abc");
});

test("state is random, matches once and expires after 15 minutes", () => {
  const a = consent.newState(1000);
  const b = consent.newState(1000);
  assert.notEqual(a.v, b.v);
  assert.match(a.v, /^[0-9a-f]{64}$/);
  assert.equal(consent.stateMatches(a, a.v, 1000 + 14 * 60_000), true);
  assert.equal(consent.stateMatches(a, a.v, 1000 + 16 * 60_000), false);
  assert.equal(consent.stateMatches(a, b.v, 1000), false);
  assert.equal(consent.stateMatches(a, "short", 1000), false);
  assert.equal(consent.stateMatches(null, a.v, 1000), false);
  assert.equal(consent.stateMatches(a, undefined, 1000), false);
});

test("callback: success needs admin_consent=True and a GUID tenant", () => {
  assert.deepEqual(consent.parseCallback({ admin_consent: "True", tenant: TENANT, state: "s" }), {
    ok: true,
    tenantId: TENANT,
  });
  assert.equal(consent.parseCallback({ admin_consent: "True", tenant: "contoso.com" }).ok, false);
  assert.equal(consent.parseCallback({ tenant: TENANT }).ok, false);
});

test("callback: an error wins even when admin_consent=True is present", () => {
  const r = consent.parseCallback({
    admin_consent: "True",
    tenant: TENANT,
    error: "access_denied",
    error_description: "AADSTS65004: User declined to consent to access the app.",
  });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "access_denied");
  assert.match(r.message, /declined/);
});

test("callback: the error text shown back is bounded and plain", () => {
  const r = consent.parseCallback({
    error: "x".repeat(500),
    error_description: "<b>" + "y".repeat(900),
  });
  assert.ok(r.reason.length <= 64);
  assert.ok(r.message.length <= 300);
});
