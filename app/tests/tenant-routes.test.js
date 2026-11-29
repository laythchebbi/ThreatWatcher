require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const tenant = require("../src/services/tenant");
const { GraphError } = require("../src/services/tenant/graph");
const { GRAPH_APP_ID } = require("../src/services/tenant/checks");

const PW = "correct horse battery";
const TENANT = "84841066-274d-4ec0-a5c1-276be684bdd3";
const GRAPH_SP = "aaaaaaaa-0000-1111-2222-bbbbbbbbbbbb";

/** Graph stub answering the run's reads; `opts.token` makes the token call throw. */
function stubGraph(opts = {}) {
  const routes = {
    "/v1.0/oauth2PermissionGrants": [
      { clientId: "sp-x", consentType: "Principal", principalId: "u1", scope: "Mail.Read" },
    ],
    [`/v1.0/servicePrincipals(appId='${GRAPH_APP_ID}')`]: { id: GRAPH_SP, appRoles: [] },
    [`/v1.0/servicePrincipals/${GRAPH_SP}/appRoleAssignedTo`]: [],
    "/v1.0/servicePrincipals?": [
      { id: "sp-x", displayName: '<img src=x onerror="alert(1)">Mail Sync', verifiedPublisher: {} },
    ],
    "/beta/auditLogs/signIns": [
      {
        id: "si-1",
        createdDateTime: "2026-11-28T08:00:00Z",
        userPrincipalName: "adele@contoso.com",
        appDisplayName: "Microsoft Office",
        authenticationProtocol: "deviceCode",
        status: { errorCode: 0 },
      },
    ],
    "/v1.0/identity/conditionalAccess/policies": [],
  };
  const find = (path) => {
    const key = Object.keys(routes)
      .sort((a, b) => b.length - a.length)
      .find((k) => path.startsWith(k));
    if (!key) throw new Error(`unexpected ${path}`);
    return routes[key];
  };
  return {
    token: async () => {
      if (opts.token) throw opts.token;
      return "t";
    },
    get: async (p) => find(p),
    list: async (p) => find(p),
  };
}

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
  tenant._reset();
  tenant._setDeps({
    credentials: { clientId: "tw-client", clientSecret: "tw-secret" },
    graphFactory: () => stubGraph(),
  });
});

async function signedIn(t, email = "a@example.com") {
  const m = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email, password: PW });
  await m.User.updateOne({ email }, { emailVerifiedAt: new Date() });
  const user = await m.User.findOne({ email });
  return { m, app, user };
}

/** Start the consent flow and return the state Microsoft would echo back. */
async function startConsent(app) {
  const res = await app.fetchWithCookies("/tenant/connect");
  assert.equal(res.status, 302);
  const to = new URL(res.headers.get("location"));
  assert.equal(to.host, "login.microsoftonline.com");
  return to.searchParams.get("state");
}

const callback = (app, q) =>
  app.fetchWithCookies(`/tenant/callback?${new URLSearchParams(q).toString()}`);

test("the page needs a signed-in account", async (t) => {
  await withDb(t);
  const app = await startApp(t);
  const res = await app.fetchWithCookies("/tenant");
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /^\/login\?next=%2Ftenant/);
});

test("without app credentials the page says so and connect is refused", async (t) => {
  tenant._setDeps({ credentials: null });
  const { app } = await signedIn(t);
  const page = await (await app.fetchWithCookies("/tenant")).text();
  assert.match(page, /not set up on this server/);
  const res = await app.fetchWithCookies("/tenant/connect");
  assert.equal(res.status, 400);
});

test("the page lists the three read-only permissions and the P1 note before consent", async (t) => {
  const { app } = await signedIn(t);
  const page = await (await app.fetchWithCookies("/tenant")).text();
  for (const p of ["Directory.Read.All", "AuditLog.Read.All", "Policy.Read.All"]) {
    assert.ok(page.includes(p), p);
  }
  assert.match(page, /P1/);
  assert.match(page, /href="\/tenant\/connect"/);
});

test("connect redirects to admin consent with the configured client and callback", async (t) => {
  const { app } = await signedIn(t);
  const res = await app.fetchWithCookies("/tenant/connect");
  const to = new URL(res.headers.get("location"));
  assert.equal(to.pathname, "/organizations/v2.0/adminconsent");
  assert.equal(to.searchParams.get("client_id"), "tw-client");
  assert.equal(to.searchParams.get("redirect_uri"), "http://localhost:3000/tenant/callback");
  assert.match(to.searchParams.get("state"), /^[0-9a-f]{64}$/);
});

test("unverified accounts cannot start the consent flow", async (t) => {
  const { m, app, user } = await signedIn(t);
  await m.User.updateOne({ _id: user._id }, { emailVerifiedAt: null });
  const res = await app.fetchWithCookies("/tenant/connect");
  assert.equal(res.status, 302);
  assert.doesNotMatch(res.headers.get("location"), /microsoftonline/);
});

test("a good callback links the tenant after a token proves consent; the state works once", async (t) => {
  const { m, app, user } = await signedIn(t);
  const state = await startConsent(app);
  const res = await callback(app, { admin_consent: "True", tenant: TENANT, state });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/tenant?connected=1");
  const link = await m.TenantLink.findOne({ userId: user._id }).lean();
  assert.equal(link.tenantId, TENANT);
  assert.equal(link.status, "connected");
  assert.ok(link.nextCheckAt <= new Date(), "first check is due at once");

  const replay = await callback(app, { admin_consent: "True", tenant: TENANT, state });
  assert.equal(replay.status, 400);
  assert.match(await replay.text(), /expired/);
});

test("a callback with a wrong or missing state links nothing", async (t) => {
  const { m, app } = await signedIn(t);
  await startConsent(app);
  const res = await callback(app, { admin_consent: "True", tenant: TENANT, state: "f".repeat(64) });
  assert.equal(res.status, 400);
  assert.equal(await m.TenantLink.countDocuments({}), 0);
});

test("a declined consent shows Microsoft's reason and links nothing", async (t) => {
  const { m, app } = await signedIn(t);
  const state = await startConsent(app);
  const res = await callback(app, {
    admin_consent: "True",
    tenant: TENANT,
    state,
    error: "access_denied",
    error_description: "AADSTS65004: User declined to consent to access the app.",
  });
  assert.equal(res.status, 400);
  assert.match(await res.text(), /declined to consent/);
  assert.equal(await m.TenantLink.countDocuments({}), 0);
});

test("a tenant connected to another account is refused", async (t) => {
  const { m, app } = await signedIn(t);
  const other = await m.User.create({ email: "b@example.com", passwordHash: "x" });
  await m.TenantLink.create({ userId: other._id, tenantId: TENANT });
  const state = await startConsent(app);
  const res = await callback(app, { admin_consent: "True", tenant: TENANT, state });
  assert.equal(res.status, 400);
  assert.match(await res.text(), /another Threat Watcher account/);
  assert.equal(await m.TenantLink.countDocuments({}), 1);
});

test("consent not yet usable: linked, flagged, and the page explains", async (t) => {
  tenant._setDeps({
    graphFactory: () =>
      stubGraph({
        token: new GraphError("AADSTS7000229: missing service principal", {
          status: 400,
          code: "consent_missing",
        }),
      }),
  });
  const { m, app, user } = await signedIn(t);
  const state = await startConsent(app);
  await callback(app, { admin_consent: "True", tenant: TENANT, state });
  const link = await m.TenantLink.findOne({ userId: user._id }).lean();
  assert.equal(link.status, "consent_missing");
  const page = await (await app.fetchWithCookies("/tenant")).text();
  assert.match(page, /consent is not usable yet/i);
});

test("check now stores findings and the page shows them escaped", async (t) => {
  const { m, app, user } = await signedIn(t);
  await m.TenantLink.create({ userId: user._id, tenantId: TENANT });
  const res = await app.post("/tenant/check", {});
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/tenant?checked=1");
  assert.equal(await m.TenantFinding.countDocuments({ userId: user._id }), 3);
  const page = await (await app.fetchWithCookies("/tenant?checked=1")).text();
  assert.match(page, /adele@contoso\.com/);
  assert.match(page, /No Conditional Access policy blocks the device code flow/);
  assert.ok(!page.includes('<img src=x onerror="alert(1)">'), "app names are escaped");
  assert.match(page, /&lt;img src=x/);
});

test("check now without a link is a 404", async (t) => {
  const { app } = await signedIn(t);
  const res = await app.post("/tenant/check", {});
  assert.equal(res.status, 404);
});

test("disconnect deletes the link, its sealed token and every finding", async (t) => {
  const { m, app, user } = await signedIn(t);
  await m.TenantLink.create({
    userId: user._id,
    tenantId: TENANT,
    token: { sealed: "Fe26.2*x", expiresAt: 1 },
  });
  await m.TenantFinding.create({
    userId: user._id,
    tenantId: TENANT,
    key: "k",
    kind: "risky_grant",
    severity: "high",
    title: "t",
  });
  const other = await m.User.create({ email: "b@example.com", passwordHash: "x" });
  await m.TenantFinding.create({
    userId: other._id,
    tenantId: "x",
    key: "k",
    kind: "risky_grant",
    severity: "high",
    title: "t",
  });
  const res = await app.post("/tenant/disconnect", {});
  assert.equal(res.headers.get("location"), "/tenant?disconnected=1");
  assert.equal(await m.TenantLink.countDocuments({ userId: user._id }), 0);
  assert.equal(await m.TenantFinding.countDocuments({ userId: user._id }), 0);
  assert.equal(
    await m.TenantFinding.countDocuments({ userId: other._id }),
    1,
    "other accounts untouched"
  );
  const page = await (await app.fetchWithCookies("/tenant?disconnected=1")).text();
  assert.match(page, /Enterprise applications/, "tells the customer to remove the app in Entra");
});

test("the token cache seals the access token at rest", async (t) => {
  const m = await withDb(t);
  const user = await m.User.create({ email: "c@example.com", passwordHash: "x" });
  const link = await m.TenantLink.create({ userId: user._id, tenantId: TENANT });
  const cache = tenant.tokenCache(link);
  assert.equal(await cache.get(), null);
  await cache.set({ token: "eyJ-very-secret", expiresAt: Date.now() + 3_600_000 });
  const raw = await m.TenantLink.findById(link._id).lean();
  assert.ok(raw.token.sealed.startsWith("Fe26.2"));
  assert.ok(!raw.token.sealed.includes("eyJ-very-secret"));
  assert.equal((await cache.get()).token, "eyJ-very-secret");
});
