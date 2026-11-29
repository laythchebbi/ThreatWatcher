require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { runTenantChecks } = require("../src/services/tenant/run");
const { GraphError } = require("../src/services/tenant/graph");
const { GRAPH_APP_ID } = require("../src/services/tenant/checks");

const TENANT = "84841066-274d-4ec0-a5c1-276be684bdd3";
const MAIL_READ = "810c84a8-4a9e-49e6-bf7d-12d183f40d01";

/**
 * A stub Graph: `routes` maps a path prefix to an array or a function returning one (or throwing).
 * Records every path asked for.
 */
function stubGraph(routes, { token } = {}) {
  const calls = [];
  const find = (path) => {
    calls.push(path);
    const key = Object.keys(routes)
      .sort((a, b) => b.length - a.length)
      .find((k) => path.startsWith(k));
    if (!key) throw new Error(`unexpected Graph call ${path}`);
    const r = routes[key];
    return typeof r === "function" ? r(path) : r;
  };
  return {
    calls,
    token: async () => {
      if (token) throw token;
      return "t";
    },
    get: async (path) => find(path),
    list: async (path) => find(path),
  };
}

function tenantRoutes(over = {}) {
  return {
    "/v1.0/oauth2PermissionGrants": [
      {
        clientId: "sp-bad",
        consentType: "Principal",
        principalId: "u1",
        scope: "Mail.Read offline_access",
      },
    ],
    [`/v1.0/servicePrincipals(appId='${GRAPH_APP_ID}')`]: {
      id: "aaaaaaaa-0000-1111-2222-bbbbbbbbbbbb",
      appRoles: [{ id: MAIL_READ, value: "Mail.Read" }],
    },
    "/v1.0/servicePrincipals/aaaaaaaa-0000-1111-2222-bbbbbbbbbbbb/appRoleAssignedTo": [],
    "/v1.0/servicePrincipals?": [
      {
        id: "sp-bad",
        appId: "a-bad",
        displayName: "PDF Viewer Pro",
        appOwnerOrganizationId: "99999999-9999-9999-9999-999999999999",
        verifiedPublisher: {},
      },
    ],
    "/beta/auditLogs/signIns": [
      {
        id: "si-1",
        createdDateTime: "2026-11-28T08:00:00Z",
        userPrincipalName: "adele@contoso.com",
        authenticationProtocol: "deviceCode",
        status: { errorCode: 0 },
      },
      {
        id: "si-2",
        createdDateTime: "2026-11-28T08:05:00Z",
        userPrincipalName: "bob@contoso.com",
        authenticationProtocol: "none",
        status: { errorCode: 0 },
      },
    ],
    "/v1.0/identity/conditionalAccess/policies": [],
    ...over,
  };
}

async function setup(t) {
  const m = await withDb(t);
  const user = await m.User.create({ email: "a@example.com", passwordHash: "x" });
  const link = await m.TenantLink.create({ userId: user._id, tenantId: TENANT });
  return { m, user, link };
}

test("first run stores findings for all three checks and marks grants as baseline", async (t) => {
  const { m, link } = await setup(t);
  const graph = stubGraph(tenantRoutes());
  const now = new Date("2026-11-29T12:00:00Z");
  await runTenantChecks(link, { graph, now });

  const found = await m.TenantFinding.find({ userId: link.userId }).sort({ key: 1 }).lean();
  assert.deepEqual(
    found.map((f) => [f.key, f.kind, f.severity, f.baseline]),
    [
      ["ca:device_code", "ca_device_code", "high", true],
      ["grant:sp-bad", "risky_grant", "high", true],
      ["signin:si-1", "device_code_signin", "high", false],
    ]
  );
  const fresh = await m.TenantLink.findById(link._id).lean();
  assert.equal(fresh.status, "connected");
  assert.equal(fresh.lastCheckAt.toISOString(), now.toISOString());
  assert.equal(fresh.nextCheckAt.toISOString(), "2026-11-29T18:00:00.000Z");
  assert.deepEqual(
    ["grants", "signIns", "conditionalAccess"].map((k) => fresh.checks[k].status),
    ["ok", "ok", "ok"]
  );
  assert.equal(fresh.signInsCheckedAt.toISOString(), now.toISOString());
  const signInCall = graph.calls.find((c) => c.startsWith("/beta/auditLogs/signIns"));
  assert.match(
    signInCall,
    /createdDateTime ge 2026-11-22T12:00:00\.000Z/,
    "first run looks back 7 days"
  );
  assert.match(signInCall, /authenticationProtocol eq 'deviceCode'/);
  // Only findings are stored: no raw Graph objects.
  assert.equal(found.find((f) => f.key === "signin:si-1").detail.user, "adele@contoso.com");
  assert.equal(await m.TenantFinding.countDocuments({ key: "signin:si-2" }), 0);
});

test("later runs mark new grants, resolve vanished ones and reopen returning ones", async (t) => {
  const { m, link } = await setup(t);
  await runTenantChecks(link, {
    graph: stubGraph(tenantRoutes()),
    now: new Date("2026-11-29T00:00:00Z"),
  });

  const second = tenantRoutes({
    "/v1.0/oauth2PermissionGrants": [
      { clientId: "sp-new", consentType: "AllPrincipals", scope: "Mail.ReadWrite" },
    ],
    "/v1.0/servicePrincipals?": [
      { id: "sp-new", displayName: "Invoice Helper", verifiedPublisher: {} },
    ],
    "/v1.0/identity/conditionalAccess/policies": [
      {
        id: "p",
        displayName: "Block DCF",
        state: "enabled",
        conditions: {
          users: { includeUsers: ["All"] },
          applications: { includeApplications: ["All"] },
          authenticationFlows: { transferMethods: "deviceCodeFlow" },
        },
        grantControls: { builtInControls: ["block"] },
      },
    ],
  });
  const graph = stubGraph(second);
  await runTenantChecks(await m.TenantLink.findById(link._id), {
    graph,
    now: new Date("2026-11-29T06:00:00Z"),
  });

  const byKey = Object.fromEntries((await m.TenantFinding.find({}).lean()).map((f) => [f.key, f]));
  assert.equal(byKey["grant:sp-new"].baseline, false, "a grant first seen later is new");
  assert.ok(byKey["grant:sp-bad"].resolvedAt, "a grant that disappeared is resolved");
  assert.ok(byKey["ca:device_code"].resolvedAt, "the CA gap closed");
  assert.equal(byKey["signin:si-1"].resolvedAt, null, "sign-ins are events, never resolved");
  const call = graph.calls.find((c) => c.startsWith("/beta/auditLogs/signIns"));
  assert.match(
    call,
    /createdDateTime ge 2026-11-28T23:45:00\.000Z/,
    "reads from the last check, 15 minutes overlap"
  );

  // sp-bad comes back: reopened, keeps its first-seen date.
  await runTenantChecks(await m.TenantLink.findById(link._id), {
    graph: stubGraph(tenantRoutes()),
    now: new Date("2026-11-29T12:00:00Z"),
  });
  const back = await m.TenantFinding.findOne({ key: "grant:sp-bad" }).lean();
  assert.equal(back.resolvedAt, null);
  assert.equal(back.firstSeenAt.toISOString(), "2026-11-29T00:00:00.000Z");
});

test("a premium-licence 403 marks sign-ins needs_p1 and the other checks still run", async (t) => {
  const { m, link } = await setup(t);
  const lic = new GraphError("Neither tenant is B2C or tenant doesn't have premium license", {
    status: 403,
  });
  const caDenied = new GraphError("Insufficient privileges", {
    status: 403,
    code: "Authorization_RequestDenied",
  });
  await runTenantChecks(link, {
    graph: stubGraph(
      tenantRoutes({
        "/beta/auditLogs/signIns": () => {
          throw lic;
        },
        "/v1.0/identity/conditionalAccess/policies": () => {
          throw caDenied;
        },
      })
    ),
    now: new Date("2026-11-29T00:00:00Z"),
  });
  const fresh = await m.TenantLink.findById(link._id).lean();
  assert.equal(fresh.checks.signIns.status, "needs_p1");
  assert.equal(fresh.checks.conditionalAccess.status, "needs_p1");
  assert.equal(fresh.checks.grants.status, "ok");
  assert.equal(fresh.signInsCheckedAt, null, "the watermark does not move on failure");
  assert.equal(await m.TenantFinding.countDocuments({ kind: "risky_grant" }), 1);
  assert.equal(await m.TenantFinding.countDocuments({ kind: "ca_device_code" }), 0);
});

test("a failed check never resolves that check's open findings", async (t) => {
  const { m, link } = await setup(t);
  await runTenantChecks(link, {
    graph: stubGraph(tenantRoutes()),
    now: new Date("2026-11-29T00:00:00Z"),
  });
  await runTenantChecks(await m.TenantLink.findById(link._id), {
    graph: stubGraph(
      tenantRoutes({
        "/v1.0/oauth2PermissionGrants": () => {
          throw new GraphError("boom", { status: 503 });
        },
      })
    ),
    now: new Date("2026-11-29T06:00:00Z"),
  });
  const f = await m.TenantFinding.findOne({ key: "grant:sp-bad" }).lean();
  assert.equal(f.resolvedAt, null);
  const fresh = await m.TenantLink.findById(link._id).lean();
  assert.equal(fresh.checks.grants.status, "error");
  assert.match(fresh.checks.grants.message, /boom/);
});

test("server-side protocol filter refused (400) falls back to time filter and local filtering", async (t) => {
  const { m, link } = await setup(t);
  const graph = stubGraph(
    tenantRoutes({
      "/beta/auditLogs/signIns": (path) => {
        if (path.includes("authenticationProtocol")) {
          throw new GraphError("Invalid filter clause", { status: 400, code: "BadRequest" });
        }
        return [
          { id: "x1", authenticationProtocol: "deviceCode", status: { errorCode: 0 } },
          { id: "x2", authenticationProtocol: "oAuth2", status: { errorCode: 0 } },
        ];
      },
    })
  );
  await runTenantChecks(link, { graph, now: new Date("2026-11-29T00:00:00Z") });
  const calls = graph.calls.filter((c) => c.startsWith("/beta/auditLogs/signIns"));
  assert.equal(calls.length, 2);
  assert.doesNotMatch(calls[1], /authenticationProtocol/);
  assert.deepEqual(
    (await m.TenantFinding.find({ kind: "device_code_signin" }).lean()).map((f) => f.key),
    ["signin:x1"]
  );
});

test("missing consent stops the run and flags the link", async (t) => {
  const { m, link } = await setup(t);
  const graph = stubGraph(tenantRoutes(), {
    token: new GraphError("AADSTS700016: not found", { status: 400, code: "consent_missing" }),
  });
  await runTenantChecks(link, { graph, now: new Date("2026-11-29T00:00:00Z") });
  const fresh = await m.TenantLink.findById(link._id).lean();
  assert.equal(fresh.status, "consent_missing");
  assert.match(fresh.lastError, /AADSTS700016/);
  assert.equal(graph.calls.length, 0);
  assert.equal(fresh.nextCheckAt.toISOString(), "2026-11-29T06:00:00.000Z");
});

test("sign-in findings are capped per run and pruned after 90 days", async (t) => {
  const { m, link } = await setup(t);
  await m.TenantFinding.create({
    userId: link.userId,
    tenantId: TENANT,
    key: "signin:old",
    kind: "device_code_signin",
    severity: "high",
    title: "old",
    firstSeenAt: new Date("2026-08-01T00:00:00Z"),
  });
  const many = Array.from({ length: 250 }, (_, i) => ({
    id: `n${i}`,
    authenticationProtocol: "deviceCode",
    status: { errorCode: 0 },
  }));
  await runTenantChecks(link, {
    graph: stubGraph(tenantRoutes({ "/beta/auditLogs/signIns": many })),
    now: new Date("2026-11-29T00:00:00Z"),
  });
  assert.equal(await m.TenantFinding.countDocuments({ kind: "device_code_signin" }), 200);
  assert.equal(await m.TenantFinding.countDocuments({ key: "signin:old" }), 0);
  const fresh = await m.TenantLink.findById(link._id).lean();
  assert.match(fresh.checks.signIns.message, /200 of 250/);
});
