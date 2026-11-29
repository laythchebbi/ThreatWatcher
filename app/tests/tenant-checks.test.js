require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  MICROSOFT_TENANT,
  scopeLevel,
  assessGrants,
  assessSignIns,
  assessConditionalAccess,
} = require("../src/services/tenant/checks");

const TENANT = "84841066-274d-4ec0-a5c1-276be684bdd3";
const MAIL_SEND = "b633e1c5-b582-4048-a93e-9f11b44c7e96";
const ROLE_RW = "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8";

/** Shaped on the Learn examples for servicePrincipal. */
function sp(id, over = {}) {
  return [
    id,
    {
      id,
      appId: `app-${id}`,
      displayName: `App ${id}`,
      appOwnerOrganizationId: "11111111-2222-3333-4444-555555555555",
      publisherName: "Some Corp",
      verifiedPublisher: { verifiedPublisherId: null, displayName: null },
      ...over,
    },
  ];
}

const graphRoles = new Map([
  [MAIL_SEND, "Mail.Send"],
  [ROLE_RW, "RoleManagement.ReadWrite.Directory"],
]);

test("scope levels: critical list, high list and any .ReadWrite.All", () => {
  assert.equal(scopeLevel("RoleManagement.ReadWrite.Directory"), "critical");
  assert.equal(scopeLevel("full_access_as_user"), "critical");
  assert.equal(scopeLevel("Mail.Read"), "high");
  assert.equal(scopeLevel("Group.ReadWrite.All"), "high");
  assert.equal(scopeLevel("User.Read"), null);
  assert.equal(scopeLevel("openid"), null);
});

test("an unverified external app with mail scopes is high, grouped across grants", () => {
  const out = assessGrants({
    tenantId: TENANT,
    delegated: [
      {
        clientId: "sp1",
        consentType: "Principal",
        principalId: "u1",
        scope: "User.Read Mail.Read",
      },
      {
        clientId: "sp1",
        consentType: "Principal",
        principalId: "u2",
        scope: "offline_access Mail.Send",
      },
    ],
    appRoles: [],
    graphRoles,
    principals: new Map([sp("sp1")]),
  });
  assert.equal(out.length, 1);
  const f = out[0];
  assert.equal(f.key, "grant:sp1");
  assert.equal(f.kind, "risky_grant");
  assert.equal(f.severity, "high");
  assert.deepEqual(f.detail.riskyPermissions, ["Mail.Read", "Mail.Send"]);
  assert.equal(f.detail.userConsents, 2);
  assert.equal(f.detail.adminConsent, false);
  assert.equal(f.detail.verified, false);
  assert.match(f.title, /App sp1 holds 2 high-privilege permissions/);
});

test("application permissions resolve through Graph's appRoles and keep the earliest date", () => {
  const out = assessGrants({
    tenantId: TENANT,
    delegated: [],
    appRoles: [
      {
        principalId: "sp2",
        principalType: "ServicePrincipal",
        appRoleId: MAIL_SEND,
        createdDateTime: "2026-11-20T10:00:00Z",
      },
      {
        principalId: "sp2",
        principalType: "ServicePrincipal",
        appRoleId: ROLE_RW,
        createdDateTime: "2026-11-01T10:00:00Z",
      },
      { principalId: "u9", principalType: "User", appRoleId: MAIL_SEND },
    ],
    graphRoles,
    principals: new Map([sp("sp2")]),
  });
  assert.equal(out.length, 1);
  assert.equal(out[0].severity, "critical");
  assert.deepEqual(out[0].detail.applicationPermissions, [
    "Mail.Send",
    "RoleManagement.ReadWrite.Directory",
  ]);
  assert.equal(out[0].detail.grantedAt, "2026-11-01T10:00:00Z");
});

test("a verified publisher lowers severity one step", () => {
  const out = assessGrants({
    tenantId: TENANT,
    delegated: [{ clientId: "sp3", consentType: "AllPrincipals", scope: "Files.ReadWrite.All" }],
    appRoles: [],
    graphRoles,
    principals: new Map([
      sp("sp3", { verifiedPublisher: { verifiedPublisherId: "123", displayName: "Contoso Ltd" } }),
    ]),
  });
  assert.equal(out[0].severity, "medium");
  assert.equal(out[0].detail.publisher, "Contoso Ltd");
  assert.equal(out[0].detail.adminConsent, true);
});

test("Microsoft, our own app and harmless in-house apps are skipped", () => {
  const out = assessGrants({
    tenantId: TENANT,
    ownAppId: "app-own",
    delegated: [
      { clientId: "ms", consentType: "AllPrincipals", scope: "Mail.ReadWrite" },
      { clientId: "own", consentType: "AllPrincipals", scope: "Directory.ReadWrite.All" },
      { clientId: "lob", consentType: "AllPrincipals", scope: "Mail.Read" },
      { clientId: "lob2", consentType: "AllPrincipals", scope: "Directory.ReadWrite.All" },
    ],
    appRoles: [],
    graphRoles,
    principals: new Map([
      sp("ms", { appOwnerOrganizationId: MICROSOFT_TENANT }),
      sp("own", { appId: "app-own" }),
      sp("lob", { appOwnerOrganizationId: TENANT }),
      sp("lob2", { appOwnerOrganizationId: TENANT }),
    ]),
  });
  assert.deepEqual(
    out.map((f) => [f.key, f.severity, f.detail.owner]),
    [["grant:lob2", "medium", "in_house"]]
  );
});

test("an unverified external app with only basic scopes is low; a verified one is not flagged", () => {
  const out = assessGrants({
    tenantId: TENANT,
    delegated: [
      { clientId: "a", consentType: "Principal", scope: "openid profile User.Read" },
      { clientId: "b", consentType: "Principal", scope: "openid profile User.Read" },
    ],
    appRoles: [],
    graphRoles,
    principals: new Map([
      sp("a"),
      sp("b", { verifiedPublisher: { verifiedPublisherId: "9", displayName: "Fabrikam" } }),
    ]),
  });
  assert.deepEqual(
    out.map((f) => [f.key, f.severity]),
    [["grant:a", "low"]]
  );
  assert.match(out[0].title, /unverified publisher/);
});

test("an app missing from the principal list is treated as unknown and unverified", () => {
  const out = assessGrants({
    tenantId: TENANT,
    delegated: [{ clientId: "ghost", consentType: "Principal", scope: "Mail.Read" }],
    appRoles: [],
    graphRoles,
    principals: new Map(),
  });
  assert.equal(out[0].severity, "high");
  assert.equal(out[0].detail.displayName, "Unknown app ghost");
});

test("only deviceCode sign-ins become findings; success is high, failure low", () => {
  const out = assessSignIns([
    {
      id: "s1",
      createdDateTime: "2026-11-28T09:00:00Z",
      userPrincipalName: "adele@contoso.com",
      appDisplayName: "Microsoft Office",
      resourceDisplayName: "Microsoft Graph",
      ipAddress: "203.0.113.7",
      location: { countryOrRegion: "NL" },
      authenticationProtocol: "deviceCode",
      conditionalAccessStatus: "notApplied",
      status: { errorCode: 0 },
    },
    {
      id: "s2",
      authenticationProtocol: "deviceCode",
      userPrincipalName: "bob@contoso.com",
      status: { errorCode: 50126 },
    },
    { id: "s3", authenticationProtocol: "none", status: { errorCode: 0 } },
    { id: "s4", status: { errorCode: 0 } },
  ]);
  assert.deepEqual(
    out.map((f) => [f.key, f.severity]),
    [
      ["signin:s1", "high"],
      ["signin:s2", "low"],
    ]
  );
  assert.deepEqual(out[0].detail, {
    signInId: "s1",
    at: "2026-11-28T09:00:00Z",
    user: "adele@contoso.com",
    app: "Microsoft Office",
    resource: "Microsoft Graph",
    ip: "203.0.113.7",
    country: "NL",
    errorCode: 0,
    conditionalAccessStatus: "notApplied",
  });
  assert.match(out[1].title, /^Failed device-code sign-in by bob@contoso.com$/);
});

/** Shaped on the Learn conditionalAccessPolicy example. */
function policy(over = {}) {
  return {
    id: "p1",
    displayName: "Block device code flow",
    state: "enabled",
    conditions: {
      users: { includeUsers: ["All"], excludeGroups: ["breakglass"] },
      applications: { includeApplications: ["All"] },
      authenticationFlows: { transferMethods: "deviceCodeFlow" },
    },
    grantControls: { operator: "OR", builtInControls: ["block"] },
    ...over,
  };
}

test("an enabled all-users all-resources block means no CA finding", () => {
  assert.deepEqual(assessConditionalAccess([policy()]), []);
  const multi = policy({
    conditions: {
      ...policy().conditions,
      authenticationFlows: { transferMethods: "authenticationTransfer,deviceCodeFlow" },
    },
  });
  assert.deepEqual(assessConditionalAccess([multi]), []);
});

test("no block policy is high; MFA-only device-code policy does not count", () => {
  const mfa = policy({ grantControls: { operator: "OR", builtInControls: ["mfa"] } });
  const out = assessConditionalAccess([mfa]);
  assert.equal(out.length, 1);
  assert.equal(out[0].key, "ca:device_code");
  assert.equal(out[0].severity, "high");
  assert.equal(out[0].detail.state, "missing");
  assert.equal(assessConditionalAccess([])[0].detail.state, "missing");
});

test("report-only and narrower blocks are medium", () => {
  const ro = assessConditionalAccess([policy({ state: "enabledForReportingButNotEnforced" })]);
  assert.equal(ro[0].detail.state, "report_only");
  assert.equal(ro[0].severity, "medium");
  const narrow = policy({
    conditions: { ...policy().conditions, users: { includeGroups: ["g1"], includeUsers: [] } },
  });
  const p = assessConditionalAccess([narrow]);
  assert.equal(p[0].detail.state, "partial");
  assert.deepEqual(p[0].detail.policies, ["Block device code flow"]);
  const off = assessConditionalAccess([policy({ state: "disabled" })]);
  assert.equal(off[0].detail.state, "missing");
});
