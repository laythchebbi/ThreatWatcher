// The three tenant checks as pure functions over Graph-shaped objects (spec: M365 tenant connector).
// They return findings; run.js stores them. Nothing here talks to the network.

/** Microsoft first-party apps are owned by this tenant (Microsoft Learn, verify-first-party-apps). */
const MICROSOFT_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a";
const GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000";
const SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"];

/** Permissions that hand over the tenant, every mailbox or app management. */
const CRITICAL = new Set([
  "Directory.ReadWrite.All",
  "Directory.AccessAsUser.All",
  "RoleManagement.ReadWrite.Directory",
  "AppRoleAssignment.ReadWrite.All",
  "Application.ReadWrite.All",
  "full_access_as_user",
  "full_access_as_app",
]);

/** Mail, files, chat and directory data a phishing app is after. Any *.ReadWrite.All also counts. */
const HIGH = new Set([
  "Mail.Read",
  "Mail.ReadWrite",
  "Mail.Send",
  "Mail.Read.Shared",
  "Mail.ReadWrite.Shared",
  "Mail.Send.Shared",
  "MailboxSettings.ReadWrite",
  "Files.Read.All",
  "Sites.Read.All",
  "Sites.FullControl.All",
  "Sites.Manage.All",
  "Notes.Read.All",
  "Chat.Read",
  "Chat.ReadWrite",
  "Chat.Read.All",
  "ChannelMessage.Read.All",
  "Contacts.ReadWrite",
  "Calendars.ReadWrite",
  "EWS.AccessAsUser.All",
  "IMAP.AccessAsUser.All",
  "POP.AccessAsUser.All",
  "SMTP.Send",
]);

/** @param {string} name @returns {"critical"|"high"|null} */
function scopeLevel(name) {
  if (CRITICAL.has(name)) return "critical";
  if (HIGH.has(name) || /\.ReadWrite\.All$/.test(name)) return "high";
  return null;
}

/** @param {string[]} levels */
function worst(levels) {
  return levels.reduce(
    (a, b) => (SEVERITY_ORDER.indexOf(b) > SEVERITY_ORDER.indexOf(a) ? b : a),
    "info"
  );
}

/**
 * @typedef {{ id: string, appId?: string, displayName?: string, appOwnerOrganizationId?: string|null,
 *   publisherName?: string|null, verifiedPublisher?: { verifiedPublisherId?: string|null, displayName?: string|null } }} Principal
 * @typedef {{ key: string, kind: string, severity: string, title: string, detail: Record<string, any> }} Finding
 */

/**
 * Risky OAuth grants, one finding per client app.
 * @param {{ tenantId: string, ownAppId?: string, delegated: any[], appRoles: any[],
 *   graphRoles: Map<string, string>, principals: Map<string, Principal> }} input
 * @returns {Finding[]}
 */
function assessGrants({ tenantId, ownAppId, delegated, appRoles, graphRoles, principals }) {
  /** @type {Map<string, { delegated: Set<string>, application: Set<string>, userConsents: number, adminConsent: boolean, grantedAt: string|null }>} */
  const byApp = new Map();
  const entry = (id) => {
    if (!byApp.has(id)) {
      byApp.set(id, {
        delegated: new Set(),
        application: new Set(),
        userConsents: 0,
        adminConsent: false,
        grantedAt: null,
      });
    }
    return /** @type {any} */ (byApp.get(id));
  };
  for (const g of delegated) {
    if (!g || !g.clientId) continue;
    const e = entry(g.clientId);
    for (const s of String(g.scope || "").split(/\s+/)) if (s) e.delegated.add(s);
    if (g.consentType === "AllPrincipals") e.adminConsent = true;
    else e.userConsents += 1;
  }
  for (const a of appRoles) {
    if (!a || a.principalType !== "ServicePrincipal" || !a.principalId) continue;
    const e = entry(a.principalId);
    e.application.add(graphRoles.get(a.appRoleId) || `unknown role ${a.appRoleId}`);
    if (a.createdDateTime && (!e.grantedAt || a.createdDateTime < e.grantedAt)) {
      e.grantedAt = a.createdDateTime;
    }
  }

  /** @type {Finding[]} */
  const findings = [];
  for (const [spId, e] of byApp) {
    const sp = principals.get(spId) || { id: spId };
    if (sp.appOwnerOrganizationId === MICROSOFT_TENANT) continue;
    if (ownAppId && sp.appId === ownAppId) continue;
    const inHouse = Boolean(tenantId && sp.appOwnerOrganizationId === tenantId);
    const verified = Boolean(sp.verifiedPublisher && sp.verifiedPublisher.verifiedPublisherId);
    const all = [...e.delegated, ...e.application];
    const risky = all.filter((s) => scopeLevel(s));
    const top = worst(risky.map((s) => /** @type {string} */ (scopeLevel(s))));

    let severity = null;
    if (inHouse) severity = top === "critical" ? "medium" : null;
    else if (top === "critical") severity = verified ? "high" : "critical";
    else if (top === "high") severity = verified ? "medium" : "high";
    else if (!verified && all.length) severity = "low";
    if (!severity) continue;

    const name = sp.displayName || `Unknown app ${spId}`;
    findings.push({
      key: `grant:${spId}`,
      kind: "risky_grant",
      severity,
      title: risky.length
        ? `${name} holds ${risky.length} high-privilege permission${risky.length === 1 ? "" : "s"}`
        : `${name} is from an unverified publisher`,
      detail: {
        servicePrincipalId: spId,
        appId: sp.appId || null,
        displayName: name,
        publisher:
          (sp.verifiedPublisher && sp.verifiedPublisher.displayName) || sp.publisherName || null,
        verified,
        owner: inHouse ? "in_house" : "external",
        riskyPermissions: risky.sort(),
        delegatedScopes: [...e.delegated].sort(),
        applicationPermissions: [...e.application].sort(),
        adminConsent: e.adminConsent,
        userConsents: e.userConsents,
        grantedAt: e.grantedAt,
      },
    });
  }
  return findings;
}

/**
 * Device-code sign-ins (beta `authenticationProtocol`). Filters locally even when Graph filtered,
 * so a server that ignores the clause cannot add false hits.
 * @param {any[]} signIns
 * @returns {Finding[]}
 */
function assessSignIns(signIns) {
  return signIns
    .filter((s) => s && s.id && s.authenticationProtocol === "deviceCode")
    .map((s) => {
      const errorCode = s.status && typeof s.status.errorCode === "number" ? s.status.errorCode : 0;
      const ok = errorCode === 0;
      const user = s.userPrincipalName || s.userDisplayName || "unknown user";
      return {
        key: `signin:${s.id}`,
        kind: "device_code_signin",
        severity: ok ? "high" : "low",
        title: `${ok ? "Device-code sign-in" : "Failed device-code sign-in"} by ${user}`,
        detail: {
          signInId: s.id,
          at: s.createdDateTime || null,
          user,
          app: s.appDisplayName || null,
          resource: s.resourceDisplayName || null,
          ip: s.ipAddress || null,
          country: (s.location && s.location.countryOrRegion) || null,
          errorCode,
          conditionalAccessStatus: s.conditionalAccessStatus || null,
        },
      };
    });
}

/** @param {any} p */
function blocksDeviceCode(p) {
  const flows = p && p.conditions && p.conditions.authenticationFlows;
  const methods = String((flows && flows.transferMethods) || "")
    .split(",")
    .map((s) => s.trim());
  const controls = (p.grantControls && p.grantControls.builtInControls) || [];
  return methods.includes("deviceCodeFlow") && controls.includes("block");
}

/** @param {any} p */
function coversEveryone(p) {
  const users = (p.conditions && p.conditions.users) || {};
  const apps = (p.conditions && p.conditions.applications) || {};
  return (
    (users.includeUsers || []).includes("All") && (apps.includeApplications || []).includes("All")
  );
}

/**
 * Is there an enabled Conditional Access policy that blocks the device code flow for everyone?
 * @param {any[]} policies
 * @returns {Finding[]}
 */
function assessConditionalAccess(policies) {
  const blocking = policies.filter(blocksDeviceCode);
  const enabled = blocking.filter((p) => p.state === "enabled");
  if (enabled.some(coversEveryone)) return [];
  const names = blocking.map((p) => p.displayName || p.id);
  let state = "missing";
  let severity = "high";
  let title = "No Conditional Access policy blocks the device code flow";
  if (enabled.length) {
    state = "partial";
    severity = "medium";
    title = "The device code block covers only some users or resources";
  } else if (blocking.some((p) => p.state === "enabledForReportingButNotEnforced")) {
    state = "report_only";
    severity = "medium";
    title = "The device code block is in report-only mode";
  }
  return [
    {
      key: "ca:device_code",
      kind: "ca_device_code",
      severity,
      title,
      detail: { state, policies: names, policyCount: policies.length },
    },
  ];
}

module.exports = {
  MICROSOFT_TENANT,
  GRAPH_APP_ID,
  SEVERITY_ORDER,
  scopeLevel,
  assessGrants,
  assessSignIns,
  assessConditionalAccess,
};
