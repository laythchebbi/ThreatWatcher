// One pass of the three tenant checks for one TenantLink: read Graph, assess, store findings.
const { env } = require("../../config");
const TenantLink = require("../../models/tenantLink");
const TenantFinding = require("../../models/tenantFinding");
const { isLicenceError } = require("./graph");
const { GRAPH_APP_ID, assessGrants, assessSignIns, assessConditionalAccess } = require("./checks");

const HOUR = 60 * 60 * 1000;
const CHECK_EVERY_MS = 6 * HOUR;
const FIRST_LOOKBACK_MS = 7 * 24 * HOUR; // Free keeps 7 days of sign-ins, P1/P2 30 days.
const OVERLAP_MS = 15 * 60 * 1000; // sign-in logs arrive a few minutes late; keys dedupe the overlap
const KEEP_SIGNINS_MS = 90 * 24 * HOUR;
const MAX_NEW_SIGNINS = 200;
const SP_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * @param {any} err @param {"grants"|"signIns"|"conditionalAccess"} check
 * @returns {{ status: string, message: string }}
 */
function failure(err, check) {
  if (isLicenceError(err)) {
    return { status: "needs_p1", message: "Needs Microsoft Entra ID P1 or P2." };
  }
  if (err && err.status === 403) {
    if (check === "conditionalAccess") {
      return {
        status: "needs_p1",
        message: "Needs Entra ID P1 (Conditional Access) and Policy.Read.All.",
      };
    }
    return {
      status: "forbidden",
      message:
        check === "signIns"
          ? "Needs Entra ID P1 and AuditLog.Read.All."
          : "Needs Directory.Read.All.",
    };
  }
  return { status: "error", message: String((err && err.message) || err).slice(0, 200) };
}

/** Upsert findings of one kind and resolve the open ones that did not come back. */
async function sync(link, kind, findings, now, baseline) {
  for (const f of findings) {
    await TenantFinding.updateOne(
      { userId: link.userId, key: f.key },
      {
        $set: {
          tenantId: link.tenantId,
          kind,
          severity: f.severity,
          title: f.title,
          detail: f.detail,
          lastSeenAt: now,
          resolvedAt: null,
        },
        $setOnInsert: { firstSeenAt: now, baseline },
      },
      { upsert: true }
    );
  }
  await TenantFinding.updateMany(
    { userId: link.userId, kind, resolvedAt: null, key: { $nin: findings.map((f) => f.key) } },
    { $set: { resolvedAt: now } }
  );
}

async function checkGrants(graph, link) {
  const delegated = await graph.list("/v1.0/oauth2PermissionGrants");
  const graphSp = await graph.get(
    `/v1.0/servicePrincipals(appId='${GRAPH_APP_ID}')?$select=id,appRoles`
  );
  if (!graphSp || !SP_ID.test(String(graphSp.id)))
    throw new Error("Graph service principal not found");
  const appRoles = await graph.list(
    `/v1.0/servicePrincipals/${graphSp.id}/appRoleAssignedTo?$top=999`
  );
  const principals = await graph.list(
    "/v1.0/servicePrincipals?$select=id,appId,displayName,appOwnerOrganizationId,publisherName,verifiedPublisher&$top=999"
  );
  return assessGrants({
    tenantId: link.tenantId,
    ownAppId: env.M365_CLIENT_ID,
    delegated,
    appRoles,
    graphRoles: new Map((graphSp.appRoles || []).map((r) => [r.id, r.value])),
    principals: new Map(principals.map((p) => [p.id, p])),
  });
}

/** `authenticationProtocol` is beta-only and not documented as filterable: try, then fall back. */
async function readSignIns(graph, since) {
  const base = "/beta/auditLogs/signIns?$top=1000&$filter=";
  const time = `createdDateTime ge ${since.toISOString()}`;
  try {
    return await graph.list(`${base}${time} and authenticationProtocol eq 'deviceCode'`, {
      maxPages: 20,
    });
  } catch (err) {
    if (!err || err.status !== 400) throw err;
    return graph.list(`${base}${time}`, { maxPages: 10 });
  }
}

async function storeSignIns(link, findings, now) {
  const keys = findings.map((f) => f.key);
  const existing = new Set(
    (await TenantFinding.find({ userId: link.userId, key: { $in: keys } }, { key: 1 }).lean()).map(
      (f) => f.key
    )
  );
  const fresh = findings.filter((f) => !existing.has(f.key));
  const kept = fresh.slice(0, MAX_NEW_SIGNINS);
  if (kept.length) {
    await TenantFinding.insertMany(
      kept.map((f) => ({
        ...f,
        userId: link.userId,
        tenantId: link.tenantId,
        firstSeenAt: now,
        lastSeenAt: now,
      })),
      { ordered: false }
    );
  }
  await TenantFinding.deleteMany({
    userId: link.userId,
    kind: "device_code_signin",
    firstSeenAt: { $lt: new Date(now.getTime() - KEEP_SIGNINS_MS) },
  });
  return fresh.length > kept.length
    ? `Stored ${kept.length} of ${fresh.length} new device-code sign-ins.`
    : `${kept.length} new device-code sign-in${kept.length === 1 ? "" : "s"}.`;
}

/**
 * @param {any} link a TenantLink document
 * @param {{ graph: { token: () => Promise<string>, get: (p: string) => Promise<any>, list: (p: string, o?: any) => Promise<any[]> }, now?: Date }} deps
 */
async function runTenantChecks(link, { graph, now = new Date() }) {
  const next = new Date(now.getTime() + CHECK_EVERY_MS);
  try {
    await graph.token();
  } catch (err) {
    const gone = err && err.code === "consent_missing";
    await TenantLink.updateOne(
      { _id: link._id },
      {
        $set: {
          ...(gone ? { status: "consent_missing" } : {}),
          lastError: String((err && err.message) || err).slice(0, 300),
          nextCheckAt: next,
        },
      }
    );
    return;
  }

  const firstRun = !link.lastCheckAt;
  /** @type {Record<string, any>} */
  const set = { status: "connected", lastError: "", lastCheckAt: now, nextCheckAt: next };

  try {
    const grants = await checkGrants(graph, link);
    await sync(link, "risky_grant", grants, now, firstRun);
    set["checks.grants"] = {
      status: "ok",
      at: now,
      message: `${grants.length} flagged app${grants.length === 1 ? "" : "s"}.`,
    };
  } catch (err) {
    set["checks.grants"] = { ...failure(err, "grants"), at: now };
  }

  try {
    const since = link.signInsCheckedAt
      ? new Date(link.signInsCheckedAt.getTime() - OVERLAP_MS)
      : new Date(now.getTime() - FIRST_LOOKBACK_MS);
    const found = assessSignIns(await readSignIns(graph, since));
    const message = await storeSignIns(link, found, now);
    set["checks.signIns"] = { status: "ok", at: now, message };
    set.signInsCheckedAt = now;
  } catch (err) {
    set["checks.signIns"] = { ...failure(err, "signIns"), at: now };
  }

  try {
    const policies = await graph.list("/v1.0/identity/conditionalAccess/policies");
    const gap = assessConditionalAccess(policies);
    await sync(link, "ca_device_code", gap, now, firstRun);
    set["checks.conditionalAccess"] = {
      status: "ok",
      at: now,
      message: gap.length
        ? gap[0].title + "."
        : "An enabled policy blocks the device code flow for everyone.",
    };
  } catch (err) {
    set["checks.conditionalAccess"] = { ...failure(err, "conditionalAccess"), at: now };
  }

  await TenantLink.updateOne({ _id: link._id }, { $set: set });
}

module.exports = { runTenantChecks, CHECK_EVERY_MS };
