// Wiring for the Microsoft 365 tenant connector: app credentials, a Graph client per link with a
// sealed token cache, and test seams (_setDeps, _reset) in the style of lib/mailer.
const { sealData, unsealData } = require("iron-session");
const { env } = require("../../config");
const TenantLink = require("../../models/tenantLink");
const { createGraph } = require("./graph");

/** Application permissions the app registration requests; all read-only (spec, Learn table). */
const PERMISSIONS = [
  { name: "Directory.Read.All", why: "App grants and the apps behind them" },
  { name: "AuditLog.Read.All", why: "Sign-in logs, for device-code sign-ins" },
  { name: "Policy.Read.All", why: "Conditional Access policies" },
];

/** @type {{ credentials?: { clientId: string, clientSecret: string }|null, graphFactory?: ((link: any) => any)|null }} */
let deps = {};

/** @returns {{ clientId: string, clientSecret: string }|null} */
function credentials() {
  if (deps.credentials !== undefined) return deps.credentials;
  return env.M365_CLIENT_ID && env.M365_CLIENT_SECRET
    ? { clientId: env.M365_CLIENT_ID, clientSecret: env.M365_CLIENT_SECRET }
    : null;
}

const isConfigured = () => Boolean(credentials());

/** The access token lives sealed on the link row, so Disconnect (deleteOne) removes it. */
function tokenCache(link) {
  return {
    async get() {
      const row = await TenantLink.findById(link._id, { token: 1 }).lean();
      const sealed = row && row.token && row.token.sealed;
      if (!sealed) return null;
      try {
        return /** @type {{ token: string, expiresAt: number }} */ (
          await unsealData(sealed, { password: env.SESSION_PASSWORD })
        );
      } catch {
        return null;
      }
    },
    /** @param {{ token: string, expiresAt: number }} t */
    async set(t) {
      const ttl = Math.max(60, Math.ceil((t.expiresAt - Date.now()) / 1000));
      const sealed = await sealData(t, { password: env.SESSION_PASSWORD, ttl });
      await TenantLink.updateOne(
        { _id: link._id },
        { $set: { token: { sealed, expiresAt: t.expiresAt } } }
      );
    },
  };
}

function graphFor(link) {
  if (deps.graphFactory) return deps.graphFactory(link);
  const c = credentials();
  if (!c) throw new Error("M365 connector is not configured");
  return createGraph({
    tenantId: link.tenantId,
    clientId: c.clientId,
    clientSecret: c.clientSecret,
    cache: tokenCache(link),
  });
}

/** @param {typeof deps} d */
function _setDeps(d) {
  deps = { ...deps, ...d };
}
function _reset() {
  deps = {};
}

module.exports = { PERMISSIONS, credentials, isConfigured, tokenCache, graphFor, _setDeps, _reset };
