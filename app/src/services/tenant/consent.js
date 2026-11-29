// Admin consent for Threat Watcher's multi-tenant app (Microsoft identity platform v2.0
// /adminconsent). The callback only says which tenant; proof is a token for it (run.js).
const crypto = require("node:crypto");
const { GUID, LOGIN, GRAPH } = require("./graph");

const STATE_TTL_MS = 15 * 60 * 1000;

/** @param {{ clientId: string, redirectUri: string, state: string }} o */
function consentUrl({ clientId, redirectUri, state }) {
  const u = new URL(`${LOGIN}/organizations/v2.0/adminconsent`);
  u.searchParams.set("client_id", clientId);
  u.searchParams.set("scope", `${GRAPH}/.default`);
  u.searchParams.set("redirect_uri", redirectUri);
  u.searchParams.set("state", state);
  return u.toString();
}

/** @param {number} [now] @returns {{ v: string, at: number }} */
function newState(now = Date.now()) {
  return { v: crypto.randomBytes(32).toString("hex"), at: now };
}

/** @param {{ v: string, at: number }|null|undefined} stored @param {unknown} given @param {number} [now] */
function stateMatches(stored, given, now = Date.now()) {
  if (!stored || typeof stored.v !== "string" || typeof given !== "string") return false;
  if (now - stored.at > STATE_TTL_MS) return false;
  const a = Buffer.from(stored.v);
  const b = Buffer.from(given);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/** @param {unknown} v @param {number} max */
function plain(v, max) {
  return String(v || "")
    .replace(/[<>]/g, "")
    .slice(0, max);
}

/**
 * Microsoft notes error callbacks also carry admin_consent=True, so `error` is checked first.
 * @param {Record<string, any>} q
 * @returns {{ ok: true, tenantId: string } | { ok: false, reason: string, message: string }}
 */
function parseCallback(q) {
  if (q.error) {
    return { ok: false, reason: plain(q.error, 64), message: plain(q.error_description, 300) };
  }
  if (q.admin_consent !== "True") {
    return { ok: false, reason: "no_consent", message: "Microsoft did not report admin consent." };
  }
  if (!GUID.test(String(q.tenant || ""))) {
    return { ok: false, reason: "bad_tenant", message: "Microsoft returned no tenant ID." };
  }
  return { ok: true, tenantId: String(q.tenant).toLowerCase() };
}

module.exports = { consentUrl, newState, stateMatches, parseCallback, STATE_TTL_MS };
