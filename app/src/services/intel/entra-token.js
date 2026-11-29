/**
 * Microsoft Entra client-credentials tokens for the two Sentinel outputs.
 * Scopes from Microsoft Learn (2026-11-29): Logs Ingestion accepts the
 * https://monitor.azure.com audience; the STIX upload API accepts the
 * https://management.azure.com audience. Public cloud only.
 */

const SCOPES = Object.freeze({
  monitor: "https://monitor.azure.com/.default",
  sentinel: "https://management.azure.com/.default",
});
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EARLY_MS = 5 * 60 * 1000;
const TIMEOUT_MS = 15_000;

/** HTTP failure from a Microsoft endpoint; `status` 0 means no response. */
class IntelHttpError extends Error {
  /** @param {string} message @param {number} status @param {number} [retryAfter] */
  constructor(message, status, retryAfter) {
    super(message);
    this.name = "IntelHttpError";
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

/** @type {Map<string, { token: string, expiresAt: number }>} */
const cache = new Map();

/**
 * @param {{ tenantId: string, clientId: string, clientSecret: string, scope: string }} creds
 * @param {{ fetch?: typeof fetch, now?: () => number }} [deps]
 * @returns {Promise<string>} bearer token
 */
async function getToken(creds, { fetch: doFetch = fetch, now = Date.now } = {}) {
  const { tenantId, clientId, clientSecret, scope } = creds;
  if (!GUID.test(tenantId || "")) throw new IntelHttpError("tenant id must be a GUID", 0);
  if (!GUID.test(clientId || "")) throw new IntelHttpError("client id must be a GUID", 0);
  if (!clientSecret) throw new IntelHttpError("client secret is missing", 0);
  const key = `${tenantId}|${clientId}|${scope}`;
  const hit = cache.get(key);
  if (hit && hit.expiresAt - EARLY_MS > now()) return hit.token;

  const body = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: clientId,
    client_secret: clientSecret,
    scope,
  }).toString();
  let res;
  try {
    res = await doFetch(`https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body,
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (err) {
    throw new IntelHttpError(`token request failed: ${err.name}`, 0);
  }
  /** @type {any} */
  let json = {};
  try {
    json = await res.json();
  } catch {
    // An empty or non-JSON body is reported by status below.
  }
  if (!res.ok || typeof json.access_token !== "string") {
    // error and the first line of error_description only; never echo the request.
    const why = [json.error, String(json.error_description || "").split(/[\r\n]/)[0]]
      .filter(Boolean)
      .join(": ")
      .slice(0, 200);
    throw new IntelHttpError(`token request refused (${res.status}) ${why}`.trim(), res.status);
  }
  const ttl = Number(json.expires_in) > 0 ? Number(json.expires_in) * 1000 : 3600_000;
  cache.set(key, { token: json.access_token, expiresAt: now() + ttl });
  return json.access_token;
}

function _reset() {
  cache.clear();
}

module.exports = { SCOPES, GUID, IntelHttpError, getToken, _reset, TIMEOUT_MS };
