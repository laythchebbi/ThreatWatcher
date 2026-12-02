// Microsoft Graph over plain REST: client-credentials token for one customer tenant, GET with
// @odata.nextLink paging. Read-only by construction: there is no method that sends a body to Graph.

const LOGIN = "https://login.microsoftonline.com";
const GRAPH = "https://graph.microsoft.com";
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REFRESH_MARGIN_MS = 5 * 60 * 1000;
const TIMEOUT_MS = 20_000;
// AADSTS codes that mean the app has no service principal (or consent) in that tenant any more:
// 700016 app not found in the directory, 7000229 missing service principal, 90002 tenant not found.
const GONE = /AADSTS(700016|7000229|90002)\b/;

class GraphError extends Error {
  /** @param {string} message @param {{ status?: number, code?: string, retryAfter?: number|null }} [o] */
  constructor(message, { status = 0, code = "graph_error", retryAfter = null } = {}) {
    super(message);
    this.name = "GraphError";
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

/** A 403 that names the premium licence (Microsoft Learn: sign-in logs need Entra ID P1 or P2). */
function isLicenceError(err) {
  return Boolean(err && err.status === 403 && /premium licen[cs]e/i.test(err.message || ""));
}

/** @param {Response} res */
async function readJson(res) {
  try {
    return await res.json();
  } catch {
    return {};
  }
}

/**
 * @param {{ tenantId: string, clientId: string, clientSecret: string,
 *   fetch?: typeof globalThis.fetch,
 *   cache: { get: () => Promise<{ token: string, expiresAt: number }|null>, set: (t: { token: string, expiresAt: number }) => Promise<any> },
 *   now?: () => number }} opts
 */
function createGraph({
  tenantId,
  clientId,
  clientSecret,
  fetch = globalThis.fetch,
  cache,
  now = Date.now,
}) {
  if (!GUID.test(String(tenantId))) throw new Error("tenant id must be a GUID");

  async function token() {
    const cached = await cache.get();
    if (cached && cached.token && cached.expiresAt - REFRESH_MARGIN_MS > now()) return cached.token;
    const res = await fetch(`${LOGIN}/${tenantId}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        scope: `${GRAPH}/.default`,
        grant_type: "client_credentials",
      }).toString(),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    const body = /** @type {any} */ (await readJson(res));
    if (!res.ok || !body.access_token) {
      const desc = String(body.error_description || body.error || `HTTP ${res.status}`).slice(
        0,
        300
      );
      throw new GraphError(desc, {
        status: res.status,
        code: GONE.test(desc) ? "consent_missing" : "token_failed",
      });
    }
    const fresh = {
      token: body.access_token,
      expiresAt: now() + Number(body.expires_in || 0) * 1000,
    };
    await cache.set(fresh);
    return fresh.token;
  }

  /** @param {string} url @param {Record<string, string>} [headers] */
  async function request(url, headers = {}) {
    const res = await fetch(url, {
      headers: { accept: "application/json", ...headers, authorization: `Bearer ${await token()}` },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    const body = /** @type {any} */ (await readJson(res));
    if (!res.ok) {
      const e = body.error || {};
      const ra = Number(res.headers.get("retry-after"));
      throw new GraphError(String(e.message || `HTTP ${res.status}`).slice(0, 300), {
        status: res.status,
        code: String(e.code || "graph_error").slice(0, 80),
        retryAfter: Number.isFinite(ra) && ra > 0 ? ra : null,
      });
    }
    return body;
  }

  /** @param {string} path */
  function graphUrl(path) {
    if (!/^\/(v1\.0|beta)\//.test(path)) throw new Error(`Graph path expected, got ${path}`);
    return GRAPH + path;
  }

  /** @param {string} path @param {{ headers?: Record<string, string> }} [o] */
  function get(path, { headers } = {}) {
    return Promise.resolve().then(() => request(graphUrl(path), headers));
  }

  /**
   * Every item across pages. nextLink must stay on graph.microsoft.com, so a forged link
   * cannot carry the bearer token elsewhere.
   * @param {string} path @param {{ maxPages?: number, headers?: Record<string, string> }} [o]
   */
  async function list(path, { maxPages = 50, headers } = {}) {
    const items = [];
    let url = graphUrl(path);
    for (let page = 0; url && page < maxPages; page += 1) {
      const body = await request(url, headers);
      if (Array.isArray(body.value)) items.push(...body.value);
      const next = body["@odata.nextLink"];
      if (next && !String(next).startsWith(`${GRAPH}/`)) {
        throw new GraphError("nextLink left graph.microsoft.com", { code: "bad_next_link" });
      }
      url = next || null;
    }
    return items;
  }

  return { token, get, list };
}

module.exports = { createGraph, GraphError, isLicenceError, GUID, GRAPH, LOGIN };
