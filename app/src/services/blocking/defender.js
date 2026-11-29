/**
 * Defender for Endpoint / Defender for Business indicators API (checked on Microsoft Learn
 * 2026-11-29): POST https://api.security.microsoft.com/api/indicators and
 * DELETE .../api/indicators/{id}, app permission Ti.ReadWrite.All, token scope
 * https://api.securitycenter.microsoft.com/.default, 100 calls a minute and 1,500 an hour,
 * 15,000 active indicators per tenant. Not the deprecated Graph tiIndicators API.
 *
 * Fixed Microsoft hosts only, so no SSRF guard is needed; `fetch` is injected for tests.
 */

const LOGIN = "https://login.microsoftonline.com";
const API = "https://api.security.microsoft.com/api/indicators";
const SCOPE = "https://api.securitycenter.microsoft.com/.default";
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// Below Microsoft's 100 a minute, leaving room for the customer's own tools.
const PER_MINUTE = 90;
const SEVERITY = { critical: "High", high: "High", medium: "Medium", low: "Low" };

class DefenderError extends Error {
  /** @param {string} message @param {{ code: string, status?: number, retryAfter?: number, local?: boolean }} opts */
  constructor(message, { code, status, retryAfter, local }) {
    super(message);
    this.name = "DefenderError";
    this.code = code;
    this.status = status;
    this.retryAfter = retryAfter;
    this.local = local;
  }
}

/** Short, secret-free text from an error body. */
async function describe(res) {
  try {
    const body = /** @type {any} */ (await res.json());
    const code = body?.error?.code || body?.error || "";
    return String(code).slice(0, 80);
  } catch {
    return "";
  }
}

/**
 * @param {{ fetch?: typeof fetch, clientId?: string, clientSecret?: string, now?: () => number }} opts
 */
function createDefenderClient({
  fetch: fetchImpl = globalThis.fetch,
  clientId,
  clientSecret,
  now = Date.now,
} = {}) {
  /** @type {Map<string, { token: string, until: number }>} */
  const tokens = new Map();
  /** @type {Map<string, { start: number, count: number }>} */
  const windows = new Map();

  function check(tenantId) {
    if (!clientId || !clientSecret)
      throw new DefenderError("Defender app is not configured", { code: "not_configured" });
    if (!GUID.test(String(tenantId)))
      throw new DefenderError("Tenant ID is not a GUID", { code: "bad_tenant" });
  }

  function spend(tenantId) {
    const t = now();
    let w = windows.get(tenantId);
    if (!w || t - w.start >= 60_000) {
      w = { start: t, count: 0 };
      windows.set(tenantId, w);
    }
    if (w.count >= PER_MINUTE) {
      throw new DefenderError("Call budget for this tenant is used up for this minute", {
        code: "rate_limited",
        retryAfter: Math.ceil((w.start + 60_000 - t) / 1000),
        local: true,
      });
    }
    w.count += 1;
  }

  async function token(tenantId) {
    const cached = tokens.get(tenantId);
    if (cached && cached.until > now()) return cached.token;
    const res = await fetchImpl(`${LOGIN}/${tenantId}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: clientId,
        client_secret: clientSecret,
        scope: SCOPE,
      }).toString(),
    });
    if (!res.ok) {
      throw new DefenderError(`Token request failed (${res.status} ${await describe(res)})`, {
        code: "token_failed",
        status: res.status,
      });
    }
    const body = /** @type {{ access_token: string, expires_in: number }} */ (await res.json());
    tokens.set(tenantId, {
      token: body.access_token,
      until: now() + Math.max(0, (Number(body.expires_in) || 0) - 60) * 1000,
    });
    return body.access_token;
  }

  async function call(tenantId, url, init) {
    check(tenantId);
    const bearer = await token(tenantId);
    spend(tenantId);
    const res = await fetchImpl(url, {
      ...init,
      headers: { ...(init.headers || {}), authorization: `Bearer ${bearer}` },
    });
    if (res.status === 401 || res.status === 403) tokens.delete(tenantId);
    return res;
  }

  async function fail(res) {
    const detail = await describe(res);
    const code =
      res.status === 429
        ? "rate_limited"
        : res.status === 401
          ? "unauthorized"
          : res.status === 403
            ? "forbidden"
            : res.status === 400
              ? "bad_request"
              : "http";
    const retry = Number(res.headers.get("retry-after"));
    return new DefenderError(`Defender API ${res.status}${detail ? ` ${detail}` : ""}`, {
      code,
      status: res.status,
      retryAfter: Number.isFinite(retry) && retry > 0 ? retry : undefined,
    });
  }

  /** Submit or update one indicator. @returns {Promise<{ id: string }>} */
  async function submit(tenantId, indicator) {
    const res = await call(tenantId, API, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(indicator),
    });
    if (!res.ok) throw await fail(res);
    const body = /** @type {{ id: string|number }} */ (await res.json());
    return { id: String(body.id) };
  }

  /** Delete one indicator. 404 means it is already gone (expired or removed in the portal). */
  async function remove(tenantId, id) {
    if (!/^\d{1,20}$/.test(String(id)))
      throw new DefenderError("Indicator id is not numeric", { code: "bad_id" });
    const res = await call(tenantId, `${API}/${id}`, { method: "DELETE" });
    if (res.status === 204 || res.status === 200 || res.status === 404) return true;
    throw await fail(res);
  }

  return { submit, remove, token: (tenantId) => (check(tenantId), token(tenantId)) };
}

/**
 * The indicator body for one entry. `kind` "domain" blocks the host, "url" the page URL.
 * @param {{ _id: any, host: string, url?: string, severity?: string, expiresAt: Date }} entry
 * @param {"domain"|"url"} kind
 * @param {string} protectedName the customer's domain it imitates
 */
function indicatorFor(entry, kind, protectedName) {
  const isUrl = kind === "url";
  return {
    indicatorValue: isUrl ? entry.url : entry.host,
    indicatorType: isUrl ? "Url" : "DomainName",
    action: "Block",
    title: `Threat Watcher: lookalike of ${protectedName}`.slice(0, 100),
    description: `Confirmed lookalike of ${protectedName}, blocked by Threat Watcher (entry ${String(entry._id)}). Expires ${new Date(entry.expiresAt).toISOString().slice(0, 10)}.`,
    recommendedActions:
      "Check who visited it. Remove the block in Threat Watcher if it is a mistake.",
    expirationTime: new Date(entry.expiresAt).toISOString(),
    severity: SEVERITY[entry.severity] || "Medium",
    generateAlert: true,
  };
}

module.exports = { createDefenderClient, indicatorFor, DefenderError, PER_MINUTE };
