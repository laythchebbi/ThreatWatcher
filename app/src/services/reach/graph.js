const { fetch: undiciFetch } = require("undici");

/**
 * Minimal Microsoft Graph client for app-only (client credentials) calls on behalf of one
 * customer tenant. Read-only callers; no SDK. Errors carry a short code and the Graph error
 * code only, never a response description or the secret.
 */

const GRAPH = "https://graph.microsoft.com";
const LOGIN = "https://login.microsoftonline.com";
const MAX_WAIT_MS = 60_000;

class GraphError extends Error {
  /** @param {string} code @param {{ status?: number, graphCode?: string }} [extra] */
  constructor(code, extra = {}) {
    super(`graph: ${code}${extra.status ? ` (${extra.status})` : ""}`);
    this.name = "GraphError";
    this.code = code;
    this.status = extra.status;
    this.graphCode = extra.graphCode;
  }
}

/** Graph error code from a JSON body, or undefined; no free text. */
async function graphCodeOf(res) {
  try {
    const body = /** @type {any} */ (await res.json());
    const c = body?.error?.code ?? (typeof body?.error === "string" ? body.error : undefined);
    return typeof c === "string" ? c.slice(0, 80) : undefined;
  } catch {
    return undefined;
  }
}

const codeForStatus = (s) =>
  s === 401 ? "unauthorized" : s === 403 ? "forbidden" : s === 429 ? "throttled" : "failed";

/**
 * @param {{ tenantId: string, clientId: string, clientSecret: string }} creds
 * @param {{ fetchImpl?: Function, now?: () => number, sleep?: (ms: number) => Promise<void>, maxRetries?: number, bucket?: { take(): Promise<void> } }} [deps]
 */
function createGraphClient(creds, deps = {}) {
  const fetchImpl = /** @type {any} */ (deps.fetchImpl || undiciFetch);
  const now = deps.now || Date.now;
  const sleep = deps.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const maxRetries = deps.maxRetries ?? 3;
  /** @type {{ value: string, expiresAt: number } | null} */
  let token = null;

  async function send(url, init) {
    try {
      return await fetchImpl(url, init);
    } catch {
      throw new GraphError("failed");
    }
  }

  async function accessToken() {
    if (token && token.expiresAt > now()) return token.value;
    const res = await send(`${LOGIN}/${encodeURIComponent(creds.tenantId)}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: creds.clientId,
        client_secret: creds.clientSecret,
        scope: `${GRAPH}/.default`,
      }).toString(),
    });
    if (!res.ok) {
      const graphCode = await graphCodeOf(res);
      throw new GraphError(res.status >= 500 ? "failed" : "unauthorized", {
        status: res.status,
        graphCode,
      });
    }
    const body = /** @type {any} */ (await res.json());
    const ttl = Math.max(60, Number(body.expires_in) || 3600) - 60;
    token = { value: String(body.access_token), expiresAt: now() + ttl * 1000 };
    return token.value;
  }

  /** Accept a Graph path ("/v1.0/...") or a full https://graph.microsoft.com/ link only. */
  function resolve(pathOrUrl) {
    if (pathOrUrl.startsWith("/")) return GRAPH + pathOrUrl;
    let u;
    try {
      u = new URL(pathOrUrl);
    } catch {
      throw new GraphError("bad_link");
    }
    if (u.protocol !== "https:" || u.host !== "graph.microsoft.com")
      throw new GraphError("bad_link");
    return u.toString();
  }

  async function call(method, pathOrUrl, body) {
    const url = resolve(pathOrUrl);
    for (let attempt = 0; ; attempt++) {
      if (deps.bucket) await deps.bucket.take();
      const headers = {
        authorization: `Bearer ${await accessToken()}`,
        accept: "application/json",
      };
      if (body !== undefined) headers["content-type"] = "application/json; charset=utf-8";
      const res = await send(url, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      if (res.ok) return /** @type {any} */ (await res.json());
      const retryable = res.status === 429 || res.status === 503 || res.status === 504;
      if (retryable && attempt < maxRetries) {
        const after = Number(res.headers.get("retry-after"));
        await sleep(
          Math.min(
            MAX_WAIT_MS,
            (Number.isFinite(after) && after > 0 ? after : 2 ** attempt * 5) * 1000
          )
        );
        continue;
      }
      if (res.status === 401) token = null;
      throw new GraphError(codeForStatus(res.status), {
        status: res.status,
        graphCode: await graphCodeOf(res),
      });
    }
  }

  return {
    /** @param {string} pathOrUrl */
    get: (pathOrUrl) => call("GET", pathOrUrl),
    /** @param {string} path @param {any} body */
    post: (path, body) => call("POST", path, body),
  };
}

module.exports = { createGraphClient, GraphError, GRAPH };
