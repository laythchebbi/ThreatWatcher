/**
 * The one HTTP helper for the vendor clients. Base URLs are constants in each client and every
 * path part is validated there, so no request can be steered to another host.
 */

class ProviderError extends Error {
  /** @param {string} message @param {{ status?: number, retryAfter?: number }} [opts] */
  constructor(message, { status, retryAfter } = {}) {
    super(message);
    this.name = "ProviderError";
    this.status = status;
    this.rateLimited = status === 429;
    this.retryAfter = retryAfter;
  }
}

const DEFAULT_TIMEOUT_MS = 15_000;

/**
 * @param {{ fetch?: typeof fetch, timeoutMs?: number }} deps
 * @param {string} url
 * @param {{ method?: string, headers?: Record<string, string>, json?: unknown, form?: string, allow?: number[] }} [opts]
 * @returns {Promise<{ status: number, body: any }>} body is parsed JSON, or null when empty
 */
async function request(deps, url, { method = "GET", headers = {}, json, form, allow = [] } = {}) {
  const doFetch = deps.fetch || globalThis.fetch;
  const h = { accept: "application/json", ...headers };
  let body;
  if (json !== undefined) {
    h["content-type"] = "application/json";
    body = JSON.stringify(json);
  } else if (form !== undefined) {
    h["content-type"] = "application/x-www-form-urlencoded";
    body = form;
  }
  let res;
  try {
    res = await doFetch(url, {
      method,
      headers: h,
      body,
      redirect: "error",
      signal: AbortSignal.timeout(deps.timeoutMs ?? DEFAULT_TIMEOUT_MS),
    });
  } catch (err) {
    const timedOut = err && (err.name === "TimeoutError" || err.name === "AbortError");
    throw new ProviderError(timedOut ? "request timed out" : `request failed: ${err.message}`);
  }
  const text = await res.text();
  let parsed = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }
  if (!res.ok && !allow.includes(res.status)) {
    const ra = Number(res.headers.get("retry-after"));
    throw new ProviderError(`HTTP ${res.status}${detail(parsed)}`, {
      status: res.status,
      retryAfter: Number.isFinite(ra) && ra > 0 ? ra : undefined,
    });
  }
  return { status: res.status, body: parsed };
}

/** A short error text from the usual vendor envelopes, never the whole body. */
function detail(body) {
  const errs = body && Array.isArray(body.errors) ? body.errors : [];
  const msg = errs
    .map((e) => e && (e.message || e.detail || e.code))
    .filter(Boolean)
    .join("; ");
  return msg ? `: ${String(msg).slice(0, 200)}` : "";
}

module.exports = { request, detail, ProviderError };
