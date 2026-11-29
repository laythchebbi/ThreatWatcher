const { IntelHttpError, TIMEOUT_MS } = require("./entra-token");

/**
 * POST JSON to a Microsoft API with a bearer token. Returns the parsed body
 * (or null when empty). Throws IntelHttpError with the status; the message
 * carries Microsoft's error code, never the token or the request body.
 * @param {string} url @param {string} token @param {unknown} body
 * @param {typeof fetch} doFetch
 */
async function postJson(url, token, body, doFetch) {
  let res;
  try {
    res = await doFetch(url, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (err) {
    throw new IntelHttpError(`request failed: ${err.name}`, 0);
  }
  const text = await res.text().catch(() => "");
  /** @type {any} */
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  if (!res.ok) {
    const code = json?.error?.code || json?.error || json?.message || "";
    const retryAfter = Number(res.headers.get("retry-after")) || undefined;
    throw new IntelHttpError(
      `HTTP ${res.status}${code ? ` ${String(code).slice(0, 120)}` : ""}`,
      res.status,
      retryAfter
    );
  }
  return json;
}

module.exports = { postJson };
