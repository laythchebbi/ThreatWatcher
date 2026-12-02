const { rateLimit } = require("./rate-limit");
const tokens = require("../services/api-tokens");

const REALM = 'Bearer realm="threat-watcher"';

// Failed attempts per client address, and requests per good token.
const failLimit = rateLimit({
  max: 60,
  windowMs: 15 * 60 * 1000,
  key: (req) => `mcp-fail:${req.ip}`,
});
const tokenLimit = rateLimit({
  max: 120,
  windowMs: 60 * 1000,
  key: (req) => `mcp-token:${req.auth.clientId}`,
});

/** JSON-RPC-shaped refusal, so MCP clients can show the reason. */
function refuse(res, status, challenge, message) {
  res.set("WWW-Authenticate", challenge);
  return res.status(status).json({ jsonrpc: "2.0", id: null, error: { code: -32001, message } });
}

/**
 * Accept only `Authorization: Bearer tw_...` with a live read-scoped API token, and set
 * `req.auth` (the MCP SDK's AuthInfo, forwarded to tool handlers). Session cookies are
 * never consulted.
 */
async function bearerAuth(req, res, next) {
  const header = req.headers.authorization;
  const fail = (status, challenge, message) =>
    failLimit(req, res, () => refuse(res, status, challenge, message));
  if (!header) return fail(401, REALM, "Send an API token: Authorization: Bearer <token>.");
  const m = /^Bearer +(\S+)$/.exec(String(header));
  if (!m) return fail(401, `${REALM}, error="invalid_token"`, "Invalid API token.");
  try {
    const v = await tokens.verifyToken(m[1]);
    if (v.result === "insufficient_scope") {
      return fail(
        403,
        `${REALM}, error="insufficient_scope", scope="read"`,
        "This token lacks the read scope."
      );
    }
    if (v.result !== "ok") {
      return fail(401, `${REALM}, error="invalid_token"`, "Invalid, expired or revoked API token.");
    }
    req.auth = {
      token: m[1],
      clientId: String(v.token._id),
      scopes: v.scopes,
      ...(v.token.expiresAt ? { expiresAt: Math.floor(v.token.expiresAt.getTime() / 1000) } : {}),
      extra: { userId: String(v.user._id) },
    };
    return tokenLimit(req, res, next);
  } catch (err) {
    return next(err);
  }
}

module.exports = { bearerAuth };
