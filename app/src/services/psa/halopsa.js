// HaloPSA tickets, from Halo's own /apidoc pages (spec §10). Never log a built request:
// the token request carries the client secret and the ticket request the bearer token.
const { z } = require("zod");
const { ticketText, clip } = require("./ticket");
const { hostname, posInt, result } = require("./common");

const config = z.object({
  host: hostname, // e.g. northside.halopsa.com
  tenant: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9_-]{1,64}$/)
    .optional(), // hosted instances only
  clientId: z.string().trim().min(1).max(200),
  clientSecret: z.string().min(1).max(500),
  // Halo's docs say "all" when unsure; the least scope that can create tickets is unverified.
  scope: z
    .string()
    .trim()
    .regex(/^[a-z:_ ]{1,200}$/)
    .default("all"),
  haloClientId: posInt, // the client's id in Halo (GET /api/Client?search=)
  tickettypeId: posInt.optional(),
  priorityId: posInt.optional(),
});

function buildTokenRequest(cfg) {
  const q = cfg.tenant ? `?tenant=${encodeURIComponent(cfg.tenant)}` : "";
  return {
    method: "POST",
    url: `https://${cfg.host}/auth/token${q}`,
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
      scope: cfg.scope,
    }).toString(),
  };
}

/** Bearer token, valid `expires_in` seconds (3600 in Halo's example); no refresh token. */
function parseToken(status, body, now = new Date()) {
  if (status !== 200 || !body || typeof body.access_token !== "string") return null;
  const secs = Number(body.expires_in) > 0 ? Number(body.expires_in) : 3600;
  return { accessToken: body.access_token, expiresAt: new Date(+now + secs * 1000) };
}

function buildTicket(input, cfg, accessToken) {
  const t = ticketText(input);
  const ticket = {
    summary: clip(t.summary, 255), // Halo publishes no limit; 255 keeps it on one line
    details: t.details,
    client_id: cfg.haloClientId,
  };
  if (cfg.tickettypeId) ticket.tickettype_id = cfg.tickettypeId;
  if (cfg.priorityId) ticket.priority_id = cfg.priorityId;
  return {
    method: "POST",
    url: `https://${cfg.host}/api/Tickets`,
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify([ticket]), // Halo takes an array of tickets
  };
}

function parseResult(status, body) {
  const first = Array.isArray(body) ? body[0] : body;
  const ok = (status === 200 || status === 201) && first && first.id != null;
  return result(status, ok, ok && first.id, "");
}

module.exports = { config, buildTokenRequest, parseToken, buildTicket, parseResult };
