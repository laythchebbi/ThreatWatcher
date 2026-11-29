// Autotask PSA REST tickets, from Autotask's DeveloperHelp pages (spec §10). Never log a
// built request: its headers carry the API user's secret.
const { z } = require("zod");
const { ticketText, clip } = require("./ticket");
const { posInt, result } = require("./common");

const ZONE_LOOKUP = "https://webservices.autotask.net/atservicesrest/v1.0/zoneInformation";
const ZONE_URL = /^https:\/\/webservices\d*\.autotask\.net\/atservicesrest\/$/;

const config = z.object({
  baseUrl: z.string().trim().regex(ZONE_URL, "the zone URL from zoneInformation"),
  username: z.email().trim().max(200),
  integrationCode: z.string().trim().min(1).max(200),
  secret: z.string().min(1).max(200),
  companyId: posInt, // the client's company in Autotask
  // Picklist values differ per instance (Tickets/entityInformation/fields).
  status: posInt,
  priority: posInt,
  queueId: posInt.optional(),
  dueHours: posInt.max(24 * 30).default(24),
});

/** No authentication needed; the answer's `url` is the REST base for this API user. */
function buildZoneLookup(username) {
  return { method: "GET", url: `${ZONE_LOOKUP}?user=${encodeURIComponent(username)}`, headers: {} };
}

function parseZone(status, body) {
  const url = body && body.url;
  return status === 200 && typeof url === "string" && ZONE_URL.test(url) ? url : null;
}

function buildTicket(input, cfg, now = new Date()) {
  const t = ticketText(input);
  const body = {
    companyID: cfg.companyId,
    title: clip(t.summary, 255),
    description: clip(t.details, 8000),
    status: cfg.status,
    priority: cfg.priority,
    dueDateTime: new Date(+now + cfg.dueHours * 3600 * 1000).toISOString(),
  };
  if (cfg.queueId) body.queueID = cfg.queueId;
  return {
    method: "POST",
    url: `${cfg.baseUrl}v1.0/Tickets`,
    headers: {
      ApiIntegrationCode: cfg.integrationCode,
      UserName: cfg.username,
      Secret: cfg.secret,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  };
}

function parseResult(status, body) {
  const ok = status === 200 && body && body.itemId != null;
  const msg = body && Array.isArray(body.errors) ? body.errors.join("; ") : "";
  return result(status, ok, ok && body.itemId, msg);
}

module.exports = { config, buildZoneLookup, parseZone, buildTicket, parseResult, ZONE_LOOKUP };
