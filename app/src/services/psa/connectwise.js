// ConnectWise PSA (formerly Manage) service tickets. The API reference is behind
// ConnectWise's partner login; these shapes come from two open-source clients and are
// UNVERIFIED (spec 2026-11-29-msp-console-design.md §10). Never log a built request: its
// headers carry the API keys.
const { z } = require("zod");
const { ticketText, clip } = require("./ticket");
const { hostname, posInt, result } = require("./common");

const config = z.object({
  host: hostname, // api-na / api-eu / api-aus.myconnectwise.net for cloud
  codebase: z.string().regex(/^v\d{1,4}(_\d+)+(_release)?\/$/, "a codebase such as v4_6_release/"),
  companyId: z.string().trim().min(1).max(64),
  publicKey: z.string().min(1).max(256),
  privateKey: z.string().min(1).max(256),
  clientId: z
    .string()
    .trim()
    .regex(/^[0-9a-f-]{36}$/i, "the integration's clientId GUID"),
  companyRecId: posInt, // the client's company record in PSA
  boardId: posInt.optional(),
  priorityId: posInt.optional(),
});

const SEVERITY = { critical: "High", high: "High", medium: "Medium", low: "Low" };

function headers(cfg) {
  return {
    Authorization: `Basic ${Buffer.from(`${cfg.companyId}+${cfg.publicKey}:${cfg.privateKey}`).toString("base64")}`,
    clientId: cfg.clientId,
    "Content-Type": "application/json",
    Accept: "application/json",
  };
}

/** GET login/companyinfo/<company>: its `Codebase` goes into every API path. */
function buildCodebaseLookup(cfg) {
  return {
    method: "GET",
    url: `https://${cfg.host}/login/companyinfo/${encodeURIComponent(cfg.companyId)}`,
    headers: { clientId: cfg.clientId, Accept: "application/json" },
  };
}

function parseCodebase(status, body) {
  const cb = body && body.Codebase;
  return status === 200 && typeof cb === "string" && config.shape.codebase.safeParse(cb).success
    ? cb
    : null;
}

function buildTicket(input, cfg) {
  const t = ticketText(input);
  const sev = SEVERITY[input.sighting.severity] || "Medium";
  const body = {
    summary: clip(t.summary, 100),
    initialDescription: t.details,
    company: { id: cfg.companyRecId },
    severity: sev,
    impact: sev,
  };
  if (cfg.boardId) body.board = { id: cfg.boardId };
  if (cfg.priorityId) body.priority = { id: cfg.priorityId };
  return {
    method: "POST",
    url: `https://${cfg.host}/${cfg.codebase}apis/3.0/service/tickets`,
    headers: headers(cfg),
    body: JSON.stringify(body),
  };
}

function parseResult(status, body) {
  const ok = (status === 200 || status === 201) && body && body.id != null;
  const errors =
    body && Array.isArray(body.errors) ? body.errors.map((e) => e.message || e.code) : [];
  const msg = [body && body.message, ...errors].filter(Boolean).join("; ");
  return result(status, ok, ok && body.id, msg);
}

module.exports = { config, buildCodebaseLookup, parseCodebase, buildTicket, parseResult };
