/**
 * Helpers shared by the Jira, ServiceNow and PagerDuty connectors. Pure, except `call`, which
 * runs the injected transport (Plan 2's safePost) and turns its answer into a safe result.
 */

const { z } = require("zod");

const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const ONION_RE = /\S*\.onion\b\S*/gi;

/**
 * @typedef {{ ok: boolean, status?: number, json?: any, error?: string }} PostResult
 * @typedef {(url: string, body: any, opts?: { headers?: Record<string, string>, method?: string, retry?: boolean }) => Promise<PostResult>} Post
 * @typedef {{ _id: any, kind: string, severity: string, at: Date | string, sightingId?: any, mentionId?: any, domainId?: any, payload?: any, sighting?: any }} TicketEvent
 * @typedef {{ key: string, sightingId?: string, severity: string, lookalike: string, sighting: any, events: TicketEvent[], latest: TicketEvent }} Group
 */

/** The dedup key: the sighting ID, else the mention ID, else the event ID. */
function keyFor(event) {
  if (event.sightingId) return `tw-sighting-${String(event.sightingId)}`;
  if (event.mentionId) return `tw-mention-${String(event.mentionId)}`;
  return `tw-event-${String(event._id)}`;
}

const worse = (a, b) => ((RANK[a] ?? 0) >= (RANK[b] ?? 0) ? a : b);
const time = (e) => new Date(e.at).getTime();

/**
 * One group per dedup key, events oldest first, groups worst severity first.
 * @param {TicketEvent[]} events
 * @returns {Group[]}
 */
function groupByKey(events) {
  /** @type {Map<string, Group>} */
  const byKey = new Map();
  for (const e of events) {
    const key = keyFor(e);
    let g = byKey.get(key);
    if (!g) {
      g = {
        key,
        sightingId: e.sightingId ? String(e.sightingId) : undefined,
        severity: e.severity,
        lookalike: "",
        sighting: e.sighting || null,
        events: [],
        latest: e,
      };
      byKey.set(key, g);
    }
    g.events.push(e);
    g.severity = worse(e.severity, g.severity);
    if (!g.sighting && e.sighting) g.sighting = e.sighting;
  }
  const groups = [...byKey.values()];
  for (const g of groups) {
    g.events.sort((a, b) => time(a) - time(b));
    g.latest = g.events[g.events.length - 1];
    const fromPayload = g.events.map((e) => e.payload?.lookalike).find(Boolean);
    g.lookalike = stripOnion(String(g.sighting?.lookalike || fromPayload || "unknown host"));
  }
  return groups.sort((a, b) => (RANK[b.severity] ?? 0) - (RANK[a.severity] ?? 0));
}

/** Removes any token that holds an onion address (spec owner decision on source links). */
function stripOnion(text) {
  return String(text ?? "")
    .replace(ONION_RE, "[onion address removed]")
    .trim();
}

/** Cuts `text` to at most `max` characters, ending with an ellipsis when cut. */
function clip(text, max) {
  const s = String(text ?? "");
  return s.length <= max ? s : `${s.slice(0, Math.max(0, max - 1))}…`;
}

const utc = (d) => new Date(d).toISOString().slice(0, 16).replace("T", " ") + " UTC";
const day = (d) => new Date(d).toISOString().slice(0, 10);

/** "2026-11-29 10:05 UTC  page mimics login (critical)", oldest first. */
function changes(group) {
  return group.events.map(
    (e) => `${utc(e.at)}  ${stripOnion(String(e.kind).replace(/_/g, " "))} (${e.severity})`
  );
}

/**
 * The facts we hold about the lookalike, as [label, value] pairs, missing ones left out.
 * @param {Group} group
 * @returns {Array<[string, string]>}
 */
function facts(group) {
  const s = group.sighting || {};
  /** @type {Array<[string, string]>} */
  const out = [["Lookalike", group.lookalike]];
  if (s.rdap?.registrar) out.push(["Registrar", s.rdap.registrar]);
  if (s.rdap?.registeredAt) out.push(["Registered", day(s.rdap.registeredAt)]);
  if (s.dns?.a?.length) out.push(["IP addresses", s.dns.a.join(", ")]);
  if (s.dns?.mx?.length) out.push(["MX", s.dns.mx.join(", ")]);
  if (s.cert?.issuer) out.push(["Certificate issuer", s.cert.issuer]);
  if (typeof s.http?.status === "number") {
    out.push(["Page", `HTTP ${s.http.status}${s.http.title ? `, "${s.http.title}"` : ""}`]);
    out.push(["Login form", s.http.hasPasswordForm ? "yes" : "no"]);
  }
  return out.map(([k, v]) => [k, clip(stripOnion(v), 300)]);
}

/** Deep link to the protected domain's page. */
function deepLink(baseUrl, domainId) {
  return `${String(baseUrl).replace(/\/+$/, "")}/domains/${String(domainId)}`;
}

function basicAuth(user, secret) {
  return `Basic ${Buffer.from(`${user}:${secret}`).toString("base64")}`;
}

/** "…1234": enough to tell two secrets apart, never enough to use one. */
function maskSecret(secret) {
  const s = String(secret ?? "");
  return s ? `…${s.slice(-4)}` : "";
}

const SAFE_ERROR = /^[a-z0-9_]{1,40}$/;

/**
 * Runs the transport and returns a result that never carries a URL, token or response text.
 * @param {Post} post
 * @param {string} url
 * @param {any} body
 * @param {{ headers?: Record<string, string>, method?: string, retry?: boolean }} [opts]
 * @returns {Promise<PostResult>}
 */
async function call(post, url, body, opts = {}) {
  let res;
  try {
    res = await post(url, body, opts);
  } catch {
    return { ok: false, error: "network" };
  }
  if (res && res.ok) return { ok: true, status: res.status, json: res.json };
  const status = res?.status;
  if (status === 401 || status === 403) return { ok: false, status, error: "auth_failed" };
  if (typeof status === "number") return { ok: false, status, error: `http_${status}` };
  const error = res && SAFE_ERROR.test(String(res.error)) ? String(res.error) : "network";
  return { ok: false, error };
}

/**
 * Sends each ticket with `one(ticket)`, in order. A 401 or 403 stops the batch, since every
 * later call would fail the same way. `ok` is true only when every ticket went through.
 * @param {Array<{ key: string }>} tickets
 * @param {(t: any) => Promise<{ ok: boolean, action?: string, ref?: string, error?: string }>} one
 */
async function sendEach(tickets, one) {
  const results = [];
  for (const t of tickets) {
    const r = await one(t);
    results.push({ key: t.key, ...r });
    if (r.error === "auth_failed") return { ok: false, results, error: "auth_failed" };
  }
  const failed = results.find((r) => !r.ok);
  return failed ? { ok: false, results, error: failed.error } : { ok: true, results };
}

/** @typedef {{ ok: true, value: any } | { ok: false, message: string }} Validation */

/**
 * A zod string that must be `https://<one label>.<suffix>`, with no credentials or port, and is
 * normalised to that origin. Applied before anything is stored or sent.
 * @param {string} suffix such as ".atlassian.net"
 * @param {string} message shown when the address does not fit
 */
function originOn(suffix, message) {
  return z
    .string({ message })
    .max(2048)
    .transform((v, ctx) => {
      let u = null;
      try {
        u = new URL(v);
      } catch {
        u = null;
      }
      const host = u ? u.hostname.toLowerCase() : "";
      const label = host.endsWith(suffix) ? host.slice(0, -suffix.length) : "";
      const fits =
        u &&
        u.protocol === "https:" &&
        !u.username &&
        !u.password &&
        !u.port &&
        /^[a-z0-9-]+$/.test(label);
      if (!fits) {
        ctx.addIssue({ code: "custom", message });
        return z.NEVER;
      }
      return `https://${host}`;
    });
}

/**
 * Turns a zod result into the shape the connectors page uses.
 * @returns {Validation}
 */
function fromZod(parsed) {
  if (parsed.success) return { ok: true, value: parsed.data };
  const issue = parsed.error.issues[0];
  return { ok: false, message: String(issue?.message || "Check the connector settings.") };
}

module.exports = {
  RANK,
  sendEach,
  fromZod,
  originOn,
  keyFor,
  groupByKey,
  stripOnion,
  clip,
  changes,
  facts,
  deepLink,
  basicAuth,
  maskSecret,
  call,
};
