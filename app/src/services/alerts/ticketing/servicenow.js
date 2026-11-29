/**
 * ServiceNow: one incident per sighting, found again by `correlation_id` = `tw-sighting-<id>`.
 * Table API: GET/POST /api/now/table/incident, PATCH /api/now/table/incident/{sys_id}.
 * Basic auth with an integration user. Priority is left to the instance's impact x urgency lookup.
 */
const { z } = require("zod");
const c = require("./common");

const SHORT_MAX = 160; // out-of-box short_description length (community sources, see the spec)
const DESCRIPTION_MAX = 4000;
const SYS_ID = /^[0-9a-f]{32}$/;

/** severity -> [impact, urgency]; "1" is the highest. */
const IMPACT_URGENCY = {
  critical: ["1", "1"],
  high: ["1", "2"],
  medium: ["2", "2"],
  low: ["2", "3"],
};

const optional = z.string().trim().max(100).optional();

const schema = z.object({
  url: c.originOn(
    ".service-now.com",
    "Use your instance address, like https://yourcompany.service-now.com."
  ),
  secret: z
    .string({ message: "Enter the integration user's password." })
    .min(1, "Enter the integration user's password.")
    .max(1000),
  settings: z.object({
    username: z
      .string({ message: "Enter the integration user name." })
      .trim()
      .min(1, "Enter the integration user name.")
      .max(100),
    assignmentGroup: optional,
    callerId: optional,
    category: optional,
  }),
});

/** @returns {import("./common").Validation} */
function validate(input) {
  return c.fromZod(schema.safeParse(input));
}

function shortFor(group, domainName) {
  const tail = ` imitates ${domainName}`;
  const head = `[Threat Watcher] ${group.severity.toUpperCase()}: `;
  const room = SHORT_MAX - head.length - tail.length;
  return c.clip(`${head}${c.clip(group.lookalike, Math.max(20, room))}${tail}`, SHORT_MAX);
}

/**
 * @param {{ type: string, domain: any, events: any[], baseUrl: string }} input
 * @param {{ settings: { assignmentGroup?: string, callerId?: string, category?: string } }} connector
 */
function format(input, connector) {
  if (input.type === "test") return { test: true };
  if (input.type === "baseline") return { tickets: [] };
  const domainName = c.stripOnion(input.domain.name);
  const href = c.deepLink(input.baseUrl, input.domain._id);
  const s = connector.settings || {};
  const tickets = c.groupByKey(input.events).map((g) => {
    const [impact, urgency] = IMPACT_URGENCY[g.severity] || IMPACT_URGENCY.low;
    const changes = c.changes(g).map((l) => `- ${l}`);
    const description = [
      `Threat Watcher saw activity on a lookalike of ${domainName}. Severity: ${g.severity}.`,
      "",
      "What changed",
      ...changes,
      "",
      "What we know",
      ...c.facts(g).map(([k, v]) => `- ${k}: ${v}`),
      "",
      `Open ${domainName} in Threat Watcher: ${href}`,
    ].join("\n");
    /** @type {Record<string, string>} */
    const body = {
      short_description: shortFor(g, domainName),
      description: c.clip(description, DESCRIPTION_MAX),
      impact,
      urgency,
      correlation_id: g.key,
      correlation_display: "Threat Watcher",
    };
    if (s.assignmentGroup) body.assignment_group = s.assignmentGroup;
    if (s.callerId) body.caller_id = s.callerId;
    if (s.category) body.category = s.category;
    const note = [
      `New activity on ${g.lookalike}. Severity now: ${g.severity}.`,
      ...changes,
      href,
    ].join("\n");
    return {
      key: g.key,
      sightingId: g.sightingId,
      severity: g.severity,
      body,
      update: { work_notes: c.clip(note, DESCRIPTION_MAX) },
    };
  });
  return { tickets };
}

function headers(connector) {
  return {
    Authorization: c.basicAuth(connector.settings.username, connector.secret),
    Accept: "application/json",
    "Content-Type": "application/json",
  };
}

const table = (connector) => `${connector.url}/api/now/table/incident`;

/**
 * @param {{ url: string, secret: string, settings: any }} connector
 * @param {{ tickets?: any[], test?: boolean }} message
 * @param {{ post: import("./common").Post }} deps
 */
async function send(connector, message, deps) {
  if (message.test) {
    const r = await check(connector, deps);
    return { ...r, results: [] };
  }
  const h = headers(connector);
  return c.sendEach(message.tickets || [], async (t) => {
    const q = new URLSearchParams({
      sysparm_query: `correlation_id=${t.key}`,
      sysparm_fields: "sys_id,number",
      sysparm_limit: "1",
    });
    const found = await c.call(deps.post, `${table(connector)}?${q}`, undefined, {
      method: "GET",
      headers: h,
    });
    if (!found.ok) return { ok: false, error: found.error };
    const hit = found.json?.result?.[0];
    if (hit) {
      if (!SYS_ID.test(String(hit.sys_id))) return { ok: false, error: "bad_response" };
      const r = await c.call(deps.post, `${table(connector)}/${hit.sys_id}`, t.update, {
        method: "PATCH",
        headers: h,
      });
      return r.ok
        ? { ok: true, action: "updated", ref: String(hit.number || hit.sys_id) }
        : { ok: false, error: r.error };
    }
    const r = await c.call(deps.post, table(connector), t.body, {
      method: "POST",
      headers: h,
      retry: false,
    });
    if (!r.ok) return { ok: false, error: r.error };
    const number = r.json?.result?.number;
    return typeof number === "string" && number
      ? { ok: true, action: "created", ref: number }
      : { ok: false, error: "bad_response" };
  });
}

/** Send test: reads one incident ID, which proves the instance, the user and table access. */
async function check(connector, deps) {
  const q = new URLSearchParams({ sysparm_fields: "sys_id", sysparm_limit: "1" });
  const r = await c.call(deps.post, `${table(connector)}?${q}`, undefined, {
    method: "GET",
    headers: headers(connector),
  });
  return r.ok ? { ok: true } : { ok: false, error: r.error };
}

function describe(connector) {
  const host = new URL(connector.url).hostname;
  return `${host} · user ${connector.settings.username} · password ${c.maskSecret(connector.secret)}`;
}

module.exports = { validate, format, send, check, describe, IMPACT_URGENCY, SHORT_MAX };
