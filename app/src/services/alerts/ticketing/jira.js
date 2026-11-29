/**
 * Jira Cloud: one issue per sighting, found again by its `tw-sighting-<id>` label.
 * REST v3: POST /rest/api/3/search/jql, POST /rest/api/3/issue, POST /rest/api/3/issue/{key}/comment,
 * GET /rest/api/3/project/{key}. Basic auth with the account email and an API token.
 */
const { z } = require("zod");
const c = require("./common");

const SUMMARY_MAX = 255; // Jira's summary limit; not stated on the API page, see the spec.

const siteUrl = z
  .string()
  .max(2048)
  .transform((v, ctx) => {
    let u;
    try {
      u = new URL(v);
    } catch {
      u = null;
    }
    const host = u?.hostname.toLowerCase() || "";
    const label = host.endsWith(".atlassian.net") ? host.slice(0, -".atlassian.net".length) : "";
    if (
      !u ||
      u.protocol !== "https:" ||
      u.username ||
      u.password ||
      u.port ||
      !/^[a-z0-9-]+$/.test(label)
    ) {
      ctx.addIssue({
        code: "custom",
        message: "Use your Jira Cloud address, like https://yourcompany.atlassian.net.",
      });
      return z.NEVER;
    }
    return `https://${host}`;
  });

const schema = z.object({
  url: siteUrl,
  secret: z
    .string({ message: "Paste an Atlassian API token." })
    .min(1, "Paste an Atlassian API token.")
    .max(1000),
  settings: z.object({
    email: z
      .email({ message: "Enter the email of the Atlassian account that owns the token." })
      .max(254),
    projectKey: z
      .string()
      .regex(/^[A-Z][A-Z0-9_]{1,49}$/, "Enter the project key in capitals, like SEC."),
    issueType: z.string().trim().min(1).max(60).default("Task"),
  }),
});

/** @returns {import("./common").Validation} */
function validate(input) {
  return c.fromZod(schema.safeParse(input));
}

const text = (t, marks) => (marks ? { type: "text", text: t, marks } : { type: "text", text: t });
const para = (...content) => ({ type: "paragraph", content });
const bullets = (lines) => ({
  type: "bulletList",
  content: lines.map((l) => ({ type: "listItem", content: [para(text(l))] })),
});
const strong = (t) => text(t, [{ type: "strong" }]);
const link = (label, href) => para(text(label, [{ type: "link", attrs: { href } }]));
const doc = (content) => ({ version: 1, type: "doc", content });

function summaryFor(group, domainName) {
  const tail = ` imitates ${domainName}`;
  const head = `[Threat Watcher] ${group.severity.toUpperCase()}: `;
  const room = SUMMARY_MAX - head.length - tail.length;
  return c.clip(`${head}${c.clip(group.lookalike, Math.max(20, room))}${tail}`, SUMMARY_MAX);
}

/**
 * @param {{ type: string, domain: any, events: any[], baseUrl: string }} input
 * @param {{ settings: { projectKey: string, issueType?: string } }} connector
 */
function format(input, connector) {
  if (input.type === "test") return { test: true };
  if (input.type === "baseline") return { tickets: [] };
  const domainName = c.stripOnion(input.domain.name);
  const href = c.deepLink(input.baseUrl, input.domain._id);
  const tickets = c.groupByKey(input.events).map((g) => {
    const facts = c.facts(g).map(([k, v]) => `${k}: ${v}`);
    const description = doc([
      para(
        text(
          `Threat Watcher saw activity on a lookalike of ${domainName}. Severity: ${g.severity}.`
        )
      ),
      para(strong("What changed")),
      bullets(c.changes(g)),
      para(strong("What we know")),
      bullets(facts),
      link(`Open ${domainName} in Threat Watcher`, href),
    ]);
    const comment = doc([
      para(text(`New activity on ${g.lookalike}. Severity now: ${g.severity}.`)),
      bullets(c.changes(g)),
      link(`Open ${domainName} in Threat Watcher`, href),
    ]);
    return {
      key: g.key,
      sightingId: g.sightingId,
      severity: g.severity,
      body: {
        fields: {
          project: { key: connector.settings.projectKey },
          issuetype: { name: connector.settings.issueType || "Task" },
          summary: summaryFor(g, domainName),
          description,
          labels: ["threat-watcher", g.key],
        },
      },
      update: { body: comment },
    };
  });
  return { tickets };
}

function headers(connector) {
  return {
    Authorization: c.basicAuth(connector.settings.email, connector.secret),
    Accept: "application/json",
    "Content-Type": "application/json",
  };
}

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
  const project = connector.settings.projectKey;
  return c.sendEach(message.tickets || [], async (t) => {
    const found = await c.call(
      deps.post,
      `${connector.url}/rest/api/3/search/jql`,
      { jql: `project = "${project}" AND labels = "${t.key}"`, maxResults: 1, fields: ["status"] },
      { method: "POST", headers: h }
    );
    if (!found.ok) return { ok: false, error: found.error };
    const existing = found.json?.issues?.[0]?.key;
    if (existing) {
      const r = await c.call(
        deps.post,
        `${connector.url}/rest/api/3/issue/${encodeURIComponent(existing)}/comment`,
        t.update,
        { method: "POST", headers: h }
      );
      return r.ok
        ? { ok: true, action: "commented", ref: existing }
        : { ok: false, error: r.error };
    }
    const r = await c.call(deps.post, `${connector.url}/rest/api/3/issue`, t.body, {
      method: "POST",
      headers: h,
      retry: false,
    });
    if (!r.ok) return { ok: false, error: r.error };
    const key = r.json?.key;
    return typeof key === "string" && key
      ? { ok: true, action: "created", ref: key }
      : { ok: false, error: "bad_response" };
  });
}

/** Send test: reads the project, which proves the site, the token and the project key. */
async function check(connector, deps) {
  const r = await c.call(
    deps.post,
    `${connector.url}/rest/api/3/project/${encodeURIComponent(connector.settings.projectKey)}`,
    undefined,
    { method: "GET", headers: headers(connector) }
  );
  return r.ok ? { ok: true } : { ok: false, error: r.error };
}

function describe(connector) {
  const host = new URL(connector.url).hostname;
  return `${host} · project ${connector.settings.projectKey} · token ${c.maskSecret(connector.secret)}`;
}

module.exports = { validate, format, send, check, describe, SUMMARY_MAX };
