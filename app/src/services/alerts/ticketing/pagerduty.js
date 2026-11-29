/**
 * PagerDuty Events API v2: one alert per sighting, `dedup_key` = `tw-sighting-<id>`. PagerDuty
 * merges a trigger into the open alert with the same key, so there is no lookup. A sighting whose
 * latest event is `gone` resolves its alert.
 */
const { z } = require("zod");
const c = require("./common");

const URLS = {
  us: "https://events.pagerduty.com/v2/enqueue",
  eu: "https://events.eu.pagerduty.com/v2/enqueue",
};
const SUMMARY_MAX = 1024;
const SEVERITY = { critical: "critical", high: "error", medium: "warning", low: "info" };
const DETAIL_KEYS = {
  Lookalike: "lookalike",
  Registrar: "registrar",
  Registered: "registered",
  "IP addresses": "ipAddresses",
  MX: "mx",
  "Certificate issuer": "certificateIssuer",
  Page: "page",
  "Login form": "loginForm",
};

/** The enqueue URL for a region. The stored `url` is never trusted for where to send. */
function urlFor(region) {
  return URLS[region] || URLS.us;
}

const schema = z.object({
  secret: z
    .string({ message: "Paste the 32-character Events API v2 integration key." })
    .regex(/^[A-Za-z0-9]{32}$/, "Paste the 32-character Events API v2 integration key."),
  settings: z
    .object({
      region: z
        .enum(["us", "eu"], { message: "Choose the US or EU service region." })
        .default("us"),
    })
    .default({ region: "us" }),
});

/** @returns {import("./common").Validation} */
function validate(input) {
  const r = c.fromZod(schema.safeParse({ secret: input.secret, settings: input.settings }));
  if (!r.ok) return r;
  return { ok: true, value: { ...r.value, url: urlFor(r.value.settings.region) } };
}

/**
 * @param {{ type: string, domain: any, events: any[], baseUrl: string }} input
 * @param {any} _connector
 */
function format(input, _connector) {
  if (input.type === "test") return { test: true };
  if (input.type === "baseline") return { tickets: [] };
  const domainName = c.stripOnion(input.domain.name);
  const href = c.deepLink(input.baseUrl, input.domain._id);
  const tickets = c.groupByKey(input.events).map((g) => {
    if (g.latest.kind === "gone") {
      return {
        key: g.key,
        sightingId: g.sightingId,
        severity: g.severity,
        action: "resolve",
        body: { event_action: "resolve", dedup_key: g.key },
      };
    }
    /** @type {Record<string, any>} */
    const details = { domain: domainName, severity: g.severity, changes: c.changes(g) };
    for (const [label, value] of c.facts(g)) details[DETAIL_KEYS[label] || label] = value;
    const summary = `[Threat Watcher] ${g.severity.toUpperCase()}: ${g.lookalike} imitates ${domainName}`;
    return {
      key: g.key,
      sightingId: g.sightingId,
      severity: g.severity,
      action: "trigger",
      body: {
        event_action: "trigger",
        dedup_key: g.key,
        payload: {
          summary: c.clip(summary, SUMMARY_MAX),
          source: c.clip(g.lookalike, 255),
          severity: SEVERITY[g.severity] || "info",
          timestamp: new Date(g.latest.at).toISOString(),
          component: domainName,
          group: "lookalike-domains",
          class: c.stripOnion(g.latest.kind),
          custom_details: details,
        },
        links: [{ href, text: `Open ${domainName} in Threat Watcher` }],
        client: "Threat Watcher",
        client_url: href,
      },
    };
  });
  return { tickets };
}

async function enqueue(connector, body, deps) {
  return c.call(
    deps.post,
    urlFor(connector.settings?.region),
    { routing_key: connector.secret, ...body },
    { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json" } }
  );
}

/**
 * @param {{ secret: string, settings: any }} connector
 * @param {{ tickets?: any[], test?: boolean }} message
 * @param {{ post: import("./common").Post }} deps
 */
async function send(connector, message, deps) {
  if (message.test) {
    const r = await check(connector, deps);
    return { ...r, results: [] };
  }
  return c.sendEach(message.tickets || [], async (t) => {
    const r = await enqueue(connector, t.body, deps);
    return r.ok ? { ok: true, action: t.action, ref: t.key } : { ok: false, error: r.error };
  });
}

/** Send test: an info event that is resolved straight away. It does reach PagerDuty. */
async function check(connector, deps) {
  const key = `tw-test-${String(connector._id)}`;
  const trig = await enqueue(
    connector,
    {
      event_action: "trigger",
      dedup_key: key,
      payload: {
        summary: "[Threat Watcher] Test event. It resolves at once; nothing needs doing.",
        source: "threat-watcher",
        severity: "info",
        timestamp: new Date().toISOString(),
      },
      client: "Threat Watcher",
    },
    deps
  );
  if (!trig.ok) return { ok: false, error: trig.error };
  const res = await enqueue(connector, { event_action: "resolve", dedup_key: key }, deps);
  return res.ok ? { ok: true } : { ok: false, error: res.error };
}

/** Resolves the alert for a sighting, for example when the customer dismisses it. */
async function resolve(connector, sightingId, deps) {
  const r = await enqueue(
    connector,
    { event_action: "resolve", dedup_key: c.keyFor({ sightingId }) },
    deps
  );
  return r.ok ? { ok: true } : { ok: false, error: r.error };
}

function describe(connector) {
  const region = connector.settings?.region === "eu" ? "EU" : "US";
  return `Events API v2 (${region}) · key ${c.maskSecret(connector.secret)}`;
}

module.exports = { validate, format, send, check, resolve, describe, urlFor, SEVERITY };
