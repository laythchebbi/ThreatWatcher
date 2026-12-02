const net = require("node:net");
const { z } = require("zod");
const { LEAK_SOURCES } = require("../lib/leak-sources");

/*
 * What the MCP tools may return. Tool output lands in a language model's context, so nothing
 * an attacker writes (page HTML, titles, headers, redirect URLs, leak excerpts, leak source
 * URLs, event payloads) ever leaves this module. Spec: 2026-11-29-mcp-server-design.md.
 */

const HOST_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9](?:[a-z0-9-]{0,62}))*$/;
const SELECTOR_RE = /^[a-z0-9._-]{1,63}$/i;
const KIND_RE = /^[a-z_]{1,40}$/;
const FINGERPRINT_RE = /^[0-9A-F:]{2,128}$/i;
const SEVERITIES = ["low", "medium", "high", "critical"];
// Control and format characters: C0/C1 controls, zero-width marks, bidi overrides, BOM.
const INVISIBLE_RE = /[\p{Cc}\p{Cf}]/gu;

/** A hostname in lower case, or null. Trailing root dot is dropped. */
function safeHost(v) {
  if (typeof v !== "string") return null;
  const h = v.trim().toLowerCase().replace(/\.$/, "");
  return HOST_RE.test(h) ? h : null;
}

function safeIp(v) {
  return typeof v === "string" && net.isIP(v) ? v : null;
}

/** Third-party text (registrar, CA issuer): invisible characters removed, spaces folded, clipped. */
function clipText(v, max = 120) {
  if (typeof v !== "string") return null;
  const t = v.replace(INVISIBLE_RE, " ").replace(/\s+/g, " ").trim().slice(0, max);
  return t || null;
}

const iso = (d) => (d ? new Date(d).toISOString() : null);
const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
const bool = (v) => v === true;
const list = (arr, fn, max = 20) =>
  Array.isArray(arr) ? arr.map(fn).filter(Boolean).slice(0, max) : [];
const sev = (s) => (SEVERITIES.includes(s) ? s : "low");

// --- schemas (outputSchema of the tools) -------------------------------------------------

const zDate = z.string().nullable();
const threatSummarySchema = z.object({
  id: z.string(),
  domain: z.string(),
  lookalike: z.string(),
  severity: z.enum(SEVERITIES),
  state: z.string(),
  firstSeenAt: zDate,
  lastSeenAt: zDate,
  similarity: z.number().nullable(),
  punycode: z.boolean(),
  containsBrand: z.boolean(),
  inactive: z.boolean(),
  dns: z.object({ resolves: z.boolean(), a: z.array(z.string()), mx: z.array(z.string()) }),
  infra: z.object({ parked: z.boolean(), cdn: z.boolean() }),
  registeredAt: zDate,
  certFirstIssuedAt: zDate,
  page: z.object({
    status: z.number().nullable(),
    hasPasswordForm: z.boolean(),
    brandTermFound: z.boolean(),
    visualSimilarity: z.number().nullable(),
    fetchedAt: zDate,
  }),
  modelScore: z.number().nullable(),
});

const threatDetailSchema = threatSummarySchema.extend({
  dns: z.object({
    resolves: z.boolean(),
    a: z.array(z.string()),
    mx: z.array(z.string()),
    ns: z.array(z.string()),
  }),
  rdap: z.object({
    registeredAt: zDate,
    registrar: z.string().nullable(),
    defensive: z.boolean(),
    ns: z.array(z.string()),
  }),
  cert: z.object({
    issuer: z.string().nullable(),
    firstIssuedAt: zDate,
    notBefore: zDate,
    fingerprint256: z.string().nullable(),
  }),
  page: threatSummarySchema.shape.page.extend({
    finalHost: z.string().nullable(),
    redirectCount: z.number(),
    fetchFailed: z.boolean(),
  }),
  ml: z.object({ label: z.number().nullable(), score: z.number().nullable() }),
  events: z.array(z.object({ kind: z.string(), severity: z.enum(SEVERITIES), at: zDate })),
});

const postureSchema = z.object({
  domain: z.string(),
  checkedAt: zDate,
  grade: z.string().nullable(),
  spf: z.object({
    present: z.boolean(),
    policy: z.string().nullable(),
    lookups: z.number().nullable(),
  }),
  dmarc: z.object({
    present: z.boolean(),
    policy: z.string().nullable(),
    reportsConfigured: z.boolean(),
  }),
  dkim: z.object({ selectorsFound: z.array(z.string()) }),
  findings: z.array(z.string()),
});

const mentionSchema = z.object({
  id: z.string(),
  domain: z.string(),
  source: z.string(),
  matchedTerms: z.array(z.string()),
  severity: z.enum(SEVERITIES),
  firstSeenAt: zDate,
  lastSeenAt: zDate,
});

const domainSchema = z.object({
  domain: z.string(),
  caseNumber: z.number().nullable(),
  lastWatchedAt: zDate,
  nextWatchAt: zDate,
  baselineDone: z.boolean(),
  postureGrade: z.string().nullable(),
  openThreats: z.number(),
});

// --- shapers ---------------------------------------------------------------------------

/** @param {any} s sighting (lean) @param {string} domainName */
function threatSummary(s, domainName) {
  const dns = s.dns || {};
  const http = s.http || {};
  return {
    id: String(s._id),
    domain: safeHost(domainName) || "",
    lookalike: safeHost(s.lookalike) || "",
    severity: sev(s.severity),
    state: ["open", "dismissed", "ignored"].includes(s.state) ? s.state : "open",
    firstSeenAt: iso(s.firstSeenAt),
    lastSeenAt: iso(s.lastSeenAt),
    similarity: num(s.similarity),
    punycode: bool(s.punycode),
    containsBrand: bool(s.substring),
    inactive: bool(s.inactive),
    dns: { resolves: bool(dns.resolves), a: list(dns.a, safeIp), mx: list(dns.mx, safeHost) },
    infra: { parked: bool(s.infra?.parked), cdn: bool(s.infra?.cdn) },
    registeredAt: iso(s.rdap?.registeredAt),
    certFirstIssuedAt: iso(s.cert?.firstIssuedAt),
    page: {
      status: num(http.status),
      hasPasswordForm: bool(http.hasPasswordForm),
      brandTermFound: bool(http.brandTermFound),
      visualSimilarity: num(http.similarity),
      fetchedAt: iso(http.fetchedAt),
    },
    modelScore: num(s.ml?.score),
  };
}

/** @param {any} s @param {string} domainName @param {any[]} events */
function threatDetail(s, domainName, events = []) {
  const base = threatSummary(s, domainName);
  const dns = s.dns || {};
  const http = s.http || {};
  const fp = typeof s.cert?.fingerprint256 === "string" ? s.cert.fingerprint256 : "";
  return {
    ...base,
    dns: { ...base.dns, ns: list(dns.ns, safeHost) },
    rdap: {
      registeredAt: iso(s.rdap?.registeredAt),
      registrar: clipText(s.rdap?.registrar),
      defensive: bool(s.rdap?.defensive),
      ns: list(s.rdap?.ns, safeHost),
    },
    cert: {
      issuer: clipText(s.cert?.issuer),
      firstIssuedAt: iso(s.cert?.firstIssuedAt),
      notBefore: iso(s.cert?.notBefore),
      fingerprint256: FINGERPRINT_RE.test(fp) ? fp : null,
    },
    page: {
      ...base.page,
      finalHost: safeHost(http.finalHost),
      redirectCount: Array.isArray(http.redirects) ? http.redirects.length : 0,
      fetchFailed: Boolean(http.error),
    },
    ml: { label: num(s.ml?.label), score: num(s.ml?.score) },
    events: events
      .filter((e) => KIND_RE.test(String(e.kind)))
      .map((e) => ({ kind: e.kind, severity: sev(e.severity), at: iso(e.at) })),
  };
}

/** @param {any} d domain (lean) */
function postureOf(d) {
  const p = d.posture || {};
  const findings = Array.isArray(p.findings) ? p.findings.map((f) => clipText(f, 200)) : [];
  return {
    domain: safeHost(d.name) || "",
    checkedAt: iso(p.checkedAt),
    grade: typeof p.grade === "string" && /^[A-F]$/.test(p.grade) ? p.grade : null,
    spf: {
      present: bool(p.spf?.present),
      policy: clipText(p.spf?.policy, 20),
      lookups: num(p.spf?.lookups),
    },
    dmarc: {
      present: bool(p.dmarc?.present),
      policy: clipText(p.dmarc?.policy, 20),
      reportsConfigured: Boolean(p.dmarc?.rua),
    },
    dkim: {
      selectorsFound: list(p.dkim?.selectorsFound, (x) =>
        typeof x === "string" && SELECTOR_RE.test(x) ? x : null
      ),
    },
    // Our own sentences, written by services/watch/posture.js.
    findings: findings.filter(Boolean),
  };
}

/**
 * @param {any} m mention (lean) @param {string} domainName
 * @param {string[]} allowedTerms the user's own terms; matched terms outside them are dropped
 */
function mentionSummary(m, domainName, allowedTerms) {
  const allowed = new Set(allowedTerms.map((t) => String(t).toLowerCase()));
  return {
    id: String(m._id),
    domain: safeHost(domainName) || "",
    source: LEAK_SOURCES.includes(m.source) ? m.source : "darkweb",
    matchedTerms: list(m.matchedTerms, (t) =>
      typeof t === "string" && allowed.has(t.toLowerCase()) ? clipText(t, 60) : null
    ),
    severity: sev(m.severity),
    firstSeenAt: iso(m.firstSeenAt),
    lastSeenAt: iso(m.lastSeenAt),
  };
}

module.exports = {
  safeHost,
  safeIp,
  clipText,
  threatSummary,
  threatDetail,
  postureOf,
  mentionSummary,
  SEVERITIES,
  schemas: {
    threatSummary: threatSummarySchema,
    threatDetail: threatDetailSchema,
    posture: postureSchema,
    mention: mentionSchema,
    domain: domainSchema,
  },
};
