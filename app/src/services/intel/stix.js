const crypto = require("crypto");

/**
 * STIX 2.1 objects for the Sentinel push and the TAXII collection (spec
 * 2026-11-29-sentinel-taxii-design.md). Every object is TLP:AMBER.
 */

// Project namespace for UUIDv5 SDO ids. STIX forbids the SCO namespace for this use.
const NAMESPACE = "5e1a0c3e-7b2d-4f6a-9c1e-2d8b4a7f0c11";

/** TLP:AMBER exactly as STIX 2.1 section 7.2.1.4 defines it. */
const TLP_AMBER = Object.freeze({
  type: "marking-definition",
  spec_version: "2.1",
  id: "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
  created: "2017-01-20T00:00:00.000Z",
  definition_type: "tlp",
  name: "TLP:AMBER",
  definition: Object.freeze({ tlp: "amber" }),
});

const SEVERITY_RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const CONFIDENCE = { low: 30, medium: 50, high: 70, critical: 85 };
const PRODUCER_CREATED = "2026-11-29T00:00:00.000Z";

/** RFC 4122 version 5 UUID (SHA-1 over namespace bytes + name). */
function uuidv5(namespace, name) {
  const ns = Buffer.from(namespace.replace(/-/g, ""), "hex");
  const hash = crypto.createHash("sha1").update(ns).update(String(name), "utf8").digest();
  const b = Buffer.from(hash.subarray(0, 16));
  b[6] = (b[6] & 0x0f) | 0x50;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** STIX timestamp: UTC, "Z", millisecond precision. */
function stixTime(date) {
  return new Date(date).toISOString();
}

/** @param {string} sev @param {string} min */
function meetsMin(sev, min) {
  return (SEVERITY_RANK[sev] ?? -1) >= (SEVERITY_RANK[min] ?? 0);
}

/** The identity every object names as its creator. */
function producerIdentity() {
  return {
    type: "identity",
    spec_version: "2.1",
    id: `identity--${uuidv5(NAMESPACE, "producer")}`,
    created: PRODUCER_CREATED,
    modified: PRODUCER_CREATED,
    name: "Threat Watcher",
    description: "Lookalike domain and brand threat monitoring.",
    identity_class: "system",
    object_marking_refs: [TLP_AMBER.id],
  };
}

/** STIX pattern for one domain name; quotes and backslashes escaped per the patterning grammar. */
function domainPattern(name) {
  const v = String(name).replace(/\\/g, "\\\\").replace(/'/g, "\\'");
  return `[domain-name:value = '${v}']`;
}

function indicatorId(userId, sightingId) {
  return `indicator--${uuidv5(NAMESPACE, `${userId}:${sightingId}`)}`;
}

function describe(sighting, domain) {
  const caseNo = domain.target ? ` (case ${String(domain.target).padStart(2, "0")})` : "";
  const parts = [`Lookalike of ${domain.name}${caseNo}, severity ${sighting.severity}.`];
  const a = sighting.dns?.a || [];
  if (a.length) parts.push(`Resolves to ${a.slice(0, 5).join(", ")}.`);
  if ((sighting.dns?.mx || []).length) parts.push("Has mail servers (MX).");
  if (sighting.http?.hasPasswordForm) parts.push("Serves a page with a password form.");
  if (sighting.rdap?.registrar) parts.push(`Registrar: ${sighting.rdap.registrar}.`);
  return parts.join(" ");
}

/**
 * One indicator for one lookalike.
 * @param {{ userId: any, sighting: any, domain: { name: string, target?: number },
 *   created: Date|string, modified: Date|string, validUntil?: Date|string }} args
 */
function indicatorFor({ userId, sighting, domain, created, modified, validUntil }) {
  const sev = sighting.severity || "low";
  const form = Boolean(sighting.http?.hasPasswordForm);
  const mail = (sighting.dns?.mx || []).length > 0;
  const labels = ["lookalike-domain", `severity-${sev}`];
  if (form) labels.push("credential-form");
  if (mail) labels.push("mail-ready");
  const validFrom = stixTime(sighting.firstSeenAt || created);
  /** @type {Record<string, any>} */
  const ind = {
    type: "indicator",
    spec_version: "2.1",
    id: indicatorId(userId, sighting._id),
    created: stixTime(created),
    modified: stixTime(modified),
    created_by_ref: producerIdentity().id,
    name: `Lookalike domain ${sighting.lookalike}`,
    description: describe(sighting, domain),
    indicator_types: [form || meetsMin(sev, "high") ? "malicious-activity" : "anomalous-activity"],
    pattern: domainPattern(sighting.lookalike),
    pattern_type: "stix",
    pattern_version: "2.1",
    valid_from: validFrom,
    confidence: CONFIDENCE[sev] ?? CONFIDENCE.low,
    labels,
    lang: "en",
    object_marking_refs: [TLP_AMBER.id],
  };
  if (validUntil) {
    // valid_until MUST be later than valid_from.
    const until = Math.max(new Date(validUntil).getTime(), Date.parse(validFrom) + 1);
    ind.valid_until = stixTime(until);
  }
  return ind;
}

/** Stable JSON: keys sorted at every level. */
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

/** Content hash over everything except created and modified: a change means a new version. */
function fingerprint(obj) {
  const { created: _c, modified: _m, ...rest } = obj;
  return crypto.createHash("sha256").update(canonical(rest)).digest("hex");
}

module.exports = {
  NAMESPACE,
  TLP_AMBER,
  CONFIDENCE,
  SEVERITY_RANK,
  uuidv5,
  stixTime,
  meetsMin,
  producerIdentity,
  domainPattern,
  indicatorId,
  indicatorFor,
  fingerprint,
  canonical,
};
