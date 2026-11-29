const net = require("node:net");
const Sighting = require("../../models/sighting");

const MAX_INPUT = 2048;
const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/**
 * What counts as a known impostor until triage (feature 7) adds an explicit confirmation:
 * an open sighting at high or critical severity. Inactive ones still count.
 */
const IMPOSTOR_QUERY = { state: "open", severity: { $in: ["high", "critical"] } };

/**
 * Lowercase, punycode, no trailing dot; null unless it is a public-looking DNS name.
 * @param {string} raw
 * @returns {string|null}
 */
function normaliseHost(raw) {
  const h = String(raw || "").trim();
  if (!h || h.length > 253 || /[\s/?#@:\\[\]]/.test(h)) return null;
  let host;
  try {
    host = new URL(`http://${h}`).hostname;
  } catch {
    return null;
  }
  host = host.replace(/\.$/, "");
  if (net.isIP(host)) return null;
  const labels = host.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL.test(l))) return null;
  if (/^\d+$/.test(labels[labels.length - 1])) return null;
  return host;
}

/** True when `host` is `domain` or one of its subdomains. */
function hostMatches(host, domain) {
  return host === domain || host.endsWith(`.${domain}`);
}

/** Every suffix of a host that is still a name: a.b.c.com → a.b.c.com, b.c.com, c.com. */
function hostSuffixes(host) {
  const labels = host.split(".");
  const out = [];
  for (let i = 0; i < labels.length - 1; i++) out.push(labels.slice(i).join("."));
  return out;
}

/**
 * Digits of a phone number, 7 to 15 of them, with a leading 00 read as +. Null otherwise.
 * @param {string} raw
 */
function phoneDigits(raw) {
  const s = String(raw || "").trim();
  if (!/^\+?[\d\s().-]+$/.test(s)) return null;
  let d = s.replace(/\D/g, "");
  if (!s.startsWith("+") && d.startsWith("00")) d = d.slice(2);
  return d.length >= 7 && d.length <= 15 ? d : null;
}

/**
 * Equal digits, or the longer is a 1 to 3 digit country code plus the shorter, which may have
 * one national trunk 0 in front (01 23 45 67 89 vs +33 1 23 45 67 89). The shorter side keeps at
 * least 7 digits.
 */
function phonesMatch(a, b) {
  if (a === b) return true;
  const [short, long] = a.length <= b.length ? [a, b] : [b, a];
  for (const s of short.startsWith("0") ? [short, short.slice(1)] : [short]) {
    const extra = long.length - s.length;
    if (s.length >= 7 && extra >= 1 && extra <= 3 && long.endsWith(s)) return true;
  }
  return false;
}

/**
 * What the visitor pasted: an email address, a phone number, or a URL or bare host.
 * @param {string} input
 * @returns {{ kind: "email"|"phone"|"url", subject: string } | { error: "invalid"|"ip" }}
 */
function classify(input) {
  const s = String(input || "").trim();
  if (!s || s.length > MAX_INPUT) return { error: "invalid" };

  if (/^\+?[\d\s().-]+$/.test(s)) {
    const d = phoneDigits(s);
    return d ? { kind: "phone", subject: d } : { error: "invalid" };
  }

  if (s.includes("@") && !s.includes("://")) {
    const inner = (s.match(/<([^<>]+)>\s*$/) || [null, s])[1].replace(/^mailto:/i, "");
    const host = normaliseHost(inner.slice(inner.lastIndexOf("@") + 1));
    return host ? { kind: "email", subject: host } : { error: "invalid" };
  }

  let withScheme = s;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    if (!/^https?:\/\//i.test(s)) return { error: "invalid" };
  } else if (/^[a-z][a-z0-9+-]*:/i.test(s)) {
    return { error: "invalid" }; // javascript:, data:, localhost:3000 …
  } else {
    withScheme = `http://${s}`;
  }
  let hostname;
  try {
    hostname = new URL(withScheme).hostname;
  } catch {
    return { error: "invalid" };
  }
  const bare = hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (net.isIP(bare)) return { error: "ip" };
  const host = normaliseHost(bare);
  return host ? { kind: "url", subject: host } : { error: "invalid" };
}

/**
 * The verdict for one input on one customer's page. Owned wins over impostor.
 * @param {{ userId: any, ownedDomains?: string[], ownedPhones?: string[], impostorPhones?: string[] }} page
 * @param {string} input
 * @returns {Promise<{ error: string } | { kind: string, subject: string, verdict: "ours"|"impostor"|"unknown" }>}
 */
async function lookup(page, input) {
  const c = classify(input);
  if ("error" in c) return c;
  /** @type {"ours"|"impostor"|"unknown"} */
  let verdict = "unknown";
  if (c.kind === "phone") {
    const digits = (list) => (list || []).map(phoneDigits).filter(Boolean);
    if (digits(page.ownedPhones).some((p) => phonesMatch(p, c.subject))) verdict = "ours";
    else if (digits(page.impostorPhones).some((p) => phonesMatch(p, c.subject)))
      verdict = "impostor";
  } else if ((page.ownedDomains || []).some((d) => hostMatches(c.subject, d))) {
    verdict = "ours";
  } else {
    const hit = await Sighting.exists({
      userId: page.userId,
      lookalike: { $in: hostSuffixes(c.subject) },
      ...IMPOSTOR_QUERY,
    });
    if (hit) verdict = "impostor";
  }
  return { kind: c.kind, subject: c.subject, verdict };
}

module.exports = {
  IMPOSTOR_QUERY,
  MAX_INPUT,
  classify,
  normaliseHost,
  hostMatches,
  hostSuffixes,
  phoneDigits,
  phonesMatch,
  lookup,
};
