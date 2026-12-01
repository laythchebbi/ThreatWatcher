const { domainToUnicode } = require("node:url");
const { leakSourceLabel } = require("./leak-sources");
const { LEVELS } = require("../services/watch/severity");

/** Plain-language names for event kinds; the codes stay in the data. */
const EVENT_LABELS = {
  new_lookalike: "Lookalike registered",
  dns_live: "Now resolves in DNS",
  mx_live: "Can receive mail (MX)",
  infra_changed: "Infrastructure changed",
  gone: "Stopped resolving",
  cert_issued: "TLS certificate issued",
  page_live: "Web page went live",
  page_mimics_login: "Login page copy is live",
  page_clickfix: "Paste-and-run lure (ClickFix)",
  posture_weak: "Your email posture is weak",
  leak_mention: "Mentioned in a leak",
  brand_subdomain: "Brand under another domain",
  mail_ready: "Ready to send mail",
  ...require("../services/watch/integrity/labels").INTEGRITY_EVENT_LABELS,
  clone_beacon: "Login page copy loaded our beacon",
  clone_beacon_flood: "Beacon flooded with new hosts",
  code_lookalike: "Lookalike code account or package",
  ai_answer_host: "Named by an AI assistant",
  ai_answer_phone: "AI assistant gave a new number",
  mail_reached: "Mail reached staff",
};

/** Mail providers named by the mail-ready signals. */
const MAIL_PROVIDER_LABELS = {
  google: "Google",
  microsoft: "Microsoft 365",
  sendgrid: "SendGrid",
  ses: "Amazon SES",
  mailgun: "Mailgun",
};

const CHANGED_LABELS = { a: "A record", mx: "MX", ns: "name servers" };

/** "2026-10-31 17:27" in UTC; pages say "UTC" once in the header or column. */
function fmtTime(d) {
  return d ? new Date(d).toISOString().slice(0, 16).replace("T", " ") : "—";
}

function fmtDate(d) {
  return d ? new Date(d).toISOString().slice(0, 10) : "—";
}

/** Higher is worse: critical 3 … low 0, unknown -1. */
const sevRank = (s) => LEVELS.indexOf(s);

const byWorst = (a, b) => sevRank(b.severity) - sevRank(a.severity);

/** "TARGET 01": a domain's case number, two digits until it needs three. */
const caseLabel = (n) => `TARGET ${String(n).padStart(2, "0")}`;

/** "TW-E5E9": a short file number from the last four hex characters of the id. */
const fileNo = (id) => `TW-${String(id).slice(-4).toUpperCase()}`;

/** "22:14Z": hours and minutes in UTC. */
const zuluNow = (d = new Date()) => `${d.toISOString().slice(11, 16)}Z`;

module.exports = {
  leakSourceLabel,
  caseLabel,
  fileNo,
  zuluNow,
  fmtTime,
  fmtDate,
  sevRank,
  byWorst,
  eventLabel: (kind) => EVENT_LABELS[kind] || kind,
  mailProviderLabel: (id) => MAIL_PROVIDER_LABELS[id] || id,
  changedLabel: (keys) => (keys || []).map((k) => CHANGED_LABELS[k] || k).join(", "),
  sevLabel: (s) => (s ? s[0].toUpperCase() + s.slice(1) : ""),
  // An IDN lookalike shows its Unicode form next to the punycode.
  unicodeOf: (name) => {
    const u = domainToUnicode(name);
    return u && u !== name ? u : "";
  },
};
