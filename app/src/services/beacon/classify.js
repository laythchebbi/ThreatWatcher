// Pure helpers for the clone beacon: where a load came from and what that host is.
const net = require("node:net");
const { domainToASCII } = require("node:url");

const MAX_ALLOWED = 50;
const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

// Hosts that frame or copy pages for legitimate reasons: counted, never alerted on.
const BENIGN_SUFFIXES = ["translate.goog"];
const BENIGN_EXACT = new Set([
  "webcache.googleusercontent.com",
  "web.archive.org",
  "archive.ph",
  "archive.today",
  "archive.is",
]);
const LOCAL_SUFFIXES = ["localhost", "local", "test"];

const first = (v) => (Array.isArray(v) ? v[0] : v);

/**
 * The host a beacon load says it came from: Origin when usable, else Referer.
 * @returns {string|null} null when no source was sent (or it was not a web page),
 *   "" when a source was sent but does not parse
 */
function sourceHost(headers) {
  const origin = first(headers.origin);
  const referer = first(headers.referer);
  const raw = origin && origin !== "null" ? origin : referer;
  if (!raw) return null;
  let url;
  try {
    url = new URL(String(raw));
  } catch {
    return "";
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  return url.hostname.toLowerCase().replace(/\.$/, "");
}

/** The origin ("https://host:port") of the same header sourceHost read, or null. */
function sourceOrigin(headers) {
  const origin = first(headers.origin);
  const raw = origin && origin !== "null" ? origin : first(headers.referer);
  try {
    const o = new URL(String(raw)).origin;
    return o === "null" ? null : o;
  } catch {
    return null;
  }
}

const isHostname = (h) =>
  h.length <= 253 && h.includes(".") && h.split(".").every((l) => LABEL.test(l));

function isLocalIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  const v6 = ip.toLowerCase();
  return v6 === "::1" || v6 === "::" || /^f[cd]/.test(v6) || /^fe[89ab]/.test(v6);
}

const endsWithLabel = (host, suffix) => host === suffix || host.endsWith(`.${suffix}`);

/**
 * @param {string|null} host from sourceHost()
 * @param {string[]} allowed entries like "acme.com" or "*.acme.com"
 * @returns {"allowed"|"local"|"benign"|"foreign"|"none"|"invalid"}
 */
function classify(host, allowed) {
  if (host === null || host === undefined) return "none";
  const bare = host.replace(/^\[|\]$/g, "");
  if (net.isIP(bare)) return isLocalIp(bare) ? "local" : "foreign";
  if (host === "localhost" || LOCAL_SUFFIXES.some((s) => host.endsWith(`.${s}`))) return "local";
  if (!isHostname(host)) return "invalid";
  for (const entry of allowed) {
    if (entry.startsWith("*.")) {
      if (host.endsWith(entry.slice(1))) return "allowed";
    } else if (host === entry) return "allowed";
  }
  if (BENIGN_EXACT.has(host) || BENIGN_SUFFIXES.some((s) => endsWithLabel(host, s)))
    return "benign";
  return "foreign";
}

/**
 * Parse the allowed-host text area: one host per line, "*." prefix for subdomains.
 * @param {string} text
 * @returns {{ ok: true, hosts: string[] } | { ok: false, message: string }}
 */
function normaliseAllowed(text) {
  const lines = String(text || "")
    .split(/[\r\n,]+/)
    .map((l) => l.trim().toLowerCase())
    .filter(Boolean);
  if (!lines.length) return { ok: false, message: "List at least one host." };
  const hosts = [];
  for (const line of lines) {
    const wild = line.startsWith("*.");
    const ascii = domainToASCII(wild ? line.slice(2) : line);
    if (!ascii || !isHostname(ascii) || ascii.includes("*"))
      return {
        ok: false,
        message: `"${line}" is not a host name. Use login.example.com or *.example.com.`,
      };
    const entry = wild ? `*.${ascii}` : ascii;
    if (!hosts.includes(entry)) hosts.push(entry);
  }
  if (hosts.length > MAX_ALLOWED)
    return { ok: false, message: `Keep the list to ${MAX_ALLOWED} hosts.` };
  return { ok: true, hosts };
}

const defaultAllowed = (name) => [name, `*.${name}`];

module.exports = {
  sourceHost,
  sourceOrigin,
  classify,
  normaliseAllowed,
  defaultAllowed,
  MAX_ALLOWED,
};
