"use strict";
// Pure helpers that decide which reference and link a customer may see for a
// stored dark web item. Onion addresses never leave the server.

const { createHash } = require("node:crypto");

const REDACTION = "[onion address]";
// A v3 (56) or v2 (16) base32 label.
const ADDRESS_LABEL = /^(?:[a-z2-7]{56}|[a-z2-7]{16})$/i;
// A dot between host labels, plain or defanged: ".", "[.]", "(.)", or " ." before "onion".
const SEPARATOR = /(\.|\[\.\]|\(\.\)|\s+\.)/;
// A maximal run of host labels joined by separators. Each label is greedy and a separator
// never starts with a label character, so the scan stays linear on any input.
const LABEL_RUN = /[a-z0-9-]+(?:(?:\.|\[\.\]|\(\.\)|\s+\.(?=onion(?![a-z0-9-])))[a-z0-9-]+)*/gi;
// A bare v3 address: 56 base32 characters, the last always "d" (version 3).
const BARE_V3 = /(?<![a-z0-9-])[a-z2-7]{55}d(?![a-z0-9-])/gi;

/**
 * The whole run when it names an onion host: a host whose last label is onion, or an
 * address label followed by onion behind any separator (defanged forms and Tor2web
 * gateway hosts such as `<address>.onion.ly`).
 * @param {string} run
 */
function redactRun(run) {
  const parts = run.split(SEPARATOR);
  // Labels sit at even indexes, separators at odd ones.
  for (let i = 0; i + 2 < parts.length; i += 2) {
    if (parts[i + 2].toLowerCase() !== "onion") continue;
    if (ADDRESS_LABEL.test(parts[i])) return REDACTION;
    if (i + 2 === parts.length - 1 && parts[i + 1] === ".") return REDACTION;
  }
  return run;
}

/**
 * @typedef {object} DarkwebItem
 * @property {"ransomlook"|"telegram"|"web"|"onion"} [sourceKind]
 * @property {string} [pageUrl]
 * @property {string} [title]
 * @property {string} [body]
 * @property {string} [group]
 * @property {string} [channel]
 */

/** @param {string} s */
function sha16(s) {
  return createHash("sha256").update(String(s)).digest("hex").slice(0, 16);
}

/**
 * True for an .onion host and for a gateway host that carries an onion address
 * (`<address>.onion.ly`).
 * @param {string} host
 */
function isOnionHost(host) {
  const h = String(host || "");
  if (/\.onion\.*$/i.test(h)) return true;
  const labels = h.toLowerCase().split(".");
  return labels.some((l, i) => labels[i + 1] === "onion" && ADDRESS_LABEL.test(l));
}

/** @param {string | null | undefined} text */
function redactOnion(text) {
  if (text == null) return "";
  return String(text).replace(LABEL_RUN, redactRun).replace(BARE_V3, REDACTION);
}

/** @param {DarkwebItem} page */
function itemRef(page) {
  const hashed = `onion:${sha16(page.pageUrl || "")}`;
  switch (page.sourceKind) {
    case "telegram":
    case "web": {
      const url = page.pageUrl || "";
      // No ref may ever carry an onion address, in the host, path or query.
      return redactOnion(url) !== url ? hashed : url;
    }
    case "ransomlook":
      return `ransomlook:${page.group || ""}:${sha16(page.title || "")}`;
    default:
      return hashed;
  }
}

/**
 * @param {string | undefined} url
 * @returns {string | null} the URL when it is http(s) and not an onion host
 */
function clearnetUrl(url) {
  try {
    const u = new URL(String(url));
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    if (isOnionHost(u.hostname)) return null;
    u.username = "";
    u.password = "";
    return u.href;
  } catch {
    return null;
  }
}

/**
 * @param {DarkwebItem} page
 * @returns {string | null}
 */
function itemLink(page) {
  switch (page.sourceKind) {
    case "telegram":
    case "web": {
      const url = String(page.pageUrl || "");
      return redactOnion(url) !== url ? null : clearnetUrl(url);
    }
    case "ransomlook":
      return page.group
        ? `https://www.ransomlook.io/group/${encodeURIComponent(page.group)}`
        : null;
    default:
      return null;
  }
}

/**
 * @param {DarkwebItem} page
 * @returns {"ransomware"|"telegram"|"web"|"onion"|"darkweb"}
 */
function mentionSourceFor(page) {
  switch (page.sourceKind) {
    case "ransomlook":
      return "ransomware";
    case "telegram":
    case "web":
    case "onion":
      return page.sourceKind;
    default:
      return "darkweb";
  }
}

module.exports = { isOnionHost, redactOnion, itemRef, itemLink, mentionSourceFor };
