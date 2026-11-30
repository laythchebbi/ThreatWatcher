"use strict";
// Pure helpers that decide which reference and link a customer may see for a
// stored dark web item. Onion addresses never leave the server.

const { createHash } = require("node:crypto");

const REDACTION = "[onion address]";
// A run of host labels ending in .onion, subdomains included.
const ONION_HOST = /(?<![a-z0-9-])(?:[a-z0-9-]+\.)+onion(?![a-z0-9-])(?!\.[a-z0-9-])/gi;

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

/** @param {string} host */
function isOnionHost(host) {
  return /\.onion\.*$/i.test(String(host || ""));
}

/** @param {string | null | undefined} text */
function redactOnion(text) {
  if (text == null) return "";
  return String(text).replace(ONION_HOST, REDACTION);
}

/** @param {DarkwebItem} page */
function itemRef(page) {
  const hashed = `onion:${sha16(page.pageUrl || "")}`;
  switch (page.sourceKind) {
    case "telegram":
    case "web": {
      const url = page.pageUrl || "";
      // No ref may ever carry an onion address.
      return clearnetUrl(url) === null && /\.onion(?![a-z0-9-])/i.test(url) ? hashed : url;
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
    case "web":
      return clearnetUrl(page.pageUrl);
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
