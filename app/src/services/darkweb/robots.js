"use strict";
// robots.txt for the web reader: `User-agent: *` Disallow prefixes only.
// One fetch per host per 24 hours; a missing or failing robots.txt allows.

const { fetchGuarded } = require("../watch/http");

const TTL_MS = 24 * 3600 * 1000;
const USER_AGENT = "ThreatWatcher/2 (brand monitoring)";

/** @type {Map<string, { at: number, disallow: string[] }>} */
const defaultCache = new Map();

/**
 * @param {string} text
 * @returns {string[]} Disallow prefixes of the `*` group
 */
function parseDisallow(text) {
  const out = [];
  let inGroup = false;
  let lastWasAgent = false;
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.replace(/#.*/, "").trim();
    if (!line) continue;
    const i = line.indexOf(":");
    if (i < 0) continue;
    const key = line.slice(0, i).trim().toLowerCase();
    const value = line.slice(i + 1).trim();
    if (key === "user-agent") {
      inGroup = lastWasAgent ? inGroup || value === "*" : value === "*";
      lastWasAgent = true;
      continue;
    }
    lastWasAgent = false;
    if (key === "disallow" && inGroup && value) out.push(value);
  }
  return out;
}

/**
 * @param {string} url
 * @param {{ fetchImpl?: Function, resolver?: object, now?: () => number, cache?: Map<string, { at: number, disallow: string[] }> }} [opts]
 * @returns {Promise<boolean>}
 */
async function robotsAllows(
  url,
  { fetchImpl, resolver, now = Date.now, cache = defaultCache } = {}
) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return true;
  }
  const t = now();
  let entry = cache.get(u.host);
  if (!entry || t - entry.at >= TTL_MS) {
    const res = await fetchGuarded(`${u.protocol}//${u.host}/robots.txt`, {
      fetchImpl,
      resolver,
      accept: "text/plain",
      userAgent: USER_AGENT,
      bodyCap: 512 * 1024,
      timeoutMs: 10_000,
    });
    entry = { at: t, disallow: !res.error && res.status === 200 ? parseDisallow(res.text) : [] };
    cache.set(u.host, entry);
  }
  const target = u.pathname + u.search;
  return !entry.disallow.some((p) => target.startsWith(p));
}

module.exports = { robotsAllows, parseDisallow };
