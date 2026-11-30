"use strict";
// Web reader: an operator-added public page plus a capped number of same-host
// links, text only. Every request goes through the SSRF guard.

const cheerio = require("cheerio");
const { fetchGuarded } = require("../../watch/http");
const { buckets: defaultBuckets } = require("../../watch/providers");
const { itemRef, itemLink, isOnionHost } = require("../refs");
const { robotsAllows } = require("../robots");

const USER_AGENT = "ThreatWatcher/2 (brand monitoring)";
const BODY_CAP = 2 * 1024 * 1024;
const LINK_CAP = 20;
const SKIP_EXT =
  /\.(?:zip|rar|7z|tar|gz|tgz|exe|msi|dll|apk|iso|img|bin|pdf|docx?|xlsx?|csv|txt|sql|json|db)$/i;

/**
 * Visible text, title and absolute links of an HTML page.
 * @param {string} html
 * @param {string} [baseUrl] resolves relative links; without it only absolute ones are kept
 * @returns {{ title: string, body: string, links: string[] }}
 */
function pageText(html, baseUrl) {
  const $ = cheerio.load(html);
  $("script, style, noscript").remove();
  const title = $("title").first().text().replace(/\s+/g, " ").trim();
  const links = [];
  $("a[href]").each((_, a) => {
    try {
      const u = baseUrl
        ? new URL($(a).attr("href") || "", baseUrl)
        : new URL($(a).attr("href") || "");
      links.push(u.href);
    } catch {
      /* not a URL */
    }
  });
  $("title").remove();
  return { title, body: $("body").text().replace(/\s+/g, " ").trim(), links };
}

/**
 * Same-host http(s) pages worth reading: no hash links, no files, unique, first `cap`.
 * @param {URL} base
 * @param {string | string[]} hrefs
 * @param {number} cap
 * @returns {string[]}
 */
function followable(base, hrefs, cap) {
  const out = [];
  const seen = new Set();
  for (const href of [].concat(/** @type {any} */ (hrefs))) {
    if (out.length >= cap) break;
    let u;
    try {
      u = new URL(String(href), base);
    } catch {
      continue;
    }
    if (u.protocol !== "https:" && u.protocol !== "http:") continue;
    if (u.host !== base.host || u.hash || String(href).includes("#")) continue;
    if (SKIP_EXT.test(u.pathname)) continue;
    if (seen.has(u.href)) continue;
    seen.add(u.href);
    out.push(u.href);
  }
  return out;
}

/**
 * @param {string} pageUrl
 * @param {{ title: string, body: string }} t
 */
function toItem(pageUrl, t) {
  const page = { sourceKind: /** @type {const} */ ("web"), pageUrl, title: t.title, body: t.body };
  return { ...page, ref: itemRef(page), link: itemLink(page) };
}

/**
 * @param {object} source `{ url }` of an https page
 * @param {{ fetchImpl?: Function, resolver?: object, buckets?: { web: { take: () => Promise<any> } }, now?: () => number, robotsCache?: Map<string, any> }} [deps]
 * @returns {Promise<{ items: object[], error: string | null, status?: number }>}
 */
async function read(
  source,
  { fetchImpl, resolver, buckets = defaultBuckets, now, robotsCache } = {}
) {
  let seed;
  try {
    seed = new URL(String(/** @type {any} */ (source)?.url));
  } catch {
    return { items: [], error: "bad_url" };
  }
  if (isOnionHost(seed.hostname)) return { items: [], error: "onion_host" };
  if (seed.protocol !== "https:") return { items: [], error: "bad_scheme" };
  seed.hash = "";

  /** @param {string} url */
  const get = async (url) => {
    await buckets.web.take();
    return fetchGuarded(url, {
      fetchImpl,
      resolver,
      accept: "text/html",
      userAgent: USER_AGENT,
      bodyCap: BODY_CAP,
      timeoutMs: 15_000,
    });
  };

  const robotsOpts = { fetchImpl, resolver, now, cache: robotsCache };
  if (!(await robotsAllows(seed.href, robotsOpts)))
    return { items: [], error: "robots_disallowed" };

  const res = await get(seed.href);
  if (res.error) return { items: [], error: res.error };
  if (res.status === 429) return { items: [], error: "rate_limited", status: 429 };
  if (res.status !== null && res.status >= 300 && res.status < 400) {
    return { items: [], error: `redirect_${res.status}`, status: res.status };
  }
  if (res.status !== 200) return { items: [], error: `http_${res.status}`, status: res.status };

  const first = pageText(res.text, seed.href);
  const items = [toItem(seed.href, first)];
  const targets = followable(seed, first.links, LINK_CAP + 1).filter((u) => u !== seed.href);
  for (const url of targets.slice(0, LINK_CAP)) {
    if (!(await robotsAllows(url, robotsOpts))) continue;
    const r = await get(url);
    if (r.error || r.status !== 200) continue;
    items.push(toItem(url, pageText(r.text, url)));
  }
  return { items, error: null };
}

module.exports = { read, pageText, followable, USER_AGENT };
