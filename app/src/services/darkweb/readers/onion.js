"use strict";
// Onion reader: an operator-added .onion page plus a capped number of same-host
// links, fetched through a Tor SOCKS proxy. The proxy resolves the host name, so
// there is no local DNS step and no SSRF resolver here. Text only.

const { fetch: undiciFetch, Socks5ProxyAgent } = require("undici");
const { env } = require("../../../config");
const { readCapped } = require("../../watch/http");
const { buckets: defaultBuckets } = require("../../watch/providers");
const { itemRef, itemLink, isOnionHost } = require("../refs");
const { pageText, followable } = require("./web");

const USER_AGENT = "ThreatWatcher/2 (brand monitoring)";
const BODY_CAP = 2 * 1024 * 1024;
const TIMEOUT_MS = 60_000;
const LINK_CAP = 10;

/** @type {{ url: string, agent: object } | null} */
let shared = null;

/**
 * undici only takes socks5:// or socks://. Its SOCKS agent always hands the host name
 * to the proxy, so socks5h:// (proxy-side DNS, the usual Tor spelling) means the same.
 * @param {string} url
 */
function torProxyUrl(url) {
  return String(url).replace(/^socks5h:/i, "socks5:");
}

/** One proxy agent per configured URL. */
function torDispatcher() {
  const url = env.TOR_SOCKS_URL;
  if (!url) return null;
  if (!shared || shared.url !== url) {
    shared = { url, agent: new Socks5ProxyAgent(torProxyUrl(url)) };
  }
  return shared.agent;
}

/**
 * @param {string} url
 * @param {{ fetchImpl: Function, dispatcher: object }} deps
 * @returns {Promise<{ status: number | null, text: string, error?: string }>}
 */
async function fetchOnion(url, { fetchImpl, dispatcher }) {
  try {
    const res = await fetchImpl(url, {
      redirect: "manual",
      headers: { "User-Agent": USER_AGENT, Accept: "text/html" },
      signal: AbortSignal.timeout(TIMEOUT_MS),
      dispatcher,
    });
    const { text } = await readCapped(res, BODY_CAP);
    return { status: res.status, text };
  } catch (err) {
    return { status: null, text: "", error: err.code || err.name || String(err.message) };
  }
}

/**
 * @param {string} pageUrl
 * @param {{ title: string, body: string }} t
 */
function toItem(pageUrl, t) {
  const page = {
    sourceKind: /** @type {const} */ ("onion"),
    pageUrl,
    title: t.title,
    body: t.body,
  };
  return { ...page, ref: itemRef(page), link: itemLink(page) };
}

/**
 * @param {object} source `{ url }` of an .onion page
 * @param {{ fetchImpl?: Function, dispatcher?: object, buckets?: { onion: { take: () => Promise<any> } } }} [deps]
 * @returns {Promise<{ items: object[], error: string | null, status?: number }>}
 */
async function read(
  source,
  { fetchImpl = undiciFetch, dispatcher, buckets = defaultBuckets } = {}
) {
  let seed;
  try {
    seed = new URL(String(/** @type {any} */ (source)?.url));
  } catch {
    return { items: [], error: "bad_url" };
  }
  if (!isOnionHost(seed.hostname)) return { items: [], error: "not_onion" };
  if (seed.protocol !== "http:" && seed.protocol !== "https:")
    return { items: [], error: "bad_scheme" };
  const agent = dispatcher || torDispatcher();
  if (!agent) return { items: [], error: "tor_not_configured" };
  seed.hash = "";

  /** @param {string} url */
  const get = async (url) => {
    await buckets.onion.take();
    return fetchOnion(url, { fetchImpl, dispatcher: agent });
  };

  const res = await get(seed.href);
  if (res.error) return { items: [], error: res.error };
  if (res.status !== null && res.status >= 300 && res.status < 400) {
    return { items: [], error: `redirect_${res.status}`, status: res.status };
  }
  if (res.status !== 200) return { items: [], error: `http_${res.status}`, status: res.status };

  const first = pageText(res.text, seed.href);
  const items = [toItem(seed.href, first)];
  const targets = followable(seed, first.links, LINK_CAP + 1).filter((u) => u !== seed.href);
  for (const url of targets.slice(0, LINK_CAP)) {
    const r = await get(url);
    if (r.error || r.status !== 200) continue;
    items.push(toItem(url, pageText(r.text, url)));
  }
  return { items, error: null };
}

module.exports = { read, torProxyUrl, USER_AGENT };
