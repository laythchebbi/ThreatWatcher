"use strict";
// Telegram reader: the public web preview of a channel, https://t.me/s/<channel>.
// No account is used. Posts without text (media only) are skipped.

const cheerio = require("cheerio");
const { fetchGuarded } = require("../../watch/http");
const { buckets: defaultBuckets } = require("../../watch/providers");
const { itemRef, itemLink, redactOnion } = require("../refs");

const USER_AGENT = "ThreatWatcher/2 (brand monitoring)";
const BODY_CAP = 1024 * 1024;
const TITLE_MAX = 80;

/** @param {object} source */
function channelOf(source) {
  const s = /** @type {any} */ (source || {});
  if (s.channel) return String(s.channel).replace(/^@/, "");
  try {
    const m = new URL(String(s.url)).pathname.match(/^\/(?:s\/)?([A-Za-z0-9_]{3,})/);
    return m ? m[1] : "";
  } catch {
    return "";
  }
}

/**
 * @param {object} source `{ channel }` or `{ url }` of a public channel
 * @param {{ fetchImpl?: Function, resolver?: object, buckets?: { telegram: { take: () => Promise<any> } } }} [deps]
 * @returns {Promise<{ items: object[], error: string | null, status?: number }>}
 */
async function read(source, { fetchImpl, resolver, buckets = defaultBuckets } = {}) {
  const channel = channelOf(source);
  if (!channel) return { items: [], error: "channel_not_found" };
  await buckets.telegram.take();
  const res = await fetchGuarded(`https://t.me/s/${encodeURIComponent(channel)}`, {
    fetchImpl,
    resolver,
    accept: "text/html",
    userAgent: USER_AGENT,
    bodyCap: BODY_CAP,
    timeoutMs: 15_000,
  });
  if (res.error) return { items: [], error: res.error };
  if (res.status === 429) return { items: [], error: "rate_limited", status: 429 };
  if (res.status !== null && res.status >= 300 && res.status < 400) {
    return { items: [], error: "channel_not_found", status: res.status };
  }
  if (res.status !== 200) return { items: [], error: `http_${res.status}`, status: res.status };

  const $ = cheerio.load(res.text);
  const items = [];
  $("div.tgme_widget_message[data-post]").each((_, el) => {
    const post = $(el);
    const m = String(post.attr("data-post")).match(/^([A-Za-z0-9_]+)\/(\d+)$/);
    if (!m) return;
    const textEl = post.find(".tgme_widget_message_text").first();
    if (!textEl.length) return;
    textEl.find("br").replaceWith("\n");
    const body = textEl
      .text()
      .replace(/[ \t]+\n/g, "\n")
      .trim();
    if (!body) return;
    const datetime = post
      .find("a.tgme_widget_message_date time[datetime]")
      .first()
      .attr("datetime");
    const d = datetime ? new Date(datetime) : null;
    const page = {
      sourceKind: /** @type {const} */ ("telegram"),
      pageUrl: `https://t.me/${m[1]}/${m[2]}`,
      title: redactOnion(body).replace(/\s+/g, " ").slice(0, TITLE_MAX),
      body,
    };
    items.push({
      ...page,
      ref: itemRef(page),
      link: itemLink(page),
      ...(d && !Number.isNaN(d.getTime()) ? { publishedAt: d.toISOString() } : {}),
    });
  });
  if (!items.length) return { items: [], error: "no_posts" };
  return { items, error: null };
}

module.exports = { read, USER_AGENT };
