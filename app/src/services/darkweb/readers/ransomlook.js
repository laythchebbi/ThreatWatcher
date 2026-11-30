"use strict";
// RansomLook reader: the public "recent posts" feed of ransomware leak sites.
// Each post's onion `link`, `magnet` and `screen` are dropped here, so no
// onion address reaches storage except inside the free-text description.

const { fetchGuarded } = require("../../watch/http");
const { buckets: defaultBuckets } = require("../../watch/providers");
const { itemRef, itemLink } = require("../refs");

const ENDPOINT = "https://www.ransomlook.io/api/recent/100";
const USER_AGENT = "ThreatWatcher/2 (brand monitoring)";
const BODY_CAP = 2 * 1024 * 1024;

/**
 * RansomLook dates carry no timezone and microseconds: "2026-11-30 21:17:52.299600" (UTC).
 * @param {unknown} value
 * @returns {string | undefined}
 */
function parseDiscovered(value) {
  const m = String(value ?? "").match(
    /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?(?:Z)?$/
  );
  if (!m) return undefined;
  const ms = (m[3] || "").slice(0, 3).padEnd(3, "0");
  const d = new Date(`${m[1]}T${m[2]}.${ms}Z`);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

/**
 * @param {object} [source]
 * @param {{ fetchImpl?: Function, resolver?: object, buckets?: { ransomlook: { take: () => Promise<any> } } }} [deps]
 * @returns {Promise<{ items: object[], error: string | null, status?: number }>}
 */
async function read(source, { fetchImpl, resolver, buckets = defaultBuckets } = {}) {
  await buckets.ransomlook.take();
  const res = await fetchGuarded(ENDPOINT, {
    fetchImpl,
    resolver,
    accept: "application/json",
    userAgent: USER_AGENT,
    bodyCap: BODY_CAP,
    timeoutMs: 20_000,
  });
  if (res.error) return { items: [], error: res.error };
  if (res.status === 429) return { items: [], error: "rate_limited", status: 429 };
  if (res.status !== 200) return { items: [], error: `http_${res.status}`, status: res.status };
  let data;
  try {
    data = JSON.parse(res.text);
  } catch {
    return { items: [], error: "bad_response" };
  }
  if (!Array.isArray(data)) return { items: [], error: "bad_response" };

  const items = [];
  for (const post of data) {
    if (!post || typeof post !== "object") continue;
    const title = String(post.post_title ?? "").trim();
    const group = String(post.group_name ?? "").trim();
    if (!title || !group) continue;
    const page = {
      sourceKind: /** @type {const} */ ("ransomlook"),
      pageUrl: `ransomlook:${group}:${title}`,
      title,
      body: typeof post.description === "string" ? post.description : "",
      group,
    };
    const publishedAt = parseDiscovered(post.discovered);
    items.push({
      ...page,
      ref: itemRef(page),
      link: itemLink(page),
      ...(publishedAt ? { publishedAt } : {}),
    });
  }
  return { items, error: null };
}

module.exports = { read, ENDPOINT, USER_AGENT, parseDiscovered };
