"use strict";
// Turns a link an admin pasted into a source kind and a normalised url.

const net = require("node:net");
const { isOnionHost } = require("./refs");

const PRIVATE_CHANNEL =
  "Private channels need a signed-in Telegram account, which this version does not use.";
const NEED_HTTPS = "Use an https:// link, a public t.me channel or an .onion address.";

/**
 * @typedef {{ kind: "telegram" | "web" | "onion", url: string, channel?: string }} Detected
 * @param {string} input
 * @returns {Detected | { error: string }}
 */
function detectKind(input) {
  const raw = String(input ?? "").trim();
  if (!raw) return { error: NEED_HTTPS };
  // A bare t.me link is accepted without a scheme.
  const withScheme = /^t\.me\//i.test(raw) ? `https://${raw}` : raw;
  /** @type {URL} */
  let u;
  try {
    u = new URL(withScheme);
  } catch {
    return { error: NEED_HTTPS };
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return { error: NEED_HTTPS };
  const host = u.hostname.toLowerCase();
  if (net.isIP(host.replace(/^\[|\]$/g, ""))) return { error: NEED_HTTPS };

  if (host === "t.me" && u.protocol === "https:") {
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts[0] === "s") parts.shift();
    const first = parts[0] || "";
    if (first.startsWith("+") || first.toLowerCase() === "joinchat") {
      return { error: PRIVATE_CHANNEL };
    }
    const channel = first.toLowerCase();
    if (!/^[a-z0-9_]{4,64}$/.test(channel)) return { error: NEED_HTTPS };
    return { kind: "telegram", channel, url: `https://t.me/s/${channel}` };
  }

  u.hash = "";
  // Never store a login pasted into the link.
  u.username = "";
  u.password = "";
  if (/\.onion\.?$/.test(host)) return { kind: "onion", url: u.href };
  // A Tor2web gateway host (<address>.onion.ly) would publish the address as a web link.
  if (isOnionHost(host)) return { error: NEED_HTTPS };
  if (u.protocol !== "https:") return { error: NEED_HTTPS };
  return { kind: "web", url: u.href };
}

module.exports = { detectKind, PRIVATE_CHANNEL, NEED_HTTPS };
