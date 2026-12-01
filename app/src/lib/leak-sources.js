"use strict";
// The one place that names leak mention sources for customers.

const { redactOnion, isOnionHost } = require("../services/darkweb/refs");

const LEAK_SOURCES = ["ransomware", "telegram", "web", "onion", "darkweb", "hibp"];

const LABELS = {
  en: {
    ransomware: "Ransomware leak site",
    telegram: "Telegram",
    web: "Web",
    onion: "Onion",
    darkweb: "Dark web",
    hibp: "Have I Been Pwned",
  },
  fr: {
    ransomware: "Site de fuite rançongiciel",
    telegram: "Telegram",
    web: "Web",
    onion: "Onion",
    darkweb: "Web clandestin",
    hibp: "Have I Been Pwned",
  },
};

/**
 * @param {string} source
 * @param {string} [lang]
 */
function leakSourceLabel(source, lang = "en") {
  const set = lang === "fr" ? LABELS.fr : LABELS.en;
  return set[/** @type {keyof typeof LABELS.en} */ (source)] || set.darkweb;
}

/**
 * A short reference for tables: `onion:` and `ransomlook:` refs as they are, the host for a
 * URL, never an onion address.
 * @param {string} source
 * @param {string} sourceRef
 */
function leakRefLabel(source, sourceRef) {
  const ref = String(sourceRef || "");
  if (source === "hibp") return ref.replace(/^hibp:/, "");
  try {
    const host = new URL(ref).hostname;
    if (host && !isOnionHost(host)) return host;
  } catch {
    /* not a URL */
  }
  return redactOnion(ref);
}

module.exports = { LEAK_SOURCES, leakSourceLabel, leakRefLabel };
