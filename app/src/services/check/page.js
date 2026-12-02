// The owner's side of the check page: one CheckPage per user, its lists, and its link.
const crypto = require("node:crypto");
const CheckPage = require("../../models/checkPage");
const Domain = require("../../models/domain");
const PhishReport = require("../../models/phishReport");
const { normaliseHost, phoneDigits } = require("./lookup");

const ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
const MAX_DOMAINS = 100;
const MAX_PHONES = 50;

/** 12 random base32 characters, 60 bits: not guessable, not enumerable. */
function newSlug() {
  let s = "";
  for (let i = 0; i < 12; i++) s += ALPHABET[crypto.randomInt(32)];
  return s;
}

/** Retry on the rare slug collision (unique index). */
async function withFreshSlug(fn) {
  for (let i = 0; ; i++) {
    try {
      return await fn(newSlug());
    } catch (err) {
      if (i >= 3 || !(err && err.code === 11000 && /slug/.test(String(err.message)))) throw err;
    }
  }
}

/** The user's page, created switched off on first use. */
async function getOrCreate(userId) {
  const existing = await CheckPage.findOne({ userId });
  if (existing) return existing;
  try {
    return await withFreshSlug((slug) => CheckPage.create({ userId, slug }));
  } catch (err) {
    // Two first visits at once: the other request created it.
    if (err && err.code === 11000) return CheckPage.findOne({ userId });
    throw err;
  }
}

/** @param {any} userId */
async function rotateSlug(userId) {
  const page = await getOrCreate(userId);
  await withFreshSlug((slug) => CheckPage.updateOne({ _id: page._id }, { slug }));
}

/** Non-empty trimmed lines of a textarea value. */
function lines(value) {
  return String(value || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}

/**
 * Validate the settings form. Domains are stored normalised; phone lines as typed.
 * @returns {{ error: string } | { value: { enabled: boolean, displayName: string, ownedDomains: string[], ownedPhones: string[], impostorPhones: string[] } }}
 */
function parseForm(body) {
  const displayName = String(body.displayName || "").trim();
  if (displayName.length > 80) return { error: "Keep the page name to 80 characters." };
  const ownedDomains = [];
  const domainLines = lines(body.ownedDomains);
  if (domainLines.length > MAX_DOMAINS) return { error: `List at most ${MAX_DOMAINS} domains.` };
  for (const l of domainLines) {
    const host = normaliseHost(l.replace(/^https?:\/\//i, "").replace(/\/.*$/, ""));
    if (!host) return { error: `"${l.slice(0, 80)}" is not a domain name.` };
    if (!ownedDomains.includes(host)) ownedDomains.push(host);
  }
  /** @type {Record<string, string[]>} */
  const phones = {};
  for (const key of ["ownedPhones", "impostorPhones"]) {
    const list = lines(body[key]);
    if (list.length > MAX_PHONES) return { error: `List at most ${MAX_PHONES} numbers.` };
    for (const l of list) {
      if (l.length > 40 || !phoneDigits(l))
        return { error: `"${l.slice(0, 40)}" is not a phone number (7 to 15 digits).` };
    }
    phones[key] = [...new Set(list)];
  }
  const enabled = body.enabled === "on";
  if (enabled && !displayName) return { error: "Give the page a name before you switch it on." };
  return {
    value: {
      enabled,
      displayName,
      ownedDomains,
      ownedPhones: phones.ownedPhones,
      impostorPhones: phones.impostorPhones,
    },
  };
}

/** Watched domain names, offered until the owner saves the list once. */
async function suggestedDomains(userId) {
  const rows = await Domain.find({ userId }, { name: 1 }).sort({ name: 1 }).lean();
  return rows.map((d) => d.name);
}

/** @param {any} userId */
function latestReports(userId, limit = 25) {
  return PhishReport.find({ userId }).sort({ createdAt: -1 }).limit(limit).lean();
}

module.exports = {
  newSlug,
  getOrCreate,
  rotateSlug,
  parseForm,
  suggestedDomains,
  latestReports,
  MAX_DOMAINS,
  MAX_PHONES,
};
