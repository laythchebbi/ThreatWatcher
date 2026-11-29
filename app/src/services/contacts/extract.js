/**
 * Pure extractors for the contact details scam pages ask victims to use:
 * phone numbers, IBANs, WhatsApp and Telegram (feature #18). Plain code, no
 * phone-number library: see docs/superpowers/specs/2026-11-29-contact-extraction-design.md.
 */

const MAX_CONTACTS = 20;
const KIND_ORDER = ["iban", "phone", "whatsapp", "telegram"];

// ISO 13616 lengths from the SWIFT IBAN registry.
const IBAN_LENGTHS = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BI: 27,
  BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DJ: 27, DK: 18, DO: 28,
  EE: 20, EG: 29, ES: 24, FI: 18, FK: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23,
  GL: 18, GR: 27, GT: 28, HN: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26,
  IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21,
  LY: 25, MC: 27, MD: 24, ME: 22, MK: 19, MN: 20, MR: 27, MT: 31, MU: 30, NI: 28,
  NL: 18, NO: 15, OM: 23, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22,
  RU: 33, SA: 24, SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, SO: 23, ST: 25,
  SV: 28, TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20, YE: 30,
}; // prettier-ignore

/** Country length plus mod-97 = 1 (ISO 7064) on the rearranged number. */
function isValidIban(input) {
  const s = String(input || "")
    .replace(/\s+/g, "")
    .toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(s)) return false;
  if (IBAN_LENGTHS[s.slice(0, 2)] !== s.length) return false;
  const rearranged = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    const n = code >= 65 ? String(code - 55) : ch;
    for (const d of n) rem = (rem * 10 + Number(d)) % 97;
  }
  return rem === 1;
}

const IBAN_CANDIDATE = /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}/gi;

/** IBANs with their raw spans, so the phone scan can skip their digits. */
function scanIbans(text) {
  const found = [];
  const re = new RegExp(IBAN_CANDIDATE.source, "gi");
  let m;
  while ((m = re.exec(text))) {
    const raw = m[0];
    const len = IBAN_LENGTHS[raw.slice(0, 2).toUpperCase()];
    let compact = "";
    let end = 0;
    if (len) {
      for (; end < raw.length && compact.length < len; end++) {
        if (raw[end] !== " ") compact += raw[end];
      }
    }
    if (len && compact.length === len && isValidIban(compact)) {
      found.push({ value: compact.toUpperCase(), start: m.index, end: m.index + end });
      re.lastIndex = m.index + end;
    } else {
      re.lastIndex = m.index + 1;
    }
  }
  return found;
}

const uniq = (list) => [...new Set(list)];

/** @param {string} text */
function extractIbans(text) {
  return uniq(scanIbans(String(text || "")).map((i) => i.value));
}

// Words that make a number without a country prefix count as a phone number.
const CONTACT_WORDS =
  /(call|phone|tel\b|tél|telephone|téléphone|hotline|helpline|support|contact|customer service|toll[- ]?free|whatsapp|appel|appelez|numéro|llame|llamar|teléfono|anruf|rufen)/i;
const WORD_WINDOW = 48;
const WHATSAPP_WINDOW = 24;
const PHONE_CANDIDATE = /(?<![\w+])(?:\+|\b00)?\(?\d[\d\s().-]{5,24}\d(?!\w)/g;
const NANP_FORMATTED = /^(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}$/;
const NANP_DIGITS = /^1?[2-9]\d{2}[2-9]\d{6}$/;

/**
 * Normalize one written number: "+digits" for international, NANP written
 * with separators gets +1, any other national number keeps its digits.
 * @returns {string | null}
 */
function normalizePhone(raw) {
  const written = raw.trim();
  if (/^\d{4}[-./]\d{1,2}[-./]\d{1,2}$|^\d{1,2}[-./]\d{1,2}[-./]\d{2,4}$/.test(written))
    return null;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(written)) return null;
  let digits = written.replace(/\D/g, "");
  let intl = written.startsWith("+");
  if (!intl && written.startsWith("00")) {
    intl = true;
    digits = digits.slice(2);
  }
  if (digits.length < 8 || digits.length > 15 || /^(\d)\1+$/.test(digits)) return null;
  if (intl) return digits.startsWith("0") ? null : `+${digits}`;
  if (NANP_FORMATTED.test(written) && NANP_DIGITS.test(digits))
    return digits.length === 10 ? `+1${digits}` : `+${digits}`;
  return digits;
}

/** A contact word shortly before, with no sentence break in between. */
function nearContactWord(before) {
  const re = new RegExp(CONTACT_WORDS.source, "gi");
  let last = -1;
  let m;
  while ((m = re.exec(before))) last = m.index + m[0].length;
  return last >= 0 && !/[.!?;·|]\s/.test(before.slice(last));
}

/** @returns {{ value: string, whatsapp: boolean }[]} */
function scanPhones(text, hrefs = []) {
  const out = [];
  for (const href of hrefs) {
    if (!/^tel:/i.test(href)) continue;
    let raw;
    try {
      raw = decodeURIComponent(href.slice(4));
    } catch {
      continue;
    }
    const value = normalizePhone(raw.split(";")[0]);
    if (value) out.push({ value, whatsapp: false });
  }
  // Blank IBANs so their digit groups are not read as numbers.
  let clean = text;
  for (const i of scanIbans(text))
    clean = clean.slice(0, i.start) + " ".repeat(i.end - i.start) + clean.slice(i.end);
  const re = new RegExp(PHONE_CANDIDATE.source, "g");
  let m;
  while ((m = re.exec(clean))) {
    const intl = /^(?:\+|00)/.test(m[0]);
    if (!intl && !nearContactWord(clean.slice(Math.max(0, m.index - WORD_WINDOW), m.index)))
      continue;
    const value = normalizePhone(m[0]);
    if (!value) continue;
    const near = clean.slice(Math.max(0, m.index - WHATSAPP_WINDOW), m.index);
    out.push({ value, whatsapp: /whatsapp/i.test(near) });
  }
  return out;
}

/**
 * @param {string} text
 * @param {string[]} [hrefs]
 */
function extractPhones(text, hrefs = []) {
  return uniq(scanPhones(String(text || ""), hrefs).map((p) => p.value));
}

// t.me paths that are features, not accounts.
const TG_RESERVED = new Set([
  "share",
  "addstickers",
  "addemoji",
  "addtheme",
  "addlist",
  "setlanguage",
  "proxy",
  "socks",
  "login",
  "confirmphone",
  "invoice",
  "boost",
  "contact",
  "iv",
]);
const TG_HANDLE = /^[a-z][a-z0-9_]{4,31}$/i;
const TG_HOSTS = new Set(["t.me", "telegram.me", "telegram.dog"]);
const TEXT_LINK =
  /(?:https?:\/\/)?(?:www\.)?(?:t\.me|telegram\.me|telegram\.dog|wa\.me|chat\.whatsapp\.com|api\.whatsapp\.com)\/[^\s"'<>]+/gi;
const TG_MENTION = [
  /telegram\W{0,3}(?:(?:at|on|is|via)\W{1,3})?@([a-z][a-z0-9_]{4,31})\b/gi,
  /@([a-z][a-z0-9_]{4,31})\s+(?:on|via)\s+telegram/gi,
];

function waNumber(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  if (digits.length < 8 || digits.length > 15 || digits.startsWith("0")) return null;
  return `+${digits}`;
}

/** One link to a WhatsApp or Telegram contact, or null. */
function parseChatLink(href) {
  let url;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:/i.test(href) ? href : `https://${href}`);
  } catch {
    return null;
  }
  const scheme = url.protocol.toLowerCase();
  const host = url.hostname.toLowerCase().replace(/^www\./, "");
  const parts = url.pathname.split("/").filter(Boolean);
  if (scheme === "whatsapp:") {
    const v = waNumber(url.searchParams.get("phone"));
    return v ? { kind: "whatsapp", value: v } : null;
  }
  if (scheme === "tg:") {
    const d = url.searchParams.get("domain") || "";
    return host === "resolve" && TG_HANDLE.test(d)
      ? { kind: "telegram", value: `@${d.toLowerCase()}` }
      : null;
  }
  if (scheme !== "https:" && scheme !== "http:") return null;
  if (host === "wa.me") {
    if (parts[0] === "message" && /^[A-Za-z0-9]{6,}$/.test(parts[1] || ""))
      return { kind: "whatsapp", value: `message:${parts[1]}` };
    const v = waNumber(parts[0]);
    return v && /^\d+$/.test(parts[0]) ? { kind: "whatsapp", value: v } : null;
  }
  if (host === "api.whatsapp.com" || host === "web.whatsapp.com" || host === "whatsapp.com") {
    const v = waNumber(url.searchParams.get("phone"));
    return v ? { kind: "whatsapp", value: v } : null;
  }
  if (host === "chat.whatsapp.com") {
    return /^[A-Za-z0-9]{10,}$/.test(parts[0] || "")
      ? { kind: "whatsapp", value: `group:${parts[0]}` }
      : null;
  }
  if (TG_HOSTS.has(host)) {
    const second = parts[1];
    let first = parts[0];
    if (!first) return null;
    if (first.startsWith("+") && /^\+[A-Za-z0-9_-]{6,}$/.test(first))
      return { kind: "telegram", value: `invite:${first.slice(1)}` };
    if (first === "joinchat")
      return /^[A-Za-z0-9_-]{6,}$/.test(second || "")
        ? { kind: "telegram", value: `invite:${second}` }
        : null;
    if (first === "s") first = second || "";
    if (TG_RESERVED.has(first.toLowerCase()) || !TG_HANDLE.test(first)) return null;
    return { kind: "telegram", value: `@${first.toLowerCase()}` };
  }
  return null;
}

/**
 * WhatsApp and Telegram contacts from links and text.
 * @param {string} text
 * @param {string[]} [hrefs]
 * @returns {{ kind: string, value: string }[]}
 */
function extractChat(text, hrefs = []) {
  const body = String(text || "");
  const fromText = (body.match(TEXT_LINK) || []).map((l) => l.replace(/[.,;:!?)\]]+$/, ""));
  const out = [];
  const seen = new Set();
  const add = (c) => {
    if (c && !seen.has(`${c.kind}:${c.value}`)) {
      seen.add(`${c.kind}:${c.value}`);
      out.push(c);
    }
  };
  for (const href of [...hrefs, ...fromText]) add(parseChatLink(href));
  for (const re of TG_MENTION) {
    for (const m of body.matchAll(re)) add({ kind: "telegram", value: `@${m[1].toLowerCase()}` });
  }
  return out;
}

/**
 * Every contact on one page or excerpt, deduplicated, at most MAX_CONTACTS.
 * A number seen both as a phone and on WhatsApp is kept once, as WhatsApp.
 * @param {{ text?: string | null, hrefs?: unknown[] }} input
 * @returns {{ kind: "iban" | "phone" | "whatsapp" | "telegram", value: string }[]}
 */
function extractContacts({ text, hrefs } = {}) {
  const body = typeof text === "string" ? text : "";
  const links = (Array.isArray(hrefs) ? hrefs : []).filter((h) => typeof h === "string");
  const ibans = extractIbans(body).map((value) => ({ kind: "iban", value }));
  const chat = extractChat(body, links);
  const phones = scanPhones(body, links).map((p) => ({
    kind: p.whatsapp ? "whatsapp" : "phone",
    value: p.value,
  }));
  const waNumbers = new Set(
    [...chat, ...phones].filter((c) => c.kind === "whatsapp").map((c) => c.value)
  );
  const all = [...ibans, ...phones, ...chat].filter(
    (c) => !(c.kind === "phone" && waNumbers.has(c.value))
  );
  const seen = new Set();
  const unique = all.filter((c) => {
    const k = `${c.kind}:${c.value}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  /** @type {any[]} */
  const sorted = KIND_ORDER.flatMap((k) => unique.filter((c) => c.kind === k));
  return sorted.slice(0, MAX_CONTACTS);
}

module.exports = {
  isValidIban,
  extractIbans,
  extractPhones,
  extractChat,
  extractContacts,
  MAX_CONTACTS,
  KIND_ORDER,
};
