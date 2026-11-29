const logger = require("../../logger");
const { compareDomains } = require("./diff");
const strings = require("./strings");

const DAY_MS = 24 * 3600_000;
/** RDAP registration dates older than this are not news to staff. */
const RECENT_DAYS = 180;
/** Page similarity from the watch at or above this reads as "looks like our site". */
const LOOKS_LIKE = 0.6;
const MAX_SHOT_BYTES = 2 * 1024 * 1024;

const isoDate = (d) => new Date(d).toISOString().slice(0, 10);

/**
 * Where screenshots come from. The app has no capture yet (roadmap item 9); a capture
 * feature registers itself here. `fn(sighting)` resolves to `{ bytes, takenAt? }` or null.
 * @type {((sighting: any) => Promise<{ bytes: Buffer, takenAt?: Date } | null>) | null}
 */
let provider = null;

/** @param {typeof provider} fn null restores "no screenshots". */
function setScreenshotProvider(fn) {
  provider = fn;
}

function imageType(bytes) {
  if (bytes.length >= 8 && bytes.subarray(0, 8).equals(Buffer.from("89504e470d0a1a0a", "hex")))
    return "image/png";
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff)
    return "image/jpeg";
  return null;
}

/**
 * The sighting's screenshot if there is one: PNG or JPEG (checked by magic bytes), 2 MB at
 * most. Anything else, or a provider error, gives null and the card goes without.
 */
async function loadScreenshot(sighting) {
  if (!provider) return null;
  try {
    const shot = await provider(sighting);
    if (!shot || !Buffer.isBuffer(shot.bytes) || shot.bytes.length > MAX_SHOT_BYTES) return null;
    const type = imageType(shot.bytes);
    if (!type) return null;
    return {
      type,
      bytes: shot.bytes,
      dataUri: `data:${type};base64,${shot.bytes.toString("base64")}`,
      takenAt: shot.takenAt ? new Date(shot.takenAt) : null,
    };
  } catch (err) {
    logger.warn({ err, sightingId: sighting?._id }, "briefing screenshot failed");
    return null;
  }
}

/** The facts the watch already holds, as tells, in a fixed order. */
function signalTells(sighting, diff, lang, now) {
  const S = strings.SIGNALS[lang];
  const out = [];
  if (diff.punycode) out.push(S.punycode(diff.punycode));
  const reg = sighting.rdap?.registeredAt;
  if (reg) {
    const days = Math.floor((now.getTime() - new Date(reg).getTime()) / DAY_MS);
    if (days >= 0 && days <= RECENT_DAYS) out.push(S.registered(isoDate(reg), days));
  }
  if ((sighting.dns?.mx || []).length) out.push(S.mx);
  if (sighting.http?.hasPasswordForm) out.push(S.password);
  if (sighting.http?.brandTermFound || (sighting.http?.similarity ?? 0) >= LOOKS_LIKE)
    out.push(S.brand);
  if (sighting.cert?.fingerprint256 || sighting.cert?.firstIssuedAt) out.push(S.cert);
  if (sighting.infra?.parked) out.push(S.parked);
  return out;
}

/**
 * Everything one card shows, in one language. The HTML view and the PDF both draw this.
 * @param {{ sighting: any, domain: { name: string }, user: any, lang: "en"|"fr",
 *   now?: Date, screenshot?: Awaited<ReturnType<typeof loadScreenshot>> }} input
 */
function buildCard({ sighting, domain, user, lang, now = new Date(), screenshot = null }) {
  const diff = compareDomains(domain.name, sighting.lookalike);
  const company = String(user?.company || "").trim();
  const hasGap = diff.fake.some((s) => s.mark === "gap");
  const preparedOn = isoDate(now);
  return {
    lang,
    htmlLang: lang === "fr" ? "fr-CA" : "en",
    real: diff.real,
    fake: diff.fake,
    realName: domain.name,
    lookalike: diff.unicode,
    punycode: diff.punycode,
    hasGap,
    tells: [
      ...diff.changes.map((c) => strings.changeLine(c, lang)),
      ...signalTells(sighting, diff, lang, now),
    ],
    actions: strings.actions(lang, String(user?.briefingReportTo || "").trim()),
    screenshot,
    preparedOn,
    t: strings.labels(lang, {
      company,
      fake: diff.unicode,
      preparedOn,
      shotDate: screenshot?.takenAt ? isoDate(screenshot.takenAt) : null,
      hasGap,
    }),
  };
}

module.exports = {
  buildCard,
  loadScreenshot,
  setScreenshotProvider,
  changeLine: strings.changeLine,
};
