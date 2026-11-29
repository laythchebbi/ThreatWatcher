// Caps for the QR decoder. The input is a reported phishing message, so every size, count and
// duration has a ceiling. Spec: docs/superpowers/specs/2026-11-29-qr-decode-design.md.

const MB = 1024 * 1024;

/** @typedef {typeof DEFAULT_LIMITS} QrLimits */
const DEFAULT_LIMITS = Object.freeze({
  timeoutMs: 20_000,
  heapMb: 256,
  maxTotalBytes: 40 * MB,
  maxParts: 30,
  maxImageBytes: 10 * MB,
  maxImagePixels: 8 * MB, // 8 388 608 pixels
  maxImageSide: 8192,
  maxGifFrames: 5,
  maxPdfBytes: 15 * MB,
  maxPdfPages: 5,
  maxPagePixels: 4 * MB, // 4 194 304 pixels
  maxHtmlBytes: 2 * MB,
  maxTables: 20,
  maxTableSide: 200,
  maxSplitPieces: 6,
  maxSplitAttempts: 40,
});

/**
 * Defaults overridden by the numeric options a caller passed; anything else is ignored.
 * @param {Record<string, unknown>} [options]
 * @returns {QrLimits}
 */
function resolveLimits(options = {}) {
  /** @type {Record<string, number>} */
  const out = { ...DEFAULT_LIMITS };
  for (const key of Object.keys(DEFAULT_LIMITS)) {
    const v = options[key];
    if (typeof v === "number" && Number.isFinite(v) && v >= 0) out[key] = v;
  }
  return /** @type {QrLimits} */ (/** @type {unknown} */ (out));
}

module.exports = { DEFAULT_LIMITS, resolveLimits };
