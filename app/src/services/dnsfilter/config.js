const { z } = require("zod");
// Loads the root config first, so .env is read the same way.
require("../../config");

/**
 * DNS-filter settings (spec 2026-11-29-dns-filter-design.md). Parsed here rather than in
 * src/config.js so the feature stays in its own files.
 */
const schema = z.object({
  // Live entries per account; below every vendor's list size (Cloudflare Standard: 1,000).
  DNSFILTER_MAX_ACTIVE: z.coerce.number().int().min(1).max(5000).default(500),
});

/** @param {NodeJS.ProcessEnv | Record<string, string>} source */
function load(source = process.env) {
  const parsed = schema.safeParse(source);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new Error(`Invalid DNS-filter configuration: ${issue.path.join(".")}: ${issue.message}`);
  }
  return parsed.data;
}

let cached = null;

/** The parsed settings, read once. Tests call `_reset()` after changing process.env. */
function get() {
  cached ||= load();
  return cached;
}

function _reset() {
  cached = null;
}

module.exports = { schema, load, get, _reset };
