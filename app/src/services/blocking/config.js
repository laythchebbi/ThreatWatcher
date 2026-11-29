const { z } = require("zod");
// Loads the root config first, so .env is read the same way.
require("../../config");

/**
 * Blocking settings (spec 2026-11-29-m365-block-design.md). Parsed here rather than in
 * src/config.js so the feature stays in its own files.
 */
const schema = z.object({
  // Operator-owned multitenant Entra app with WindowsDefenderATP Ti.ReadWrite.All.
  BLOCK_MDE_CLIENT_ID: z.guid().optional(),
  BLOCK_MDE_CLIENT_SECRET: z.string().min(1).optional(),
  // Our share of the customer's 15,000 active indicators.
  BLOCK_MDE_MAX: z.coerce.number().int().min(1).max(15000).default(1000),
  // PEM RSA private key that signs the Tenant Allow/Block List feed.
  BLOCK_FEED_KEY_FILE: z.string().optional(),
});

/** @param {NodeJS.ProcessEnv} source */
function load(source = process.env) {
  const parsed = schema.safeParse(source);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new Error(`Invalid blocking configuration: ${issue.path.join(".")}: ${issue.message}`);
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
