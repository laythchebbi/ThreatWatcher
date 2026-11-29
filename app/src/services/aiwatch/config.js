const { z } = require("zod");
require("../../config"); // loads app/.env outside tests before we read process.env

/** "0.10/0.50" → { inputPerMTok: 0.1, outputPerMTok: 0.5 } (USD per million tokens) */
const price = (fallback) =>
  z
    .string()
    .regex(
      /^\d+(\.\d+)?\/\d+(\.\d+)?$/,
      "price is input/output USD per million tokens, e.g. 0.10/0.50"
    )
    .optional()
    .transform((v) => {
      const [i, o] = (v || fallback).split("/").map(Number);
      return { inputPerMTok: i, outputPerMTok: o };
    });

// AI watch settings live here, not in the shared config.js: every key is optional.
const schema = z.object({
  ANTHROPIC_API_KEY: z.string().min(1).optional(),
  OPENAI_API_KEY: z.string().min(1).optional(),
  // Claude Haiku 5.5: $0.10 / $0.50 per MTok for prompts up to 100K tokens (claude-api skill, 2026-11).
  AI_WATCH_ANTHROPIC_MODEL: z.string().min(1).default("claude-haiku-5-5"),
  AI_WATCH_ANTHROPIC_PRICE: price("0.10/0.50"),
  // gpt-5-nano: $0.05 / $0.40 per MTok (OpenAI pricing page, read 2026-11-29).
  AI_WATCH_OPENAI_MODEL: z.string().min(1).default("gpt-5-nano"),
  AI_WATCH_OPENAI_PRICE: price("0.05/0.40"),
  AI_WATCH_MAX_USD_PER_RUN: z.coerce.number().positive().max(10).default(0.05),
  AI_WATCH_INTERVAL_DAYS: z.coerce.number().positive().default(7),
});

/** @param {Record<string, string | undefined>} source */
function parseConfig(source) {
  const out = schema.safeParse(source);
  if (!out.success) {
    throw new Error(
      `Invalid AI watch configuration: ${out.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")}`
    );
  }
  return out.data;
}

/** @typedef {ReturnType<typeof parseConfig>} AiWatchConfig */

let cached;
/** @returns {AiWatchConfig} */
function aiWatchConfig() {
  cached ||= parseConfig(process.env);
  return cached;
}

module.exports = { parseConfig, aiWatchConfig };
