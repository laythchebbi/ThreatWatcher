const { z } = require("zod");

const MAX_PASTED = 50;
const MAX_CHARS = 4000;

/** `?ai=` on the advisor page: names an AI assistant gave, one per line or comma-separated. */
const advisorQuery = z.object({
  ai: z
    .string()
    .max(MAX_CHARS, "too long")
    .optional()
    .transform((s) =>
      (s || "")
        .split(/[\s,;]+/)
        .map((n) => n.trim())
        .filter(Boolean)
    )
    .refine((list) => list.length <= MAX_PASTED, `at most ${MAX_PASTED} names`),
});

module.exports = { advisorQuery, MAX_PASTED, MAX_CHARS };
