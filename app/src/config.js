const path = require("path");
const { z } = require("zod");
// Tests set their own env (tests/helpers/env.js); a developer's .env must not leak in.
if (process.env.NODE_ENV !== "test") {
  require("dotenv").config({ path: path.resolve(__dirname, "../.env") });
}

const schema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    PORT: z.coerce.number().int().positive().default(3000),
    LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace"]).default("info"),

    MONGODB_URI: z.string().min(1, "MONGODB_URI is required"),
    BASE_URL: z.string().url(),
    SESSION_PASSWORD: z.string().min(32, "SESSION_PASSWORD must be at least 32 chars"),
    SESSION_COOKIE_NAME: z.string().min(1).default("tw_session"),

    PYTHON_BIN: z.string().default("python3"),
    ML_URL_MODEL: z.string().default("ml/models/url_classifier.pkl"),

    WATCH_INTERVAL_HOURS: z.coerce.number().positive().default(6),
    WATCH_CONCURRENCY: z.coerce.number().int().positive().default(3),
    MAX_DOMAINS_PER_ACCOUNT: z.coerce.number().int().positive().default(5),

    SMTP_URL: z.string().optional(),
    // Sender for every email; required as soon as SMTP_URL turns real sending on.
    MAIL_FROM: z.string().optional(),
    CERTSPOTTER_API_KEY: z.string().optional(),
    // Who may sign up: comma-separated emails and @domains. Empty or unset = anyone.
    SIGNUP_ALLOWED: z
      .string()
      .optional()
      .transform((v) =>
        String(v || "")
          .split(",")
          .map((x) => x.trim().toLowerCase())
          .filter(Boolean)
      ),
    // Operators: comma-separated emails. A verified account on this list gets the /admin pages.
    ADMIN_EMAILS: z
      .string()
      .optional()
      .transform((v) =>
        String(v || "")
          .split(",")
          .map((x) => x.trim().toLowerCase())
          .filter(Boolean)
      ),
    // SOCKS5 proxy for .onion fetches (e.g. socks5h://127.0.0.1:9050). Unset = onion sources stay idle.
    TOR_SOCKS_URL: z.string().optional(),
    // RansomLook ransomware leak-site feed. On by default; "false" turns it off.
    RANSOMLOOK_ENABLED: z
      .string()
      .transform((v) => !/^(false|0|no|off)$/i.test(v.trim()))
      .default(true),
    // Express "trust proxy": false (direct), "loopback" (nginx on the same host), a hop count, or a CIDR.
    TRUST_PROXY: z
      .string()
      .default("false")
      .transform((v) =>
        v === "true" ? true : v === "false" ? false : /^\d+$/.test(v) ? Number(v) : v
      ),
    LOG_FILE: z.string().optional(),
    // RFC 3161 timestamp authorities for evidence packages, comma separated; "" turns them off.
    // FreeTSA states free use (1 request/s per IP); see the evidence package spec for others.
    EVIDENCE_TSA_URLS: z
      .string()
      .transform((v) =>
        v
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      )
      .pipe(z.array(z.string().url()))
      .default(["https://freetsa.org/tsr"]),
    // PEM bundle of TSA roots the operator checked; tokens chaining to one are marked "pinned".
    EVIDENCE_TSA_CA_FILE: z.string().optional(),
    // Threat Watcher's multi-tenant app registration for the Microsoft 365 tenant connector.
    M365_CLIENT_ID: z.string().optional(),
    M365_CLIENT_SECRET: z.string().optional(),
  })
  .superRefine((v, ctx) => {
    if (v.SMTP_URL && !v.MAIL_FROM) {
      ctx.addIssue({
        code: "custom",
        path: ["MAIL_FROM"],
        message: "MAIL_FROM is required when SMTP_URL is set",
      });
    }
    if (Boolean(v.M365_CLIENT_ID) !== Boolean(v.M365_CLIENT_SECRET)) {
      ctx.addIssue({
        code: "custom",
        path: [v.M365_CLIENT_ID ? "M365_CLIENT_SECRET" : "M365_CLIENT_ID"],
        message: "Set M365_CLIENT_ID and M365_CLIENT_SECRET together",
      });
    }
  });

const parsed = schema.safeParse(process.env);
if (!parsed.success) {
  console.error("Invalid environment configuration:");
  for (const issue of parsed.error.issues) {
    console.error(`  ${issue.path.join(".")}: ${issue.message}`);
  }
  process.exit(1);
}

const env = parsed.data;

module.exports = {
  schema,
  env,
  isProd: env.NODE_ENV === "production",
  isTest: env.NODE_ENV === "test",
};
