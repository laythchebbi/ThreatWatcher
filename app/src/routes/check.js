// Public "Is this really us?" page (feature 19). No sign-in: every answer is the verdict alone,
// rate-limited, and the report form needs our own Origin plus a token from a lookup.
const { Router } = require("express");
const { z } = require("zod");
const { env } = require("../config");
const CheckPage = require("../models/checkPage");
const PhishReport = require("../models/phishReport");
const { lookup, MAX_INPUT } = require("../services/check/lookup");
const { translator } = require("../services/check/strings");
const limiter = require("../services/check/limiter");
const token = require("../services/check/token");

const router = Router();
const SLUG = /^[a-z2-7]{12}$/;
const OWN_HOST = new URL(env.BASE_URL).host;

router.use((_req, res, next) => {
  res.set("Cache-Control", "no-store");
  res.set("X-Robots-Tag", "noindex, nofollow");
  next();
});

/** @returns {"en"|"fr"} */
function pickLang(req) {
  const asked = (req.body && req.body.lang) || req.query.lang;
  if (asked === "fr" || asked === "en") return asked;
  return req.acceptsLanguages("en", "fr") === "fr" ? "fr" : "en";
}

/** Render the page; `state` adds the lookup result, the error or the thank-you. */
function render(req, res, status, page, lang, state = {}) {
  const t = translator(lang);
  res.status(status).render("check/page", {
    layout: false,
    lang,
    t,
    name: page.displayName,
    slug: page.slug,
    q: "",
    result: null,
    error: null,
    reportToken: null,
    thanks: false,
    note: "",
    contact: "",
    ...state,
  });
}

function notFound(req, res) {
  const lang = pickLang(req);
  res.status(404).render("check/not-found", { layout: false, lang, t: translator(lang) });
}

/** Load an enabled page by slug, or answer 404 (same body for every miss). */
async function loadPage(req, res) {
  const slug = req.params.slug;
  if (!SLUG.test(slug)) {
    notFound(req, res);
    return null;
  }
  const page = await CheckPage.findOne({ slug, enabled: true }).lean();
  if (!page) notFound(req, res);
  return page;
}

router.get("/:slug", async (req, res, next) => {
  try {
    if (!limiter.allow("view", req.ip)) return res.status(429).send("Too many requests");
    const page = await loadPage(req, res);
    if (!page) return undefined;
    return render(req, res, 200, page, pickLang(req));
  } catch (err) {
    return next(err);
  }
});

router.post("/:slug", async (req, res, next) => {
  try {
    const page = await loadPage(req, res);
    if (!page) return undefined;
    const lang = pickLang(req);
    const q = typeof req.body.q === "string" ? req.body.q.slice(0, MAX_INPUT + 1) : "";
    if (!limiter.allow("lookupIp", req.ip) || !limiter.allow("lookupPage", page.slug))
      return render(req, res, 429, page, lang, { q, error: "errLimited" });
    const r = await lookup(page, q);
    if ("error" in r)
      return render(req, res, 400, page, lang, {
        q,
        error: r.error === "ip" ? "errIp" : "errInvalid",
      });
    const reportToken = r.verdict === "ours" ? null : token.issue(page.slug, q.trim());
    return render(req, res, 200, page, lang, { q, result: r, reportToken });
  } catch (err) {
    return next(err);
  }
});

/** The app-wide originCheck lets header-less POSTs through; the public form does not. */
function sameOrigin(req) {
  const source = req.headers.origin || req.headers.referer;
  if (!source) return false;
  try {
    return new URL(String(source)).host === OWN_HOST;
  } catch {
    return false;
  }
}

const reportBody = z.object({
  value: z.string().trim().min(1).max(MAX_INPUT),
  token: z.string().max(200),
  note: z.string().trim().max(1000, "errNote").optional().default(""),
  contact: z
    .union([z.literal(""), z.string().trim().toLowerCase().email("errContact").max(254)])
    .optional()
    .default(""),
  website: z.string().optional().default(""),
});

router.post("/:slug/report", async (req, res, next) => {
  try {
    const page = await loadPage(req, res);
    if (!page) return undefined;
    const lang = pickLang(req);
    if (!sameOrigin(req)) return render(req, res, 403, page, lang, { error: "errOrigin" });
    if (!limiter.allow("reportIp", req.ip) || !limiter.allow("reportPage", page.slug))
      return render(req, res, 429, page, lang, { error: "errLimited" });

    const parsed = reportBody.safeParse(req.body);
    if (!parsed.success) {
      const msg = parsed.error.issues[0].message;
      const error = msg === "errNote" || msg === "errContact" ? msg : "errReport";
      return render(req, res, 400, page, lang, { error });
    }
    const { value, note, contact, website } = parsed.data;
    const check = token.verify(page.slug, value, parsed.data.token);
    if (check !== "ok")
      return render(req, res, 400, page, lang, {
        q: value,
        error: check === "expired" ? "errExpired" : "errReport",
      });

    // Never trust a verdict from the form; owned addresses are not reportable.
    const r = await lookup(page, value);
    if ("error" in r || r.verdict === "ours")
      return render(req, res, 400, page, lang, { q: value, error: "errReport" });

    if (!website) {
      await PhishReport.create({
        userId: page.userId,
        source: "check_page",
        kind: r.kind,
        value,
        subject: r.subject,
        verdict: r.verdict,
        note: note || undefined,
        contact: contact || undefined,
        lang,
        ipKey: token.ipKey(req.ip),
      });
    }
    return render(req, res, 200, page, lang, { thanks: true });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
