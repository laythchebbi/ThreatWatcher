// Settings → Reports: schedule, language and edition of the emailed report, and downloads of
// the last complete month and quarter.
const { Router } = require("express");
const { z } = require("zod");
const { requireAuth } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const { User } = require("../models");
const { lastCompletePeriod, periodFromKey } = require("../services/reports/periods");
const { reportFiles } = require("../services/reports/deliver");
const { formatter } = require("../services/reports/i18n");

const router = Router();
router.use(requireAuth);

const body = z.object({
  cadence: z.enum(["off", "monthly", "quarterly"], { error: "Choose how often reports arrive." }),
  lang: z.enum(["en", "fr"], { error: "Choose English or French." }),
  edition: z.enum(["full", "shareable"], { error: "Choose the full or the shareable edition." }),
});
const download = z.object({
  edition: z.enum(["full", "shareable"]).optional(),
  lang: z.enum(["en", "fr"]).optional(),
});
const FILES = { "report.pdf": "pdf", "lookalikes.csv": "lookalikes", "summary.csv": "summary" };

const tz = (user) => user.timezone || "UTC";
const settings = (user) => ({
  cadence: user.reports?.cadence || "off",
  lang: user.reports?.lang || "en",
  edition: user.reports?.edition || "full",
});

function page(req, res, status, extra = {}) {
  const now = new Date();
  const en = formatter("en");
  const periods = ["monthly", "quarterly"].map((c) => {
    const p = lastCompletePeriod(c, now, tz(req.user));
    return {
      key: p.key,
      label: `${c === "monthly" ? "Last month" : "Last quarter"}, ${en.periodName(p)}`,
    };
  });
  res.status(status).render("settings/reports", {
    title: "Settings",
    active: "settings",
    crumbs: ["Account", "Settings"],
    section: "reports",
    values: settings(req.user),
    lastPeriod: req.user.reports?.lastPeriod || null,
    lastError: req.user.reports?.lastError || null,
    periods,
    timezone: tz(req.user),
    error: null,
    notice: req.query.saved ? "Report settings saved." : null,
    ...extra,
  });
}

router.get("/", (req, res) => page(req, res, 200));

router.post("/", async (req, res, next) => {
  const parsed = body.safeParse(req.body);
  if (!parsed.success)
    return page(req, res, 400, { values: req.body, error: parsed.error.issues[0].message });
  try {
    const set = {
      "reports.cadence": parsed.data.cadence,
      "reports.lang": parsed.data.lang,
      "reports.edition": parsed.data.edition,
    };
    // A new cadence starts with the next period; the one that just ended is a download.
    const { cadence } = parsed.data;
    if (cadence !== "off" && cadence !== settings(req.user).cadence)
      set["reports.lastPeriod"] = lastCompletePeriod(cadence, new Date(), tz(req.user)).key;
    await User.updateOne({ _id: req.user._id }, { $set: set });
    return res.redirect("/settings/reports?saved=1");
  } catch (err) {
    return next(err);
  }
});

const perUser = rateLimit({
  max: 30,
  windowMs: 60 * 60 * 1000,
  key: (req) => `user:${req.user._id}:report-download`,
});

router.get("/download/:key/:file", perUser, async (req, res, next) => {
  const which = FILES[req.params.file];
  const period = periodFromKey(req.params.key, tz(req.user));
  const query = download.safeParse(req.query);
  if (!which || !period || !query.success || period.end > new Date()) return next();
  try {
    const saved = settings(req.user);
    const files = await reportFiles(req.user, period, {
      edition: query.data.edition || saved.edition,
      lang: query.data.lang || saved.lang,
    });
    const file = files[which];
    res.set({
      "Content-Type": file.contentType,
      "Content-Disposition": `attachment; filename="${file.filename}"`,
      "Cache-Control": "no-store",
    });
    return res.send(file.content);
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
