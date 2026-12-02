/**
 * Audit export: the user's records as evidence mapped to PCI DSS 5.4.1, ISO/IEC 27001 A.5.7,
 * the NIS2 Article 23 timeline and the Quebec Law 25 register, as CSV files and a PDF summary,
 * in English or French. Reads only. Design:
 * docs/superpowers/specs/2026-11-29-compliance-evidence-design.md
 */

const { Router } = require("express");
const { z } = require("zod");
const { requireAuth } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const models = require("../models");
const { FRAMEWORKS, FRAMEWORK_IDS } = require("../services/compliance/frameworks");
const { collect, parsePeriod } = require("../services/compliance/collect");
const { buildRows } = require("../services/compliance/rows");
const { toCsv } = require("../services/compliance/csv");
const { buildSummary } = require("../services/compliance/summary");
const { renderPdf } = require("../services/compliance/pdf");

const router = Router();
router.use(requireAuth);

const query = z.object({
  lang: z.enum(["en", "fr"]).default("en"),
  from: z.string().max(10).optional(),
  to: z.string().max(10).optional(),
});

const BAD_LANG = "Choose English or French.";
const BAD_PERIOD =
  "Choose a period of up to three years, with the start on or before the end (YYYY-MM-DD).";

function page(req, res, status, error) {
  const period = parsePeriod({}) || { fromLabel: "", toLabel: "" };
  res.status(status).render("compliance", {
    title: "Audit export",
    active: "compliance",
    crumbs: ["Account", "Audit export"],
    frameworks: FRAMEWORK_IDS.map((id) => FRAMEWORKS[id]),
    values: {
      from: typeof req.query.from === "string" ? req.query.from : period.fromLabel,
      to: typeof req.query.to === "string" ? req.query.to : period.toLabel,
      lang: req.query.lang === "fr" ? "fr" : "en",
    },
    error,
  });
}

router.get("/", (req, res) => page(req, res, 200, null));

// Building a PDF costs a little CPU; 60 files an hour is plenty for one person.
const limit = rateLimit({
  max: 60,
  windowMs: 60 * 60 * 1000,
  key: (req) => `user:${req.user._id}:compliance`,
});

const FILES = new Set([...FRAMEWORK_IDS.map((id) => `${id}.csv`), "summary.pdf"]);

router.get("/:file", limit, async (req, res, next) => {
  const file = req.params.file;
  if (!FILES.has(file)) return next();
  const parsed = query.safeParse(req.query);
  if (!parsed.success) return page(req, res, 400, BAD_LANG);
  const period = parsePeriod(parsed.data);
  if (!period) return page(req, res, 400, BAD_PERIOD);
  const { lang } = parsed.data;
  try {
    const data = await collect(models, req.user._id, period);
    res.set("Cache-Control", "no-store");
    if (file === "summary.pdf") {
      const pdf = await renderPdf(
        buildSummary(data, lang, {
          account: String(req.user.company || req.user.email),
          generatedAt: new Date(),
        })
      );
      res.set("Content-Type", "application/pdf");
      res.set(
        "Content-Disposition",
        `attachment; filename="evidence-summary_${period.fromLabel}_${period.toLabel}_${lang}.pdf"`
      );
      return res.send(pdf);
    }
    const id = /** @type {"pci" | "iso" | "nis2" | "law25"} */ (file.replace(/\.csv$/, ""));
    const { filename, headers, rows } = buildRows(id, data, lang);
    res.set("Content-Type", "text/csv; charset=utf-8");
    res.set("Content-Disposition", `attachment; filename="${filename}"`);
    return res.send(toCsv(headers, rows, lang));
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
