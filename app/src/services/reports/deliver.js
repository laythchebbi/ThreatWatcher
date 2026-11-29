// Build a user's report files and email them through the shared mailer.
const { env } = require("../../config");
const logger = require("../../logger");
const { User } = require("../../models");
const mailer = require("../../lib/mailer");
const templates = require("../../lib/mail-templates");
const { buildReport } = require("./data");
const { renderPdf } = require("./pdf");
const { lookalikesCsv, summaryCsv } = require("./csv");
const { formatter } = require("./i18n");
const { CADENCES, isDue } = require("./periods");
const { snapshotPostures } = require("./posture-history");

const NAMES = {
  en: { shareable: "-shareable", lookalikes: "lookalikes", summary: "summary" },
  fr: { shareable: "-partageable", lookalikes: "domaines-sosies", summary: "sommaire" },
};
const CSV_TYPE = "text/csv; charset=utf-8";

/**
 * The PDF and both CSV files for one user and period.
 * @param {any} user @param {any} period
 * @param {{ edition: "full"|"shareable", lang: "en"|"fr", now?: Date }} opts
 */
async function reportFiles(user, period, { edition, lang, now = new Date() }) {
  const report = await buildReport({ user, period, edition, lang, now });
  const n = NAMES[lang] || NAMES.en;
  const base = `threat-watcher-${period.key}-${lang}${edition === "shareable" ? n.shareable : ""}`;
  return {
    report,
    pdf: {
      filename: `${base}.pdf`,
      content: await renderPdf(report),
      contentType: "application/pdf",
    },
    lookalikes: {
      filename: `${base}-${n.lookalikes}.csv`,
      content: Buffer.from(lookalikesCsv(report), "utf8"),
      contentType: CSV_TYPE,
    },
    summary: {
      filename: `${base}-${n.summary}.csv`,
      content: Buffer.from(summaryCsv(report), "utf8"),
      contentType: CSV_TYPE,
    },
  };
}

/** The email for a built report: subject and short summary in the report's language. */
function reportMail(files) {
  const r = files.report;
  const f = formatter(r.lang);
  const p = r.period;
  const title = f.lang === "en" ? f.title(p).toLowerCase() : f.title(p);
  const paragraphs = [
    f.t("mailIntro", { range: f.range(p) }),
    f.t("mailFigures", {
      n: f.num(r.lookalikes.total),
      s: f.num(r.lookalikes.severe),
      d: f.duration(r.detection.medianHours),
    }),
  ];
  if (r.leaks) paragraphs.push(f.t("mailLeaks", { n: f.num(r.leaks.total) }));
  paragraphs.push(f.t(r.edition === "shareable" ? "mailShareableNote" : "mailFullNote"));
  paragraphs.push(f.t("mailSettings"));
  return templates.scheduledReport({
    subject: f.t("mailSubject", { title, period: f.periodName(p) }),
    paragraphs,
    link: { href: `${env.BASE_URL}/settings/reports`, label: f.t("mailButton") },
  });
}

/**
 * Send one report. Throws when the mailer does.
 * @param {any} user @param {any} period @param {Date} now
 */
async function sendReport(user, period, now) {
  const files = await reportFiles(user, period, {
    edition: user.reports?.edition || "full",
    lang: user.reports?.lang || "en",
    now,
  });
  await mailer.send({
    to: user.email,
    ...reportMail(files),
    attachments: [files.pdf, files.lookalikes, files.summary],
  });
}

/**
 * Send every report that is due. Each period is claimed with a compare-and-set on
 * `reports.lastPeriod` first, so two ticks (or two processes) never send it twice; a failed
 * send puts the old value back and the next tick tries again.
 * @param {Date} [now]
 * @returns {Promise<number>} reports sent
 */
async function runDueReports(now = new Date()) {
  await snapshotPostures();
  const users = await User.find({
    "reports.cadence": { $in: CADENCES },
    emailVerifiedAt: { $ne: null },
  }).lean();
  let sent = 0;
  for (const user of users) {
    const period = isDue(user, now);
    if (!period) continue;
    const prev = user.reports.lastPeriod ?? null;
    const claim = await User.updateOne(
      { _id: user._id, "reports.lastPeriod": prev },
      { $set: { "reports.lastPeriod": period.key } }
    );
    if (!claim.modifiedCount) continue;
    try {
      await sendReport(user, period, now);
      await User.updateOne({ _id: user._id }, { $unset: { "reports.lastError": 1 } });
      sent += 1;
    } catch (err) {
      logger.error({ err, userId: String(user._id), period: period.key }, "report not sent");
      await User.updateOne(
        { _id: user._id, "reports.lastPeriod": period.key },
        prev === null
          ? {
              $unset: { "reports.lastPeriod": 1 },
              $set: { "reports.lastError": String(err.message || err).slice(0, 200) },
            }
          : {
              $set: {
                "reports.lastPeriod": prev,
                "reports.lastError": String(err.message || err).slice(0, 200),
              },
            }
      );
    }
  }
  return sent;
}

module.exports = { reportFiles, reportMail, sendReport, runDueReports };
