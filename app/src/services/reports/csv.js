// The report's two CSV files. RFC 4180 quoting, CRLF, UTF-8 with a BOM so spreadsheet apps
// read accents. French uses ";" and the decimal comma, as Excel does in fr-CA.
const { LEAK_SOURCES, leakSourceLabel } = require("../../lib/leak-sources");
const { formatter } = require("./i18n");

const BOM = "\ufeff";

/** One CSV cell: formula triggers defused with a leading quote, then RFC 4180 quoting. */
function cell(value, sep) {
  if (value == null) return "";
  let s = String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  if (s.includes(sep) || /["\r\n]/.test(s)) s = `"${s.replace(/"/g, '""')}"`;
  return s;
}

const iso = (d) => (d ? new Date(d).toISOString().replace(/\.\d{3}Z$/, "Z") : "");

function writer(lang) {
  const sep = lang === "fr" ? ";" : ",";
  const number = (n) => (n == null ? "" : lang === "fr" ? String(n).replace(".", ",") : String(n));
  const line = (cells) => cells.map((c) => cell(c, sep)).join(sep);
  const join = (lines) => `${BOM}${lines.join("\r\n")}\r\n`;
  return { sep, number, line, join };
}

/** One row per new lookalike in the period. */
function lookalikesCsv(report) {
  const f = formatter(report.lang);
  const w = writer(f.lang);
  const yes = (b) => (b ? f.t("yes") : f.t("no"));
  const rows = report.lookalikes.rows.map((r) =>
    w.line([
      r.domain,
      r.lookalike,
      f.severity(r.severity),
      iso(r.firstSeenAt),
      iso(r.registeredAt),
      w.number(r.detectHours),
      r.registrar,
      yes(r.resolves),
      yes(r.loginForm),
      f.state(r.state),
    ])
  );
  return w.join([f.t("csvLookalikeHeader"), ...rows]);
}

/** Section, domain, metric, value, note: every figure the PDF prints. */
function summaryCsv(report) {
  const f = formatter(report.lang);
  const w = writer(f.lang);
  const all = f.t("csvAll");
  const out = [
    w.line([
      f.t("csvSection"),
      f.t("csvDomain"),
      f.t("csvMetric"),
      f.t("csvValue"),
      f.t("csvNote"),
    ]),
  ];
  const row = (section, domain, metric, value, note = "") =>
    out.push(
      w.line([
        f.t(section),
        domain,
        metric,
        typeof value === "number" ? w.number(value) : value,
        note,
      ])
    );
  const h = f.t("unitHours");

  const L = report.lookalikes;
  row("s1", all, f.t("colNew"), L.total);
  row("s1", all, f.t("colSevere"), L.severe);
  row("s1", all, f.t("colLive"), L.liveNow);
  row("s1", all, f.t("kpiStopped"), L.stoppedResolving);
  for (const s of ["critical", "high", "medium", "low"])
    row("s1", all, f.severity(s), L.bySeverity[s]);
  for (const d of L.perDomain) {
    row("s1", d.domain, f.t("colNew"), d.new);
    row("s1", d.domain, f.t("colSevere"), d.severe);
    row("s1", d.domain, f.t("colLive"), d.live);
    row("s1", d.domain, f.t("colMedian"), d.medianDetectHours ?? "", h);
  }

  const D = report.detection;
  row("s2", all, f.t("median"), D.medianHours ?? "", h);
  row("s2", all, f.t("p90"), D.p90Hours ?? "", h);
  row("s2", all, f.t("within24"), D.within24h);
  row("s2", all, f.t("csvKnown"), D.known, `/ ${D.total}`);
  row("s2", all, f.t("bucketDay"), D.buckets.day);
  row("s2", all, f.t("bucketWeek"), D.buckets.week);
  row("s2", all, f.t("bucketMonth"), D.buckets.month);
  row("s2", all, f.t("bucketOver"), D.buckets.over);

  const T = report.takedowns;
  const tk = [
    ["colReported", T?.reported],
    ["colRemoved", T?.removed],
    ["colRefused", T?.refused],
    ["colOpen", T?.open],
    ["colRemoval", T?.medianHoursToRemoval],
  ];
  for (const [k, v] of tk) {
    if (!T) row("s3", all, f.t(k), "", f.t("csvNoData"));
    else row("s3", all, f.t(k), v ?? "", k === "colRemoval" ? h : "");
  }

  for (const p of report.posture) {
    row("s4", p.domain, f.t("colStart"), p.start ?? "");
    row("s4", p.domain, f.t("colEnd"), p.end ?? "");
    row("s4", p.domain, f.t("colChecks"), p.points.length);
    row("s4", p.domain, f.t("weakEvents"), p.weakEvents);
  }

  const A = report.actions;
  row("s5", all, f.t("actDismissed"), A.sightings.dismiss);
  row("s5", all, f.t("actIgnored"), A.sightings.ignore);
  row("s5", all, f.t("actReopened"), A.sightings.reopen);
  if (A.mentions) {
    row("s5", all, f.t("actMentionDismissed"), A.mentions.dismiss);
    row("s5", all, f.t("actMentionReopened"), A.mentions.reopen);
  }
  for (const s of ["open", "dismissed", "ignored"])
    row("s5", all, f.state(s), A.stateToday[s] || 0, f.t("stateToday"));

  if (report.leaks) {
    for (const s of LEAK_SOURCES) {
      const n = report.leaks.bySource[s] || 0;
      if (n || s === "darkweb" || s === "hibp") row("s6", all, leakSourceLabel(s, f.lang), n);
    }
  }
  return w.join(out);
}

module.exports = { lookalikesCsv, summaryCsv, cell };
