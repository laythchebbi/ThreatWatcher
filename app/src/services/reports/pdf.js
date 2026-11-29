// The report as a PDF in the Ops Center look: dark pages, thin cyan lines, Chakra Petch for
// headings, IBM Plex Sans for sentences, JetBrains Mono for figures and domain names. Only
// the vendored fonts are drawn with, so no standard (Helvetica, Times) font is ever embedded.
const PDFDocument = require("pdfkit");
const { formatter } = require("./i18n");
const { loadFonts } = require("./fonts");

// Colour tokens from public/css/styles.css.
const C = {
  bg0: "#05080d",
  bg1: "#0a121b",
  bg2: "#0f1a26",
  bg3: "#142233",
  grid: "#0b1621",
  line: "#12293a",
  lineStrong: "#4a6e84",
  fg0: "#e3f2f8",
  fg1: "#b5cfda",
  fg2: "#8aa8b6",
  fg3: "#7592a0",
  accent: "#4fc3e8",
  critical: "#ff6b5f",
  warn: "#ffb000",
  info: "#8fb8c8",
  safe: "#4fd18b",
};
const SEV_COLOR = { critical: C.critical, high: C.warn, medium: C.info, low: C.fg3 };
const GRADE_COLOR = { A: C.safe, B: C.safe, C: C.info, D: C.warn, F: C.critical };
const GRADES = ["A", "B", "C", "D", "F"];

const PAGE = { w: 612, h: 792 }; // US Letter
const X = 44;
const W = PAGE.w - 2 * X;
const TOP = 52;
const BOTTOM = 740; // content stops here; the footer sits below
const MAX_LOOKALIKES = 15;
const MAX_LEAKS = 10;

/**
 * @param {any} report from buildReport()
 * @returns {Promise<Buffer>}
 */
async function renderPdf(report) {
  const fonts = await loadFonts();
  const f = formatter(report.lang);
  const p = report.period;
  const docTitle = `${f.title(p)}, ${f.periodName(p)}`;

  const doc = new PDFDocument({
    size: "LETTER",
    margin: 0,
    bufferPages: true,
    autoFirstPage: false,
    lang: f.lang === "fr" ? "fr-CA" : "en-CA",
    displayTitle: true,
    info: {
      Title: `Threat Watcher ${docTitle}`,
      Author: "Threat Watcher",
      Subject: f.range(p),
      Creator: "Threat Watcher",
      Producer: "Threat Watcher",
      CreationDate: report.generatedAt,
      ModDate: report.generatedAt,
    },
  });
  for (const [name, bytes] of Object.entries(fonts)) doc.registerFont(name, bytes);

  const chunks = [];
  doc.on("data", (c) => chunks.push(c));
  const done = new Promise((resolve, reject) => {
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
  });

  doc.on("pageAdded", () => {
    doc.rect(0, 0, PAGE.w, PAGE.h).fill(C.bg0);
    doc.save().lineWidth(0.5).strokeColor(C.grid);
    for (let gx = 24; gx < PAGE.w; gx += 48) doc.moveTo(gx, 0).lineTo(gx, PAGE.h);
    for (let gy = 24; gy < PAGE.h; gy += 48) doc.moveTo(0, gy).lineTo(PAGE.w, gy);
    doc.stroke().restore();
  });

  let y = 0;
  const newPage = () => {
    doc.addPage();
    y = TOP;
  };
  const ensure = (h) => {
    if (y + h > BOTTOM) newPage();
  };

  /** Draw one line of text, cut with an ellipsis to fit `width`. */
  const line = (
    str,
    x,
    yy,
    { font = "sans", size = 9, color = C.fg0, width = W, align = "left", spacing = 0 } = {}
  ) => {
    doc.font(font).fontSize(size).fillColor(color);
    let s = String(str ?? "");
    const fits = (v) => doc.widthOfString(v, { characterSpacing: spacing }) <= width;
    if (!fits(s)) {
      while (s.length > 1 && !fits(`${s}…`)) s = s.slice(0, -1);
      s = `${s}…`;
    }
    doc.text(s, x, yy, { width, align, lineBreak: false, characterSpacing: spacing });
  };

  /** A wrapped paragraph; returns its height. */
  const para = (str, x, yy, { font = "sans", size = 8.5, color = C.fg2, width = W } = {}) => {
    doc.font(font).fontSize(size).fillColor(color);
    const h = doc.heightOfString(str, { width, lineGap: 1.5 });
    doc.text(str, x, yy, { width, lineGap: 1.5 });
    return h;
  };

  const hairline = (yy, color = C.line, x0 = X, x1 = X + W, width = 0.6) =>
    doc.save().lineWidth(width).strokeColor(color).moveTo(x0, yy).lineTo(x1, yy).stroke().restore();

  const box = (x, yy, w, h, { fill = C.bg1, stroke = C.line, dash = false } = {}) => {
    doc.save().lineWidth(0.6);
    if (dash) doc.dash(3, { space: 2.5 });
    doc.rect(x, yy, w, h).fillAndStroke(fill, stroke);
    doc.undash().restore();
  };

  let sectionNo = 0;
  /** A numbered heading; `need` keeps it on the page with the first block below it. */
  const section = (title, lede, need = 40) => {
    doc.font("sans").fontSize(8.5);
    const ledeH = lede ? doc.heightOfString(lede, { width: W, lineGap: 1.5 }) + 8 : 0;
    ensure(31 + ledeH + need);
    sectionNo += 1;
    y += 8;
    line(String(sectionNo).padStart(2, "0"), X, y, {
      font: "mono",
      size: 8,
      color: C.accent,
      width: 24,
    });
    line(title.toUpperCase(), X + 22, y - 1.5, {
      font: "display",
      size: 11.5,
      color: C.fg0,
      width: W - 22,
      spacing: 0.8,
    });
    y += 16;
    hairline(y, C.lineStrong);
    y += 7;
    if (lede) y += para(lede, X, y) + 8;
  };

  /**
   * A table: `cols` are { label, width, align?, mono?, color?(row) }, `cells(row)` the values.
   * Breaks across pages and repeats the header.
   */
  const table = (cols, rows, cells) => {
    const RH = 15;
    const header = () => {
      doc.rect(X, y, W, RH).fill(C.bg2);
      let x = X;
      for (const c of cols) {
        line(c.label.toUpperCase(), x + 5, y + 4.6, {
          font: "mono",
          size: 6.4,
          color: C.fg2,
          width: c.width - 10,
          align: c.align || "left",
          spacing: 0.4,
        });
        x += c.width;
      }
      y += RH;
    };
    ensure(RH * 2);
    header();
    rows.forEach((row, i) => {
      if (y + RH > BOTTOM) {
        newPage();
        header();
      }
      if (i % 2) doc.rect(X, y, W, RH).fill(C.bg1);
      let x = X;
      cells(row).forEach((v, ci) => {
        const c = cols[ci];
        const color = c.color ? c.color(row) : C.fg1;
        if (c.dot) doc.rect(x + 5, y + 5.5, 4, 4).fill(color);
        line(v, x + 5 + (c.dot ? 8 : 0), y + 3.8, {
          font: c.mono ? "mono" : "sans",
          size: c.mono ? 7.4 : 8,
          color,
          width: c.width - 10 - (c.dot ? 8 : 0),
          align: c.align || "left",
        });
        x += c.width;
      });
      hairline(y + RH, C.line);
      y += RH;
    });
  };

  // ── Page 1: masthead ────────────────────────────────────────────────────────
  newPage();
  y = 40;
  line(f.t("brand"), X, y, { font: "display", size: 13, color: C.fg0, width: 260, spacing: 1.6 });
  line(f.t("tagline"), X, y + 17, {
    font: "mono",
    size: 7.2,
    color: C.accent,
    width: 260,
    spacing: 1.6,
  });
  const full = report.edition === "full";
  const chip = f.t(full ? "editionFullShort" : "editionShareableShort");
  doc.font("mono").fontSize(7).fillColor(C.fg0);
  const chipW = doc.widthOfString(chip, { characterSpacing: 1 }) + 16;
  box(X + W - chipW, y, chipW, 16, { fill: C.bg1, stroke: full ? C.accent : C.safe });
  line(chip, X + W - chipW + 8, y + 5, {
    font: "mono",
    size: 7,
    color: full ? C.accent : C.safe,
    width: chipW - 10,
    spacing: 1,
  });
  const gen = new Date(report.generatedAt).toISOString().slice(0, 16).replace("T", " ");
  line(`${f.t("generated")} ${gen} UTC`, X + W - 220, y + 22, {
    font: "mono",
    size: 6.8,
    color: C.fg3,
    width: 220,
    align: "right",
  });
  y = 82;
  hairline(y, C.accent, X, X + W, 0.8);
  for (let tx = X; tx <= X + W; tx += W / 24) hairline(y + 2.5, C.lineStrong, tx, tx + 0.6, 2.5);
  y += 18;

  line(f.title(p), X, y, { font: "display", size: 24, color: C.fg0 });
  y += 30;
  line(f.periodName(p), X, y, { font: "displaySemi", size: 14, color: C.accent });
  y += 20;
  line(f.range(p), X, y, { size: 9.5, color: C.fg1 });
  y += 15;
  const who = report.account.company || report.account.email;
  line(`${f.t("preparedFor")} ${who}`, X, y, { size: 8.5, color: C.fg2, width: W / 2 });
  line(`${f.t("timezone")} ${report.account.timezone}`, X + W / 2, y, {
    font: "mono",
    size: 7.5,
    color: C.fg2,
    width: W / 2,
    align: "right",
  });
  y += 13;
  if (report.domains.length) {
    line(report.domains.map((d) => d.name).join("   "), X, y, {
      font: "mono",
      size: 7.5,
      color: C.fg3,
    });
    y += 13;
  }
  if (!full) {
    line(f.t("editionShareable"), X, y, { size: 8, color: C.safe });
    y += 13;
  }
  y += 8;

  // ── KPI tiles ───────────────────────────────────────────────────────────────
  const L = report.lookalikes;
  const tiles = [
    [f.t("kpiNew"), f.num(L.total), f.t("kpiNewSub"), C.accent],
    [f.t("kpiSevere"), f.num(L.severe), f.t("kpiSevereSub"), L.severe ? C.warn : C.accent],
    [f.t("kpiDetect"), f.duration(report.detection.medianHours), f.t("kpiDetectSub"), C.accent],
    [f.t("kpiStopped"), f.num(L.stoppedResolving), f.t("kpiStoppedSub"), C.accent],
  ];
  const gap = 8;
  const tw = (W - gap * 3) / 4;
  tiles.forEach(([label, value, sub, bar], i) => {
    const tx = X + i * (tw + gap);
    box(tx, y, tw, 80);
    doc.rect(tx, y, tw, 2).fill(bar);
    // Labels may take two lines (French runs long); the value sits below either way.
    doc.font("displaySemi").fontSize(7).fillColor(C.fg2);
    doc.text(label.toUpperCase(), tx + 9, y + 10, {
      width: tw - 18,
      height: 20,
      ellipsis: true,
      lineGap: 1,
      characterSpacing: 0.6,
    });
    line(value, tx + 9, y + 34, { font: "monoBold", size: 19, color: C.fg0, width: tw - 18 });
    line(sub, tx + 9, y + 62, { size: 7, color: C.fg3, width: tw - 18 });
  });
  y += 92;

  // ── 1. New lookalikes ───────────────────────────────────────────────────────
  section(f.t("s1"), f.t("s1Lede"));
  if (report.domains.length) {
    table(
      [
        { label: f.t("colDomain"), width: 176, mono: true },
        { label: f.t("colNew"), width: 72, align: "right", mono: true },
        { label: f.t("colSevere"), width: 92, align: "right", mono: true },
        { label: f.t("colLive"), width: 72, align: "right", mono: true },
        { label: f.t("colMedian"), width: W - 176 - 72 - 92 - 72, align: "right", mono: true },
      ],
      L.perDomain,
      (d) => [
        d.domain,
        f.num(d.new),
        f.num(d.severe),
        f.num(d.live),
        f.duration(d.medianDetectHours),
      ]
    );
    y += 12;
  }
  if (!L.rows.length) {
    ensure(20);
    line(f.t("s1None"), X, y, { size: 9, color: C.fg3 });
    y += 18;
  } else {
    ensure(40);
    line(f.t("s1Top").toUpperCase(), X, y, {
      font: "displaySemi",
      size: 7.5,
      color: C.fg2,
      spacing: 0.6,
    });
    y += 12;
    const shown = L.rows.slice(0, MAX_LOOKALIKES);
    table(
      [
        { label: f.t("colLookalike"), width: 124, mono: true, color: () => C.fg0 },
        { label: f.t("colDomain"), width: 96, mono: true },
        { label: f.t("colSeverity"), width: 60, dot: true, color: (r) => SEV_COLOR[r.severity] },
        { label: f.t("colFirstSeen"), width: 58, mono: true },
        { label: f.t("colRegistered"), width: 68, mono: true },
        { label: f.t("colDetectShort"), width: 70, align: "right", mono: true },
        { label: f.t("colState"), width: W - 124 - 96 - 60 - 58 - 68 - 70 },
      ],
      shown,
      (r) => [
        r.lookalike,
        r.domain,
        f.severity(r.severity),
        f.isoDate(r.firstSeenAt),
        f.isoDate(r.registeredAt) || f.t("na"),
        f.duration(r.detectHours),
        f.state(r.state),
      ]
    );
    y += 6;
    if (L.rows.length > shown.length) {
      line(f.t("s1More", { n: f.num(L.rows.length - shown.length) }), X, y, {
        size: 8,
        color: C.fg3,
      });
      y += 14;
    }
  }

  // ── 2. Time to detect ───────────────────────────────────────────────────────
  const D = report.detection;
  section(f.t("s2"), f.t("s2Lede"), D.known ? 110 : 20);
  if (!D.known) {
    line(L.total ? f.t("s2None") : f.t("s1None"), X, y, { size: 9, color: C.fg3 });
    y += 18;
  } else {
    const stats = [
      [f.t("median"), f.duration(D.medianHours)],
      [f.t("p90"), f.duration(D.p90Hours)],
      [f.t("within24"), `${f.num(D.within24h)} / ${f.num(D.known)}`],
    ];
    // Not upper-cased: "90e centile" must keep its lower-case ordinal.
    stats.forEach(([label, value], i) => {
      const sy = y + i * 31;
      line(label, X, sy, { font: "displaySemi", size: 8, color: C.fg2, width: 170, spacing: 0.3 });
      line(value, X, sy + 11, { font: "monoBold", size: 13, color: C.fg0, width: 170 });
    });
    const bx = X + 200;
    const bw = W - 200;
    const buckets = [
      [f.t("bucketDay"), D.buckets.day],
      [f.t("bucketWeek"), D.buckets.week],
      [f.t("bucketMonth"), D.buckets.month],
      [f.t("bucketOver"), D.buckets.over],
    ];
    const most = Math.max(1, ...buckets.map((b) => b[1]));
    buckets.forEach(([label, n], i) => {
      const by = y + 4 + i * 22;
      line(label, bx, by + 1, { size: 8, color: C.fg1, width: 96 });
      const track = bw - 96 - 34;
      doc.rect(bx + 96, by, track, 10).fill(C.bg3);
      if (n) doc.rect(bx + 96, by, Math.max(2, (track * n) / most), 10).fill(C.accent);
      line(f.num(n), bx + bw - 30, by + 1, {
        font: "mono",
        size: 8,
        color: C.fg0,
        width: 30,
        align: "right",
      });
    });
    y += 96;
    line(f.t("known", { k: f.num(D.known), n: f.num(D.total) }), X, y, { size: 8, color: C.fg3 });
    y += 16;
  }

  // ── 3. Takedowns ────────────────────────────────────────────────────────────
  const T = report.takedowns;
  section(f.t("s3"), f.t("s3Lede"), T ? 50 : 90);
  const tCells = [
    [f.t("colReported"), T ? f.num(T.reported) : f.t("na")],
    [f.t("colRemoved"), T ? f.num(T.removed) : f.t("na")],
    [f.t("colRefused"), T ? f.num(T.refused) : f.t("na")],
    [f.t("colOpen"), T ? f.num(T.open) : f.t("na")],
    [f.t("colRemoval"), T ? f.duration(T.medianHoursToRemoval) : f.t("na")],
  ];
  const cw = (W - 4 * 6) / 5;
  tCells.forEach(([label, value], i) => {
    const cx = X + i * (cw + 6);
    box(cx, y, cw, 48, { fill: T ? C.bg1 : C.bg0, stroke: T ? C.line : C.lineStrong, dash: !T });
    doc.font("displaySemi").fontSize(6.4).fillColor(C.fg2);
    doc.text(label.toUpperCase(), cx + 7, y + 6, {
      width: cw - 14,
      height: 20,
      ellipsis: true,
      lineGap: 0.5,
      characterSpacing: 0.4,
    });
    line(value, cx + 7, y + 29, {
      font: "monoBold",
      size: 12,
      color: T ? C.fg0 : C.fg3,
      width: cw - 14,
    });
  });
  y += 56;
  if (!T) y += para(f.t("s3Empty"), X, y, { size: 8.5, color: C.fg1 }) + 10;

  // ── 4. Posture trend ────────────────────────────────────────────────────────
  section(f.t("s4"), f.t("s4Lede"), 60);
  if (!report.posture.length) {
    line(f.t("noDomains"), X, y, { size: 9, color: C.fg3 });
    y += 18;
  } else {
    const cols = { domain: 156, start: 50, end: 50, checks: 76 };
    const chartX = X + cols.domain + cols.start + cols.end + cols.checks;
    const chartW = W - (chartX - X) - 8;
    const RH = 34;
    const head = () => {
      doc.rect(X, y, W, 15).fill(C.bg2);
      /** @type {[string, number, number][]} */
      const heads = [
        [f.t("colDomain"), X, cols.domain],
        [f.t("colStart"), X + cols.domain, cols.start],
        [f.t("colEnd"), X + cols.domain + cols.start, cols.end],
        [f.t("colChecks"), X + cols.domain + cols.start + cols.end, cols.checks],
        [f.t("colTrend"), chartX, chartW],
      ];
      for (const [label, hx, hw] of heads)
        line(label.toUpperCase(), hx + 5, y + 4.6, {
          font: "mono",
          size: 6.4,
          color: C.fg2,
          width: hw - 10,
          spacing: 0.4,
        });
      y += 15;
    };
    const badge = (grade, bx, by) => {
      if (!grade) {
        line(f.t("na"), bx, by + 3, { font: "mono", size: 7.5, color: C.fg3, width: 40 });
        return;
      }
      doc.save().lineWidth(0.8).rect(bx, by, 18, 16).stroke(GRADE_COLOR[grade]).restore();
      line(grade, bx, by + 3.4, {
        font: "display",
        size: 9.5,
        color: GRADE_COLOR[grade],
        width: 18,
        align: "center",
      });
    };
    ensure(RH + 15);
    head();
    for (const row of report.posture) {
      if (y + RH > BOTTOM) {
        newPage();
        head();
      }
      line(row.domain, X + 5, y + 8, {
        font: "mono",
        size: 8,
        color: C.fg0,
        width: cols.domain - 10,
      });
      if (!row.end)
        line(f.t("notChecked"), X + 5, y + 20, { size: 7, color: C.fg3, width: cols.domain - 10 });
      else if (!row.earlier)
        line(f.t("noEarlier"), X + 5, y + 20, { size: 7, color: C.fg3, width: cols.domain - 10 });
      badge(row.start, X + cols.domain + 5, y + 8);
      badge(row.end, X + cols.domain + cols.start + 5, y + 8);
      line(f.num(row.points.length), X + cols.domain + cols.start + cols.end + 5, y + 11, {
        font: "mono",
        size: 8,
        color: C.fg1,
        width: cols.checks - 10,
      });
      // Step chart: A at the top, F at the bottom, period start to end left to right.
      const cy = y + 5;
      const ch = RH - 10;
      const gy = (g) => cy + (GRADES.indexOf(g) / 4) * ch;
      const span = p.end.getTime() - p.start.getTime();
      const gx = (d) =>
        chartX + 5 + ((new Date(d).getTime() - p.start.getTime()) / span) * (chartW - 10);
      doc.save().lineWidth(0.4).strokeColor(C.line);
      for (const g of GRADES) doc.moveTo(chartX + 5, gy(g)).lineTo(chartX + chartW - 5, gy(g));
      doc.stroke().restore();
      const pts = [];
      if (row.start) pts.push({ x: chartX + 5, g: row.start });
      for (const pt of row.points) pts.push({ x: gx(pt.at), g: pt.grade });
      if (pts.length) {
        doc.save().lineWidth(1.2).strokeColor(C.accent);
        doc.moveTo(pts[0].x, gy(pts[0].g));
        for (let i = 1; i < pts.length; i++)
          doc.lineTo(pts[i].x, gy(pts[i - 1].g)).lineTo(pts[i].x, gy(pts[i].g));
        doc
          .lineTo(chartX + chartW - 5, gy(pts[pts.length - 1].g))
          .stroke()
          .restore();
        for (const pt of row.points)
          doc.circle(gx(pt.at), gy(pt.grade), 2).fill(GRADE_COLOR[pt.grade]);
      }
      line("A", chartX + chartW - 4, cy - 3, { font: "mono", size: 5.5, color: C.fg3, width: 8 });
      line("F", chartX + chartW - 4, cy + ch - 3, {
        font: "mono",
        size: 5.5,
        color: C.fg3,
        width: 8,
      });
      hairline(y + RH, C.line);
      y += RH;
    }
    const weak = report.posture.reduce((n, r) => n + r.weakEvents, 0);
    y += 6;
    line(`${f.t("weakEvents")}${f.lang === "fr" ? "\u00a0:" : ":"} ${f.num(weak)}`, X, y, {
      size: 8,
      color: C.fg3,
    });
    y += 16;
  }

  // ── 5. Actions taken ────────────────────────────────────────────────────────
  const A = report.actions;
  section(f.t("s5"), f.t("s5Lede"), 70);
  const acts = [
    [f.t("actDismissed"), A.sightings.dismiss],
    [f.t("actIgnored"), A.sightings.ignore],
    [f.t("actReopened"), A.sightings.reopen],
  ];
  if (A.mentions)
    acts.push(
      [f.t("actMentionDismissed"), A.mentions.dismiss],
      [f.t("actMentionReopened"), A.mentions.reopen]
    );
  ensure(acts.length * 16 + 20);
  const half = (W - 24) / 2;
  const actTop = y;
  for (const [label, n] of acts) {
    line(label, X, y, { size: 8.5, color: C.fg1, width: half - 40 });
    line(f.num(n), X + half - 40, y, {
      font: "mono",
      size: 8.5,
      color: C.fg0,
      width: 40,
      align: "right",
    });
    hairline(y + 12, C.line, X, X + half);
    y += 16;
  }
  let ry = actTop;
  const rx = X + half + 24;
  line(f.t("stateToday").toUpperCase(), rx, ry, {
    font: "displaySemi",
    size: 6.8,
    color: C.fg2,
    width: half,
    spacing: 0.5,
  });
  ry += 14;
  for (const s of ["open", "dismissed", "ignored"]) {
    const n = A.stateToday[s] || 0;
    line(f.state(s), rx, ry, { size: 8.5, color: C.fg1, width: 80 });
    const track = half - 80 - 34;
    doc.rect(rx + 80, ry + 1, track, 8).fill(C.bg3);
    if (n && L.total)
      doc
        .rect(rx + 80, ry + 1, Math.max(2, (track * n) / L.total), 8)
        .fill(s === "open" ? C.accent : C.fg3);
    line(f.num(n), rx + half - 30, ry, {
      font: "mono",
      size: 8.5,
      color: C.fg0,
      width: 30,
      align: "right",
    });
    ry += 16;
  }
  y = Math.max(y, ry) + 8;

  // ── 6. Leak mentions (full edition only) ────────────────────────────────────
  if (report.leaks) {
    const K = report.leaks;
    section(f.t("s6"), f.t("s6Lede"), 60);
    if (!K.rows.length) {
      line(f.t("s6None"), X, y, { size: 9, color: C.fg3 });
      y += 18;
    } else {
      ensure(40);
      line(
        `${f.t("srcDarkweb")} ${f.num(K.bySource.darkweb)}     ${f.t("srcHibp")} ${f.num(K.bySource.hibp)}`,
        X,
        y,
        { font: "mono", size: 8, color: C.fg1 }
      );
      y += 14;
      const ref = (r) => {
        if (r.source === "hibp") return r.sourceRef.replace(/^hibp:/, "");
        try {
          return new URL(r.sourceRef).hostname;
        } catch {
          return r.sourceRef;
        }
      };
      table(
        [
          { label: f.t("colSource"), width: 78 },
          { label: f.t("colRef"), width: 120, mono: true },
          { label: f.t("colDomain"), width: 100, mono: true },
          { label: f.t("colTerms"), width: 100, mono: true },
          { label: f.t("colSeverity"), width: 64, dot: true, color: (r) => SEV_COLOR[r.severity] },
          { label: f.t("colFirstSeen"), width: W - 78 - 120 - 100 - 100 - 64, mono: true },
        ],
        K.rows.slice(0, MAX_LEAKS),
        (r) => [
          r.source === "hibp" ? "HIBP" : f.t("srcDarkweb"),
          ref(r),
          r.domain,
          r.matchedTerms.join(", "),
          f.severity(r.severity),
          f.isoDate(r.firstSeenAt),
        ]
      );
    }
  }

  // ── Footers and running heads ───────────────────────────────────────────────
  const range = doc.bufferedPageRange();
  const edition = f.t(full ? "editionFullShort" : "editionShareableShort");
  for (let i = range.start; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    if (i > range.start)
      line(`THREAT WATCHER // ${docTitle}`, X, 28, {
        font: "mono",
        size: 6.8,
        color: C.fg3,
        spacing: 0.6,
      });
    hairline(756, C.line);
    line(`THREAT WATCHER // ${p.key} // ${edition}`, X, 764, {
      font: "mono",
      size: 6.8,
      color: C.fg3,
      width: W / 2,
      spacing: 0.6,
    });
    line(f.t("footerPage", { i: i - range.start + 1, n: range.count }), X + W / 2, 764, {
      font: "mono",
      size: 6.8,
      color: C.fg3,
      width: W / 2,
      align: "right",
    });
  }
  doc.end();
  return done;
}

module.exports = { renderPdf };
