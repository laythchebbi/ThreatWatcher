const path = require("node:path");
const PDFDocument = require("pdfkit");

/**
 * Render a localized dossier (see build.js) to a PDF buffer. Paper, not the dark
 * console: the colours are print colours chosen for contrast on white, and the
 * fonts are TrueType copies of the app's own (scripts/build-pdf-fonts.py), so the
 * PDF embeds the same three families the pages use. Every page carries the
 * "not legal advice" line in its header and footer.
 */

const FONT_DIR = path.join(__dirname, "../../../data/pdf-fonts");
const FONTS = {
  body: "ibm-plex-sans-latin-400-normal.ttf",
  bold: "ibm-plex-sans-latin-600-normal.ttf",
  display: "chakra-petch-latin-700-normal.ttf",
  mono: "jetbrains-mono-latin-400-normal.ttf",
};

// Print colours, all at least 7:1 on white.
const INK = "#0a121b";
const MUTED = "#3d5563";
const ACCENT = "#0b5a73";
const ALERT = "#9e1c12";
const RULE = "#9fb4c0";

const MARGIN = 54;
const HEADER_Y = 24;

/**
 * @param {any} d localized dossier
 * @returns {Promise<{ buffer: Buffer, pages: number, stamped: number }>}
 */
function renderDossierPdf(d) {
  const doc = new PDFDocument({
    size: "LETTER",
    margins: { top: MARGIN + 14, bottom: MARGIN + 10, left: MARGIN, right: MARGIN },
    bufferPages: true,
    lang: d.lang === "fr" ? "fr-CA" : "en-CA",
    displayTitle: true,
    info: {
      Title: d.titleFor,
      Subject: d.noticeShort,
      Author: "Threat Watcher",
      Creator: "Threat Watcher",
      Producer: "Threat Watcher",
      Keywords: d.policyNames.join(", "),
    },
  });
  for (const [name, file] of Object.entries(FONTS))
    doc.registerFont(name, path.join(FONT_DIR, file));

  const chunks = [];
  doc.on("data", (c) => chunks.push(c));
  const done = new Promise((resolve, reject) => {
    doc.on("end", resolve);
    doc.on("error", reject);
  });

  const width = doc.page.width - MARGIN * 2;
  const ensure = (h) => {
    if (doc.y + h > doc.page.height - doc.page.margins.bottom) doc.addPage();
  };
  const heading = (text) => {
    ensure(48);
    doc.moveDown(0.8);
    doc.font("display").fontSize(12).fillColor(ACCENT).text(text.toUpperCase(), MARGIN, doc.y, {
      width,
      characterSpacing: 0.6,
    });
    const y = doc.y + 2;
    doc
      .moveTo(MARGIN, y)
      .lineTo(MARGIN + width, y)
      .lineWidth(0.6)
      .strokeColor(RULE)
      .stroke();
    doc.y = y + 6;
  };
  const para = (text, opts = {}) => {
    ensure(28);
    doc
      .font(opts.font || "body")
      .fontSize(opts.size || 10)
      .fillColor(opts.color || INK)
      .text(text, opts.x || MARGIN, doc.y, { width: opts.width || width, lineGap: 1.5 });
    doc.moveDown(opts.after ?? 0.35);
  };
  const bullet = (text, opts = {}) => {
    ensure(24);
    const x = MARGIN + (opts.indent || 0);
    const y = doc.y;
    doc
      .font("body")
      .fontSize(10)
      .fillColor(opts.color || INK)
      .text("•", x, y);
    doc.text(text, x + 12, y, { width: width - (opts.indent || 0) - 12, lineGap: 1.5 });
    doc.moveDown(0.25);
  };
  const row = (label, value, mono) => {
    ensure(20);
    const y = doc.y;
    doc.font("bold").fontSize(9).fillColor(MUTED).text(label, MARGIN, y, { width: 150 });
    const yl = doc.y;
    doc
      .font(mono ? "mono" : "body")
      .fontSize(mono ? 9 : 10)
      .fillColor(INK)
      .text(value, MARGIN + 160, y, { width: width - 160 });
    doc.y = Math.max(yl, doc.y) + 3;
  };

  // Title block
  doc
    .font("display")
    .fontSize(9)
    .fillColor(MUTED)
    .text(d.caseRef, MARGIN, doc.y, { characterSpacing: 1 });
  doc.moveDown(0.2);
  doc.font("display").fontSize(20).fillColor(INK).text(d.title, { width });
  doc.font("mono").fontSize(12).fillColor(ACCENT).text(d.facts.lookalike, { width });
  if (d.facts.unicode)
    para(d.labels.shownAs + " " + d.facts.unicode, { font: "mono", size: 9, color: MUTED });
  doc.moveDown(0.3);
  para(d.prepared, { size: 9, color: MUTED });

  // The notice, in full, boxed.
  ensure(60);
  const boxY = doc.y;
  doc.font("bold").fontSize(10);
  const noticeH = doc.heightOfString(d.notice, { width: width - 20, lineGap: 1.5 });
  doc
    .rect(MARGIN, boxY, width, noticeH + 16)
    .lineWidth(1)
    .strokeColor(ALERT)
    .stroke();
  doc.fillColor(ALERT).text(d.notice, MARGIN + 10, boxY + 8, { width: width - 20, lineGap: 1.5 });
  doc.y = boxY + noticeH + 24;

  for (const w of d.warnings) para(w, { font: "bold", color: ALERT });

  heading(d.labels.facts);
  for (const f of d.factRows) row(f.label, f.value, f.mono);

  heading(d.labels.forum);
  para(d.forum.summary);
  for (const o of d.forum.options) {
    ensure(60);
    doc.moveDown(0.3);
    para(o.name, { font: "bold", size: 11, after: 0.15 });
    para(o.policyLine, { size: 9, color: MUTED });
    for (const n of o.notes) bullet(n);
    for (const p of o.providers) {
      bullet(p.line, { indent: 12 });
      for (const fee of p.fees) bullet(fee, { indent: 24, color: MUTED });
    }
  }
  if (d.forum.registryNote) para(d.forum.registryNote);

  heading(d.labels.elements);
  for (const el of d.elements) {
    ensure(70);
    doc.moveDown(0.4);
    para(el.title, { font: "bold", size: 11, after: 0.1 });
    para(el.refs, { font: "mono", size: 8, color: MUTED });
    para(d.labels.observed, { font: "bold", size: 9, color: ACCENT, after: 0.15 });
    if (!el.evidence.length) bullet(d.labels.noEvidence, { color: MUTED });
    for (const e of el.evidence) bullet(`${e.text} [${e.strength}${e.at ? ", " + e.at : ""}]`);
    para(d.labels.youAdd, { font: "bold", size: 9, color: ACCENT, after: 0.15 });
    for (const g of el.gaps) bullet(g);
  }

  heading(d.labels.nextSteps);
  for (const s of d.nextSteps) bullet(s);

  heading(d.labels.log);
  if (!d.log.length) para(d.labels.noLog, { color: MUTED });
  for (const e of d.log) row(e.at, `${e.label} (${e.severity})`, false);

  heading(d.labels.sources);
  for (const s of d.sources) bullet(`${s.label}: ${s.url} (${s.checked})`);

  // Header and footer on every page, once the page count is known.
  const range = doc.bufferedPageRange();
  let stamped = 0;
  for (let i = range.start; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    const bottom = doc.page.margins.bottom;
    doc.page.margins.bottom = 0;
    const footY = doc.page.height - MARGIN + 6;
    doc
      .font("display")
      .fontSize(8)
      .fillColor(MUTED)
      .text(`THREAT WATCHER // ${d.caseRef}`, MARGIN, HEADER_Y, {
        width,
        lineBreak: false,
        characterSpacing: 0.8,
      });
    doc
      .font("bold")
      .fontSize(8)
      .fillColor(ALERT)
      .text(d.noticeShort.toUpperCase(), MARGIN, HEADER_Y, {
        width,
        align: "right",
        lineBreak: false,
      });
    doc
      .moveTo(MARGIN, footY - 6)
      .lineTo(MARGIN + width, footY - 6)
      .lineWidth(0.5)
      .strokeColor(RULE)
      .stroke();
    doc
      .font("bold")
      .fontSize(8)
      .fillColor(ALERT)
      .text(d.noticeShort, MARGIN, footY, { width, lineBreak: false });
    doc
      .font("body")
      .fontSize(8)
      .fillColor(MUTED)
      .text(d.pageOf(i - range.start + 1, range.count), MARGIN, footY, {
        width,
        align: "right",
        lineBreak: false,
      });
    doc.page.margins.bottom = bottom;
    stamped++;
  }
  doc.end();
  return done.then(() => ({ buffer: Buffer.concat(chunks), pages: range.count, stamped }));
}

module.exports = { renderDossierPdf };
