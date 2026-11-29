/**
 * Lay out the summary model (summary.js) as a PDF. The app's own vendored WOFF2 fonts are
 * decompressed to TrueType in memory and embedded as subsets, so the file needs no system font
 * and `pdffonts` lists only embedded fonts. White paper and dark text: this one is printed and
 * filed, unlike the dark screens.
 */

const fs = require("node:fs");
const path = require("node:path");
const PDFDocument = require("pdfkit");
const wawoff2 = require("wawoff2");

const FONT_DIR = path.join(__dirname, "../../public/fonts");
const FONT_FILES = {
  body: "ibm-plex-sans-latin-400-normal.woff2",
  bold: "ibm-plex-sans-latin-600-normal.woff2",
  mono: "jetbrains-mono-latin-400-normal.woff2",
};

const INK = "#14171c";
const MUTED = "#4a5260";
const RULE = "#c9ced6";
const ACCENT = "#0b6e4f";

/** @type {Promise<Record<string, Buffer>> | null} */
let fontsPromise = null;

/**
 * TrueType buffers for the three faces, decoded once per process. One at a time, copied at
 * once: wawoff2 returns a view into WebAssembly memory that the next call overwrites, so
 * decoding in parallel hands pdfkit garbage ("Unknown font format").
 */
function loadFonts() {
  fontsPromise ||= (async () => {
    /** @type {Record<string, Buffer>} */
    const out = {};
    for (const [key, file] of Object.entries(FONT_FILES)) {
      out[key] = Buffer.from(await wawoff2.decompress(fs.readFileSync(path.join(FONT_DIR, file))));
    }
    return out;
  })();
  return fontsPromise;
}

/**
 * @param {ReturnType<typeof import("./summary").buildSummary>} model
 * @returns {Promise<Buffer>}
 */
async function renderPdf(model) {
  const fonts = await loadFonts();
  const doc = new PDFDocument({
    size: "LETTER",
    margins: { top: 56, bottom: 64, left: 60, right: 60 },
    bufferPages: true,
    lang: model.lang === "fr" ? "fr-CA" : "en-CA",
    info: {
      Title: model.title,
      Subject: model.subtitle,
      Author: "Threat Watcher",
      Creator: "Threat Watcher",
      Producer: "Threat Watcher",
    },
  });
  for (const [key, buf] of Object.entries(fonts)) doc.registerFont(key, buf);

  const chunks = [];
  doc.on("data", (c) => chunks.push(c));
  const done = new Promise((resolve, reject) => {
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
  });

  const width = doc.page.width - doc.page.margins.left - doc.page.margins.right;
  const left = doc.page.margins.left;
  const bottomLimit = () => doc.page.height - doc.page.margins.bottom;
  const rule = () => {
    doc.moveDown(0.4);
    doc
      .moveTo(left, doc.y)
      .lineTo(left + width, doc.y)
      .lineWidth(0.6)
      .strokeColor(RULE)
      .stroke();
    doc.moveDown(0.6);
  };
  const label = (text) => {
    doc
      .font("bold")
      .fontSize(8.5)
      .fillColor(MUTED)
      .text(text.toUpperCase(), left, doc.y, { width, characterSpacing: 0.6 });
    doc.moveDown(0.15);
  };
  const para = (text, size = 10) => {
    doc.font("body").fontSize(size).fillColor(INK).text(text, left, doc.y, { width, lineGap: 2 });
    doc.moveDown(0.5);
  };
  const pairs = (rows) => {
    for (const [k, v] of rows) {
      const y = doc.y;
      doc
        .font("body")
        .fontSize(9.5)
        .fillColor(INK)
        .text(k, left, y, { width: width * 0.6 });
      const yAfterKey = doc.y;
      doc
        .font("mono")
        .fontSize(9.5)
        .fillColor(INK)
        .text(v, left + width * 0.62, y, { width: width * 0.38 });
      doc.y = Math.max(yAfterKey, doc.y) + 2;
    }
    doc.moveDown(0.4);
  };

  // Cover block.
  doc
    .font("bold")
    .fontSize(9)
    .fillColor(ACCENT)
    .text("THREAT WATCHER", left, doc.y, { characterSpacing: 1.2 });
  doc.moveDown(0.3);
  doc.font("bold").fontSize(19).fillColor(INK).text(model.title, { width });
  doc.moveDown(0.2);
  doc.font("body").fontSize(10.5).fillColor(MUTED).text(model.subtitle, { width });
  rule();
  pairs(model.meta);
  doc
    .font("bold")
    .fontSize(10.5)
    .fillColor(INK)
    .text(model.statement, left, doc.y, { width, lineGap: 2 });
  doc.moveDown(0.5);
  for (const note of model.notes) para(note, 9.5);

  for (const s of model.sections) {
    if (doc.y > bottomLimit() - 160) doc.addPage();
    rule();
    doc.font("bold").fontSize(13.5).fillColor(INK).text(s.name, left, doc.y, { width });
    doc.moveDown(0.5);
    label(model.labels.requirement);
    para(s.requirement);
    label(model.labels.shows);
    para(s.shows);
    label(model.labels.counts);
    pairs(s.counts);
    label(model.labels.limits);
    para(s.limits);
    doc
      .font("bold")
      .fontSize(10)
      .fillColor(INK)
      .text(s.statement, left, doc.y, { width, lineGap: 2 });
    doc.moveDown(0.5);
    label(model.labels.source);
    para(s.source, 9);
    label(model.labels.file);
    doc.font("mono").fontSize(9).fillColor(INK).text(s.file, left, doc.y, { width });
    doc.moveDown(0.6);
  }

  // Page numbers, written below the bottom margin without starting a new page.
  const range = doc.bufferedPageRange();
  for (let i = range.start; i < range.start + range.count; i += 1) {
    doc.switchToPage(i);
    const keep = doc.page.margins.bottom;
    doc.page.margins.bottom = 0;
    doc
      .font("mono")
      .fontSize(8)
      .fillColor(MUTED)
      .text(model.page(i + 1, range.count), left, doc.page.height - 40, { width, align: "right" });
    doc.page.margins.bottom = keep;
  }
  doc.end();
  return done;
}

module.exports = { renderPdf };
