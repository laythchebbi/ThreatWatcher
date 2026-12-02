const path = require("node:path");
const PDFDocument = require("pdfkit");

const FONT_DIR = path.join(__dirname, "../../../data/pdf-fonts");
const FONTS = {
  sans: path.join(FONT_DIR, "ibm-plex-sans-400.ttf"),
  bold: path.join(FONT_DIR, "ibm-plex-sans-600.ttf"),
  mono: path.join(FONT_DIR, "jetbrains-mono-700.ttf"),
};
// Same values as public/css/briefing.css.
const C = {
  ink: "#111111",
  muted: "#45474d",
  rule: "#c9c9c4",
  panel: "#f4f4f0",
  mark: "#ffe066",
  markLine: "#a4161a",
};
const MARGIN = { top: 54, bottom: 54, left: 60, right: 60 };
const MONO_ADVANCE = 0.6; // JetBrains Mono advance width, in em

/** True when the named registered font has a glyph for every code point of `s`. */
function covers(doc, name, s) {
  doc.font(name);
  const f = doc._font.font;
  return Array.from(s).every((ch) => f.hasGlyphForCodePoint(ch.codePointAt(0)));
}

/**
 * Sentence text in Plex Sans, switching to the mono face for characters Plex lacks
 * (Cyrillic and Greek in a tell), and "?" for anything neither face has.
 */
function richText(doc, str, x, y, opts, face = "sans") {
  const runs = [];
  for (const ch of Array.from(str)) {
    const font = covers(doc, face, ch) ? face : covers(doc, "mono", ch) ? "mono" : face;
    const text = font === face && !covers(doc, face, ch) ? "?" : ch;
    const last = runs[runs.length - 1];
    if (last && last.font === font) last.text += text;
    else runs.push({ font, text });
  }
  runs.forEach((r, i) => {
    const more = i < runs.length - 1;
    doc.font(r.font);
    if (i === 0) doc.text(r.text, x, y, { ...opts, continued: more });
    else doc.text(r.text, { ...opts, continued: more });
  });
}

/** The marked domain on one line: yellow behind changed text, a red underline, a red bar for a gap. */
function drawDomain(doc, segs, x, y, size) {
  doc.font("mono").fontSize(size);
  let cx = x;
  for (const s of segs) {
    if (s.mark === "gap") {
      doc.rect(cx + size * 0.06, y - size * 0.05, size * 0.14, size * 1.15).fill(C.markLine);
      cx += size * 0.26;
      continue;
    }
    const text = Array.from(s.text)
      .map((ch) => (covers(doc, "mono", ch) ? ch : "?"))
      .join("");
    doc.font("mono").fontSize(size);
    const w = doc.widthOfString(text);
    if (s.mark !== "same") {
      doc.rect(cx - 1, y - size * 0.12, w + 2, size * 1.3).fill(C.mark);
      doc.rect(cx - 1, y + size * 1.12, w + 2, Math.max(1.5, size * 0.08)).fill(C.markLine);
    }
    doc.fillColor(C.ink).text(text, cx, y, { lineBreak: false });
    cx += w;
  }
}

/** Largest mono size up to `max` that fits `segs` in `width`. */
function fitSize(segs, width, max) {
  const chars = segs.reduce((n, s) => n + (s.mark === "gap" ? 0.45 : Array.from(s.text).length), 0);
  return Math.max(9, Math.min(max, width / (Math.max(chars, 1) * MONO_ADVANCE)));
}

function heading(doc, text, x, width) {
  doc.moveDown(0.9);
  doc.font("bold").fontSize(13).fillColor(C.ink).text(text, x, doc.y, { width });
  doc.moveDown(0.3);
}

function list(doc, items, x, width, numbered) {
  items.forEach((item, i) => {
    doc.font("sans").fontSize(11);
    const h = doc.heightOfString(item, { width: width - 20, lineGap: 2 });
    if (doc.y + h > doc.page.height - MARGIN.bottom) doc.addPage(); // keep number and text together
    const y = doc.y;
    doc
      .font(numbered ? "bold" : "sans")
      .fontSize(11)
      .fillColor(C.ink);
    doc.text(numbered ? `${i + 1}.` : "•", x, y, { width: 18, lineBreak: false });
    doc.fillColor(C.ink).fontSize(11);
    richText(doc, item, x + 20, y, { width: width - 20, lineGap: 2 });
    doc.moveDown(0.35);
  });
}

function drawCard(doc, card) {
  const x = MARGIN.left;
  const width = doc.page.width - MARGIN.left - MARGIN.right;
  const { t } = card;

  doc.font("bold").fontSize(9).fillColor(C.muted);
  richText(doc, t.kicker.toUpperCase(), x, MARGIN.top, { width, characterSpacing: 1 }, "bold");
  doc.moveDown(0.3);
  doc.font("bold").fontSize(24).fillColor(C.ink).text(t.title, x, doc.y, { width });
  doc.moveDown(0.3);
  doc.fontSize(11).fillColor(C.muted);
  richText(doc, t.lede, x, doc.y, { width, lineGap: 2 });

  // The two addresses in a panel.
  const pad = 14;
  const inner = width - pad * 2;
  const realSize = fitSize(card.real, inner, 16);
  const fakeSize = fitSize(card.fake, inner, 26);
  const top = doc.y + 14;
  const height = pad + 12 + realSize * 1.4 + 14 + 12 + fakeSize * 1.5 + 12 + 14 + pad;
  doc.rect(x, top, width, height).fill(C.panel);
  doc.rect(x, top, 3, height).fill(C.ink);
  let y = top + pad;
  doc
    .font("bold")
    .fontSize(9)
    .fillColor(C.muted)
    .text(t.real.toUpperCase(), x + pad, y, {
      characterSpacing: 1,
      lineBreak: false,
    });
  y += 14;
  drawDomain(doc, card.real, x + pad, y, realSize);
  y += realSize * 1.4 + 14;
  doc
    .font("bold")
    .fontSize(9)
    .fillColor(C.muted)
    .text(t.fake.toUpperCase(), x + pad, y, {
      characterSpacing: 1,
      lineBreak: false,
    });
  y += 14;
  drawDomain(doc, card.fake, x + pad, y, fakeSize);
  y += fakeSize * 1.5 + 12;
  doc
    .font("sans")
    .fontSize(9)
    .fillColor(C.muted)
    .text(t.legend, x + pad, y, {
      width: inner,
      lineBreak: false,
    });
  doc.x = x;
  doc.y = top + height;

  heading(doc, t.spot, x, width);
  if (!card.screenshot) {
    list(doc, card.tells, x, width, false);
  } else {
    // The screenshot sits beside the tells so the card stays on one page.
    const gutter = 18;
    const listW = Math.round(width * 0.56);
    const shotX = x + listW + gutter;
    const shotW = width - listW - gutter;
    const startY = doc.y;
    list(doc, card.tells, x, listW, false);
    const leftEnd = doc.y;
    const img = doc.openImage(card.screenshot.bytes);
    const scale = Math.min(shotW / img.width, 230 / img.height, 1);
    const w = img.width * scale;
    const h = img.height * scale;
    doc.image(img, shotX, startY + 2, { width: w, height: h });
    doc
      .rect(shotX, startY + 2, w, h)
      .lineWidth(0.5)
      .strokeColor(C.rule)
      .stroke();
    doc.font("sans").fontSize(9).fillColor(C.muted);
    richText(doc, `${t.look}. ${t.caption}.`, shotX, startY + h + 6, { width: shotW });
    doc.y = Math.max(leftEnd, doc.y);
    doc.x = x;
  }

  heading(doc, t.todo, x, width);
  list(doc, card.actions, x, width, true);

  // Footer below the bottom margin: lift the margin so pdfkit does not start a new page.
  const bottom = doc.page.margins.bottom;
  doc.page.margins.bottom = 0;
  const fy = doc.page.height - 36;
  doc
    .moveTo(x, fy - 8)
    .lineTo(x + width, fy - 8)
    .lineWidth(0.5)
    .strokeColor(C.rule)
    .stroke();
  doc.fontSize(8.5).fillColor(C.muted);
  richText(doc, t.footer, x, fy, { width, lineBreak: false });
  doc.page.margins.bottom = bottom;
}

/**
 * One Letter page per card (a long card may run onto a second), fonts embedded as subsets.
 * @param {ReturnType<typeof import("./card").buildCard>[]} cards
 * @returns {Promise<Buffer>}
 */
function renderPdf(cards) {
  return new Promise((resolve, reject) => {
    const first = cards[0];
    const doc = new PDFDocument({
      size: "LETTER",
      margins: MARGIN,
      autoFirstPage: false,
      lang: first.htmlLang,
      displayTitle: true,
      info: {
        Title: `${first.t.title}: ${first.lookalike}`,
        Subject: first.t.kicker,
        Producer: "Threat Watcher",
        Creator: "Threat Watcher",
      },
    });
    const chunks = [];
    doc.on("data", (c) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
    for (const [name, file] of Object.entries(FONTS)) doc.registerFont(name, file);
    for (const card of cards) {
      doc.addPage();
      drawCard(doc, card);
    }
    doc.end();
  });
}

module.exports = { renderPdf };
