// A small PDF 1.4 writer: A4 pages, Helvetica and Helvetica-Bold (two of the standard 14
// fonts, so nothing is embedded), WinAnsi text, filled rectangles and lines, no compression.
// Enough for a one- or two-page report without adding a dependency to the shared lockfile.

const A4 = { width: 595, height: 842 };

// Helvetica advance widths (AFM, per 1000 em) for ASCII 32..126.
// prettier-ignore
const WIDTHS = [
  278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
  556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
  1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
  667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
  333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
  556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
const BOLD_FACTOR = 1.06; // Helvetica-Bold runs about 6% wider; close enough for wrapping

/** Width in points of `str` at `size`. */
function textWidth(str, size, font = "regular") {
  let units = 0;
  for (const ch of String(str)) {
    const c = ch.codePointAt(0) || 0;
    units += c >= 32 && c <= 126 ? WIDTHS[c - 32] : 556;
  }
  return (units / 1000) * size * (font === "bold" ? BOLD_FACTOR : 1);
}

/** Greedy word wrap to `maxWidth` points; a word longer than the line keeps its own line. */
function wrap(str, maxWidth, size, font = "regular") {
  const words = String(str).split(/\s+/).filter(Boolean);
  const lines = [];
  let line = "";
  for (const w of words) {
    const next = line ? `${line} ${w}` : w;
    if (line && textWidth(next, size, font) > maxWidth) {
      lines.push(line);
      line = w;
    } else {
      line = next;
    }
  }
  if (line) lines.push(line);
  return lines;
}

/**
 * Body of a PDF literal string. Latin-1 printable characters pass (high ones as octal), the
 * three specials are escaped, control characters become spaces, everything else is "?".
 */
function encodeText(str) {
  let out = "";
  for (const ch of String(str)) {
    const c = ch.codePointAt(0) || 0;
    if (c < 32) out += " ";
    else if (ch === "(" || ch === ")" || ch === "\\") out += `\\${ch}`;
    else if (c <= 126) out += ch;
    else if (c >= 160 && c <= 255) out += `\\${c.toString(8)}`;
    else out += "?";
  }
  return out;
}

const num = (n) => String(Number(n.toFixed(2)));
const rgb = (c) => c.map(num).join(" ");

function pdfDate(d) {
  const p = (n) => String(n).padStart(2, "0");
  return `D:${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
}

/** Coordinates are in points from the top-left corner of an A4 page. */
function createPage() {
  const ops = [];
  const H = A4.height;
  return {
    ops,
    /** @param {number} x @param {number} y @param {number} w @param {number} h @param {{ fill?: number[] }} [opts] */
    rect(x, y, w, h, opts = {}) {
      const { fill = [0, 0, 0] } = opts;
      ops.push(`${rgb(fill)} rg ${num(x)} ${num(H - y - h)} ${num(w)} ${num(h)} re f`);
    },
    /** @param {number} x1 @param {number} y1 @param {number} x2 @param {number} y2 @param {{ color?: number[], width?: number }} [opts] */
    line(x1, y1, x2, y2, opts = {}) {
      const { color = [0, 0, 0], width = 1 } = opts;
      ops.push(
        `${rgb(color)} RG ${num(width)} w ${num(x1)} ${num(H - y1)} m ${num(x2)} ${num(H - y2)} l S`
      );
    },
    /**
     * `y` is the baseline.
     * @param {number} x @param {number} y @param {string} str
     * @param {{ size?: number, font?: "regular" | "bold", color?: number[] }} [opts]
     */
    text(x, y, str, opts = {}) {
      const { size = 11, font = "regular", color = [0, 0, 0] } = opts;
      const f = font === "bold" ? "F2" : "F1";
      ops.push(
        `BT /${f} ${num(size)} Tf ${rgb(color)} rg ${num(x)} ${num(H - y)} Td (${encodeText(str)}) Tj ET`
      );
    },
  };
}

/**
 * @param {{ title?: string, producer?: string, creator?: string, creationDate?: Date }} [info]
 */
function createPdf(info = {}) {
  const pages = [];
  return {
    width: A4.width,
    height: A4.height,
    page() {
      const p = createPage();
      pages.push(p);
      return p;
    },
    pageCount: () => pages.length,
    /** A page already made, still writable (footers that need the page count). */
    pageAt: (i) => pages[i],
    /** @returns {Buffer} */
    toBuffer() {
      if (!pages.length) pages.push(createPage());
      const objects = [];
      const kids = pages.map((_, i) => `${6 + i * 2} 0 R`).join(" ");
      objects.push("<< /Type /Catalog /Pages 2 0 R >>");
      objects.push(`<< /Type /Pages /Kids [${kids}] /Count ${pages.length} >>`);
      objects.push(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
      );
      objects.push(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
      );
      const infoParts = [];
      if (info.title) infoParts.push(`/Title (${encodeText(info.title)})`);
      if (info.producer) infoParts.push(`/Producer (${encodeText(info.producer)})`);
      if (info.creator) infoParts.push(`/Creator (${encodeText(info.creator)})`);
      if (info.creationDate) infoParts.push(`/CreationDate (${pdfDate(info.creationDate)})`);
      objects.push(`<< ${infoParts.join(" ")} >>`);
      pages.forEach((p, i) => {
        objects.push(
          `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${A4.width} ${A4.height}] ` +
            `/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${7 + i * 2} 0 R >>`
        );
        const stream = p.ops.join("\n");
        objects.push(
          `<< /Length ${Buffer.byteLength(stream, "latin1")} >>\nstream\n${stream}\nendstream`
        );
      });

      let out = "%PDF-1.4\n%\xe2\xe3\xcf\xd3\n";
      const offsets = [];
      objects.forEach((body, i) => {
        offsets.push(Buffer.byteLength(out, "latin1"));
        out += `${i + 1} 0 obj\n${body}\nendobj\n`;
      });
      const xref = Buffer.byteLength(out, "latin1");
      out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
      for (const off of offsets) out += `${String(off).padStart(10, "0")} 00000 n \n`;
      out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info 5 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
      return Buffer.from(out, "latin1");
    },
  };
}

module.exports = { createPdf, encodeText, textWidth, wrap, A4 };
