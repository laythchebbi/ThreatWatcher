// PDF pages to RGBA with PDFium compiled to WebAssembly (@hyzyla/pdfium). Rendering the page,
// rather than pulling out embedded images, also catches a QR drawn with vector paths.
const fs = require("node:fs");
const { PDFiumLibrary } = require("@hyzyla/pdfium");
const { codedError } = require("./images");

const MAX_SCALE = 3;
const MIN_SCALE = 0.05; // below about 4 dpi nothing on the page is legible

/** @type {Promise<PDFiumLibrary> | null} */
let lib = null;

function library() {
  if (!lib) {
    lib = PDFiumLibrary.init({
      wasmBinary: fs.readFileSync(require.resolve("@hyzyla/pdfium/pdfium.wasm")),
    });
  }
  return lib;
}

/**
 * Render scale for a page in points: as sharp as 3x allows under the pixel cap, or 0 when the
 * page size is unusable.
 * @param {number} width
 * @param {number} height
 * @param {number} maxPixels
 */
function pickScale(width, height, maxPixels) {
  const area = width * height;
  if (!(width > 0 && height > 0) || !Number.isFinite(area)) return 0;
  const scale = Math.min(MAX_SCALE, Math.sqrt(maxPixels / area));
  return scale >= MIN_SCALE ? scale : 0;
}

/**
 * Render the first `maxPdfPages` pages and hand each to `onPage`. Throws an Error with `code`
 * "pdf_encrypted" or "pdf_unreadable" when the document does not open.
 * @param {Uint8Array} buf
 * @param {import("./limits").QrLimits} limits
 * @param {(img: import("./images").Rgba, page: number) => Promise<void>} onPage
 * @param {(page: number, reason: string) => void} onPageSkip
 * @returns {Promise<{ pageCount: number }>}
 */
async function renderPdfPages(buf, limits, onPage, onPageSkip) {
  const pdfium = await library();
  let doc;
  try {
    doc = await pdfium.loadDocument(new Uint8Array(buf));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw codedError(/password/i.test(msg) ? "pdf_encrypted" : "pdf_unreadable", msg);
  }
  try {
    const pageCount = doc.getPageCount();
    const n = Math.min(pageCount, limits.maxPdfPages);
    for (let i = 0; i < n; i++) {
      let img = null;
      try {
        const page = doc.getPage(i);
        try {
          const { originalWidth, originalHeight } = page.getOriginalSize();
          const scale = pickScale(originalWidth, originalHeight, limits.maxPagePixels);
          if (scale > 0) {
            const r = await page.render({ scale, render: "bitmap" });
            if (r.width * r.height <= limits.maxPagePixels * 1.01) {
              img = { width: r.width, height: r.height, data: r.data };
            }
          }
        } finally {
          page.close();
        }
      } catch {
        img = null;
      }
      if (img) await onPage(img, i + 1);
      else onPageSkip(i + 1, "pdf_page_unreadable");
    }
    return { pageCount };
  } finally {
    doc.destroy();
  }
}

module.exports = { pickScale, renderPdfPages };
