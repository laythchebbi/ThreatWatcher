// Walks one parsed message and reports every QR text it finds. Runs inside the decoder worker
// (worker.js); tests also call it in-process. It reports through `emit` and never returns
// URLs itself: the main process turns texts into URLs (urls.js).
const { sniff, looksLikeHtml } = require("./sniff");
const { decodeImage, resizeNearest, retryVariant, stitch, sizeProblem } = require("./images");
const { scanHtml, renderGrid } = require("./html");
const { readQr } = require("./zxing");
const { renderPdfPages } = require("./pdf");
const { cleanLabel } = require("./urls");

/**
 * @typedef {{ type: "payload", text: string, kind: string, where: string }
 *   | { type: "skip", where: string, reason: string }
 *   | { type: "part", key: string, where: string }
 *   | { type: "part-done", key: string }} QrEvent
 * @typedef {{
 *   index: number,
 *   content: Uint8Array | null,
 *   contentType: string,
 *   filename: string,
 *   cid: string,
 *   label: string,
 * }} Part
 * @typedef {{
 *   limits: import("./limits").QrLimits,
 *   emit: (e: QrEvent) => void,
 *   parts: number,
 *   attachments: Part[],
 *   cache: Map<number, { frames?: import("./images").Rgba[], error?: string }>,
 *   referenced: Set<number>,
 * }} Ctx
 */

/** @param {unknown} v */
function bytes(v) {
  return v instanceof Uint8Array ? v : null;
}

/** @param {unknown} v */
function bareCid(v) {
  return String(v ?? "")
    .trim()
    .replace(/^<|>$/g, "");
}

/**
 * @param {any} a
 * @param {number} i
 * @returns {Part}
 */
function toPart(a, i) {
  const filename = cleanLabel(a && a.filename).slice(0, 100);
  return {
    index: i,
    content: bytes(a && a.content),
    contentType: String((a && a.contentType) || "").slice(0, 100),
    filename,
    cid: bareCid((a && (a.cid || a.contentId)) || ""),
    label: filename ? `attachment ${i + 1} (${filename})` : `attachment ${i + 1}`,
  };
}

/** @param {Ctx} ctx @param {string} where @param {string} reason */
function skip(ctx, where, reason) {
  ctx.emit({ type: "skip", where, reason });
}

/** @param {Ctx} ctx @param {string[]} texts @param {string} kind @param {string} where */
function report(ctx, texts, kind, where) {
  for (const text of texts) ctx.emit({ type: "payload", text, kind, where });
}

/** Count a part against maxParts. @param {Ctx} ctx @param {string} where */
function takePart(ctx, where) {
  ctx.parts++;
  if (ctx.parts > ctx.limits.maxParts) {
    skip(ctx, where, "too_many_parts");
    return false;
  }
  return true;
}

/** @param {Ctx} ctx @param {string} cid */
function findByCid(ctx, cid) {
  const want = bareCid(cid);
  if (!want) return null;
  return (
    ctx.attachments.find((a) => a.cid === want) ||
    ctx.attachments.find((a) => a.cid.toLowerCase() === want.toLowerCase()) ||
    null
  );
}

/**
 * Plain read of each frame, then the padded and upscaled variant.
 * @param {import("./images").Rgba[]} frames
 * @param {import("./limits").QrLimits} limits
 */
async function readFrames(frames, limits) {
  for (const f of frames) {
    const texts = await readQr(f);
    if (texts.length) return texts;
  }
  for (const f of frames) {
    const v = retryVariant(f, limits);
    if (!v) continue;
    const texts = await readQr(v);
    if (texts.length) return texts;
  }
  return [];
}

/**
 * @param {Ctx} ctx
 * @param {Uint8Array} buf
 * @param {"png" | "jpeg" | "gif"} type
 * @returns {{ frames?: import("./images").Rgba[], error?: string }}
 */
function loadImage(ctx, buf, type) {
  try {
    return { frames: decodeImage(buf, type, ctx.limits) };
  } catch (err) {
    const code = err && /** @type {any} */ (err).code;
    return { error: typeof code === "string" ? code : "image_unreadable" };
  }
}

/** @param {Ctx} ctx @param {Part} part @param {"png" | "jpeg" | "gif"} type */
function loadPartImage(ctx, part, type) {
  if (!ctx.cache.has(part.index)) ctx.cache.set(part.index, loadImage(ctx, part.content, type));
  return ctx.cache.get(part.index);
}

/** @param {Ctx} ctx @param {Part} part @param {"png" | "jpeg" | "gif"} type */
async function decodeImagePart(ctx, part, type) {
  const res = loadPartImage(ctx, part, type);
  if (res.error) return skip(ctx, part.label, res.error);
  report(ctx, await readFrames(res.frames, ctx.limits), "image", part.label);
}

/** @param {Ctx} ctx @param {Part} part */
async function decodePdf(ctx, part) {
  if (part.content.length > ctx.limits.maxPdfBytes) return skip(ctx, part.label, "pdf_too_large");
  try {
    const { pageCount } = await renderPdfPages(
      part.content,
      ctx.limits,
      async (img, page) => report(ctx, await readQr(img), "pdf", `${part.label} page ${page}`),
      (page, reason) => skip(ctx, `${part.label} page ${page}`, reason)
    );
    if (pageCount > ctx.limits.maxPdfPages) skip(ctx, part.label, "pdf_pages_over_limit");
  } catch (err) {
    const code = err && /** @type {any} */ (err).code;
    skip(ctx, part.label, code === "pdf_encrypted" ? "pdf_encrypted" : "pdf_unreadable");
  }
}

/**
 * The image as the HTML draws it, when width/height say so and the result stays under the cap.
 * @param {import("./images").Rgba} img
 * @param {{ width: number | null, height: number | null } | null} display
 * @param {import("./limits").QrLimits} limits
 */
function asDisplayed(img, display, limits) {
  if (!display) return img;
  const width = display.width || Math.round((img.width * display.height) / img.height);
  const height = display.height || Math.round((img.height * display.width) / img.width);
  if ((width === img.width && height === img.height) || sizeProblem({ width, height }, limits))
    return img;
  return resizeNearest(img, width, height);
}

/**
 * @typedef {{ n: number, img: import("./images").Rgba, cell: { table: number, row: number, col: number } | null }} Piece
 */

/** Row-major layouts for a run of `len` pieces: one row, one column, then every r x c grid. */
function layouts(len) {
  /** @type {number[]} rows per layout, as the count of pieces in each row */
  const perRow = [len, 1];
  for (let r = 2; r < len; r++) if (len % r === 0 && len / r >= 2) perRow.push(len / r);
  return perRow;
}

/** @param {Piece[]} pieces @param {number} cols */
function toRows(pieces, cols) {
  const rows = [];
  for (let i = 0; i < pieces.length; i += cols) rows.push(pieces.slice(i, i + cols));
  return rows;
}

/**
 * Images that read nothing alone, stitched: pieces sharing a table by row and column, then runs
 * of consecutive pieces as a row, a column and grids.
 * @param {Ctx} ctx
 * @param {Piece[]} pieces
 * @param {string} label
 */
async function decodeSplit(ctx, pieces, label) {
  if (pieces.length < 2) return;
  const { maxSplitPieces, maxSplitAttempts } = ctx.limits;
  let attempts = 0;
  /** @type {Set<number>} */
  const used = new Set();

  /** @param {Piece[][]} rows */
  const attempt = async (rows) => {
    if (attempts >= maxSplitAttempts) return false;
    attempts++;
    const img = stitch(
      rows.map((r) => r.map((p) => p.img)),
      ctx.limits
    );
    if (!img) return false;
    const texts = await readFrames([img], ctx.limits);
    if (!texts.length) return false;
    const ns = rows.flat().map((p) => p.n);
    for (const n of ns) used.add(n);
    report(ctx, texts, "split", `${label} images ${Math.min(...ns)}-${Math.max(...ns)}`);
    return true;
  };

  /** @type {Map<number, Piece[]>} */
  const byTable = new Map();
  for (const p of pieces) {
    if (!p.cell) continue;
    if (!byTable.has(p.cell.table)) byTable.set(p.cell.table, []);
    byTable.get(p.cell.table).push(p);
  }
  for (const group of byTable.values()) {
    if (group.length < 2 || group.length > maxSplitPieces) continue;
    const rowKeys = [...new Set(group.map((p) => p.cell.row))].sort((a, b) => a - b);
    const rows = rowKeys.map((r) =>
      group.filter((p) => p.cell.row === r).sort((a, b) => a.cell.col - b.cell.col)
    );
    await attempt(rows);
  }

  for (let len = 2; len <= Math.min(maxSplitPieces, pieces.length); len++) {
    for (let start = 0; start + len <= pieces.length; start++) {
      if (attempts >= maxSplitAttempts) return;
      const run = pieces.slice(start, start + len);
      if (run.some((p) => used.has(p.n))) continue;
      for (const cols of layouts(len)) {
        if (await attempt(toRows(run, cols))) break;
      }
    }
  }
}

/** @param {Ctx} ctx @param {string} html @param {string} label */
async function decodeHtml(ctx, html, label) {
  const { tables, images, skipped } = scanHtml(html, ctx.limits);
  for (const reason of skipped) skip(ctx, label, reason);
  for (const [i, t] of tables.entries()) {
    report(ctx, await readQr(renderGrid(t.grid)), "html-table", `${label} table ${i + 1}`);
  }

  /** @type {Piece[]} */
  const pieces = [];
  for (const [k, im] of images.entries()) {
    const n = k + 1;
    const where = `${label} image ${n}`;
    let res;
    if (im.cid !== undefined) {
      const part = findByCid(ctx, im.cid);
      if (!part || !part.content) continue;
      const type = sniff(part.content);
      if (!type || type === "pdf") continue; // left to the attachment loop
      ctx.referenced.add(part.index);
      if (!ctx.cache.has(part.index) && !takePart(ctx, where)) continue;
      res = loadPartImage(ctx, part, type);
    } else {
      const type = sniff(im.data);
      if (!type || type === "pdf") {
        skip(ctx, where, "image_unreadable");
        continue;
      }
      if (!takePart(ctx, where)) continue;
      res = loadImage(ctx, im.data, type);
    }
    if (res.error) {
      skip(ctx, where, res.error);
      continue;
    }
    const texts = await readFrames(res.frames, ctx.limits);
    if (texts.length) report(ctx, texts, "image", where);
    else pieces.push({ n, img: asDisplayed(res.frames[0], im.display, ctx.limits), cell: im.cell });
  }
  await decodeSplit(ctx, pieces, label);
}

/** @param {Part} part @param {Ctx} ctx */
function htmlText(part, ctx) {
  if (part.content.length > ctx.limits.maxHtmlBytes) {
    skip(ctx, part.label, "html_too_large");
    return null;
  }
  return Buffer.from(part.content.buffer, part.content.byteOffset, part.content.length).toString(
    "utf8"
  );
}

/**
 * Each part runs between a "part" and a "part-done" event, so the main process can tell which
 * part a crashed worker was on and run the rest again without it (`exclude`).
 * @param {{ html?: unknown, attachments?: unknown }} message
 * @param {import("./limits").QrLimits} limits
 * @param {(e: QrEvent) => void} emit
 * @param {string[]} [exclude] part keys already done or known to crash the decoder
 */
async function decodeMessage(message, limits, emit, exclude = []) {
  const skipKeys = new Set(exclude);
  /** @type {Ctx} */
  const ctx = {
    limits,
    emit,
    parts: 0,
    attachments: (Array.isArray(message.attachments) ? message.attachments : []).map(toPart),
    cache: new Map(),
    referenced: new Set(),
  };
  /** @param {string} key @param {string} where @param {() => Promise<void>} fn */
  const step = async (key, where, fn) => {
    if (skipKeys.has(key)) return;
    emit({ type: "part", key, where });
    await fn();
    emit({ type: "part-done", key });
  };

  if (typeof message.html === "string" && message.html) {
    const html = message.html;
    await step("html", "html body", async () => {
      if (Buffer.byteLength(html) > limits.maxHtmlBytes)
        return skip(ctx, "html body", "html_too_large");
      await decodeHtml(ctx, html, "html body");
      // Images the body drew are done with it; a rerun must not read them again.
      for (const i of ctx.referenced) emit({ type: "part-done", key: `attachment:${i}` });
    });
  }

  for (const part of ctx.attachments) {
    if (!part.content || ctx.referenced.has(part.index)) continue;
    await step(`attachment:${part.index}`, part.label, async () => {
      const type = sniff(part.content);
      if (type === "pdf") {
        if (takePart(ctx, part.label)) await decodePdf(ctx, part);
      } else if (type) {
        if (takePart(ctx, part.label)) await decodeImagePart(ctx, part, type);
      } else if (looksLikeHtml(part)) {
        if (!takePart(ctx, part.label)) return;
        const html = htmlText(part, ctx);
        if (html) await decodeHtml(ctx, html, part.label);
      }
    });
  }
}

module.exports = { decodeMessage };
