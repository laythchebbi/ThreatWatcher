// Image decoding and pixel work for the QR decoder. Decoders are pure JavaScript (pngjs,
// jpeg-js, omggif): a hostile file can cost time and memory, never memory safety. Dimensions
// come from the header and are checked before any decoder allocates.
const { PNG } = require("pngjs");
const jpeg = require("jpeg-js");
const { GifReader } = require("omggif");

/** @typedef {{ width: number, height: number, data: Uint8Array | Uint8ClampedArray }} Rgba */

/**
 * @param {string} code
 * @param {string} [message]
 */
function codedError(code, message) {
  const err = /** @type {Error & { code: string }} */ (new Error(message || code));
  err.code = code;
  return err;
}

/**
 * Width and height from the file header, or null when the header is unreadable.
 * @param {Uint8Array} buf
 * @param {"png" | "jpeg" | "gif"} type
 * @returns {{ width: number, height: number } | null}
 */
function imageSize(buf, type) {
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.length);
  if (type === "png") {
    if (b.length < 24 || b.toString("latin1", 12, 16) !== "IHDR") return null;
    return { width: b.readUInt32BE(16), height: b.readUInt32BE(20) };
  }
  if (type === "gif") {
    if (b.length < 10) return null;
    return { width: b.readUInt16LE(6), height: b.readUInt16LE(8) };
  }
  if (type === "jpeg") {
    let p = 2;
    while (p + 4 <= b.length) {
      if (b[p] !== 0xff) return null;
      const marker = b[p + 1];
      if (marker === 0xff) {
        p++;
        continue;
      }
      if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        p += 2;
        continue;
      }
      if (marker === 0xd9 || marker === 0xda) return null; // end or scan before any frame header
      const len = b.readUInt16BE(p + 2);
      if (len < 2) return null;
      const sof =
        marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
      if (sof) {
        if (p + 9 > b.length) return null;
        return { width: b.readUInt16BE(p + 7), height: b.readUInt16BE(p + 5) };
      }
      p += 2 + len;
    }
    return null;
  }
  return null;
}

/**
 * @param {{ width: number, height: number } | null} size
 * @param {{ maxImagePixels: number, maxImageSide: number }} limits
 * @returns {"image_unreadable" | "image_too_large" | null}
 */
function sizeProblem(size, limits) {
  if (!size || !(size.width > 0) || !(size.height > 0)) return "image_unreadable";
  if (size.width > limits.maxImageSide || size.height > limits.maxImageSide)
    return "image_too_large";
  if (size.width * size.height > limits.maxImagePixels) return "image_too_large";
  return null;
}

/**
 * Decode to RGBA frames (one, or the first few of a GIF), alpha flattened on white.
 * Throws an Error with `code` "image_too_large" or "image_unreadable".
 * @param {Uint8Array} buf
 * @param {"png" | "jpeg" | "gif"} type
 * @param {import("./limits").QrLimits} limits
 * @returns {Rgba[]}
 */
function decodeImage(buf, type, limits) {
  if (buf.length > limits.maxImageBytes) throw codedError("image_too_large");
  const size = imageSize(buf, type);
  const problem = sizeProblem(size, limits);
  if (problem) throw codedError(problem);
  /** @type {Rgba[]} */
  let frames;
  try {
    frames = decodeFrames(Buffer.from(buf.buffer, buf.byteOffset, buf.length), type, limits);
  } catch (err) {
    throw codedError("image_unreadable", err instanceof Error ? err.message : String(err));
  }
  for (const f of frames) {
    if (sizeProblem(f, limits)) throw codedError("image_too_large");
    flattenAlpha(f);
  }
  return frames;
}

/**
 * @param {Buffer} buf
 * @param {"png" | "jpeg" | "gif"} type
 * @param {import("./limits").QrLimits} limits
 * @returns {Rgba[]}
 */
function decodeFrames(buf, type, limits) {
  if (type === "png") {
    const img = PNG.sync.read(buf);
    return [{ width: img.width, height: img.height, data: img.data }];
  }
  if (type === "jpeg") {
    const img = jpeg.decode(buf, {
      useTArray: true,
      formatAsRGBA: true,
      tolerantDecoding: false,
      maxResolutionInMP: limits.maxImagePixels / 1e6,
      maxMemoryUsageInMB: Math.ceil((limits.maxImagePixels * 4 * 3) / (1024 * 1024)),
    });
    return [{ width: img.width, height: img.height, data: img.data }];
  }
  const gif = new GifReader(new Uint8Array(buf.buffer, buf.byteOffset, buf.length));
  const { width, height } = gif;
  const canvas = new Uint8ClampedArray(width * height * 4);
  const frames = [];
  const n = Math.min(gif.numFrames(), limits.maxGifFrames);
  for (let i = 0; i < n; i++) {
    const info = gif.frameInfo(i);
    if (info.x + info.width > width || info.y + info.height > height) continue;
    gif.decodeAndBlitFrameRGBA(i, canvas);
    frames.push({ width, height, data: canvas.slice() });
  }
  if (!frames.length) throw new Error("no readable GIF frame");
  return frames;
}

/**
 * Composite on white, in place. A QR drawn only with alpha on black RGB would otherwise read
 * as a black square.
 * @param {Rgba} img
 */
function flattenAlpha(img) {
  const d = img.data;
  for (let i = 0; i < d.length; i += 4) {
    const a = d[i + 3];
    if (a === 255) continue;
    const k = a / 255;
    d[i] = Math.round(d[i] * k + 255 * (1 - k));
    d[i + 1] = Math.round(d[i + 1] * k + 255 * (1 - k));
    d[i + 2] = Math.round(d[i + 2] * k + 255 * (1 - k));
    d[i + 3] = 255;
  }
}

/** @param {number} width @param {number} height @returns {Rgba} */
function blank(width, height) {
  return { width, height, data: new Uint8ClampedArray(width * height * 4).fill(255) };
}

/** Copy `src` into `dst` at (x0, y0). @param {Rgba} dst @param {Rgba} src */
function blit(dst, src, x0, y0) {
  const rowBytes = src.width * 4;
  for (let y = 0; y < src.height; y++) {
    const from = y * rowBytes;
    dst.data.set(src.data.subarray(from, from + rowBytes), ((y0 + y) * dst.width + x0) * 4);
  }
}

/**
 * @param {Rgba} img
 * @param {number} width
 * @param {number} height
 * @returns {Rgba}
 */
function resizeNearest(img, width, height) {
  const out = blank(width, height);
  for (let y = 0; y < height; y++) {
    const sy = Math.min(img.height - 1, Math.floor((y * img.height) / height));
    for (let x = 0; x < width; x++) {
      const sx = Math.min(img.width - 1, Math.floor((x * img.width) / width));
      const s = (sy * img.width + sx) * 4;
      const t = (y * width + x) * 4;
      out.data[t] = img.data[s];
      out.data[t + 1] = img.data[s + 1];
      out.data[t + 2] = img.data[s + 2];
      out.data[t + 3] = 255;
    }
  }
  return out;
}

/** @param {Rgba} img @param {number} margin @returns {Rgba} */
function padWhite(img, margin) {
  const out = blank(img.width + 2 * margin, img.height + 2 * margin);
  blit(out, img, margin, margin);
  return out;
}

/**
 * The second try for an image that gave nothing: small images upscaled (whole factor, up to
 * 8x, to about 400 px) and a white quiet zone added, since attackers crop it away.
 * @param {Rgba} img
 * @param {import("./limits").QrLimits} limits
 * @returns {Rgba | null}
 */
function retryVariant(img, limits) {
  const longest = Math.max(img.width, img.height);
  const factor = Math.max(1, Math.min(8, Math.floor(400 / longest)));
  const w = img.width * factor;
  const h = img.height * factor;
  const margin = Math.max(16, Math.round(Math.max(w, h) * 0.1));
  if ((w + 2 * margin) * (h + 2 * margin) > limits.maxImagePixels) return null;
  return padWhite(factor > 1 ? resizeNearest(img, w, h) : img, margin);
}

/**
 * Stitch rows of pieces: each row left to right, rows top to bottom, gaps white.
 * Null when the result would pass the pixel cap.
 * @param {Rgba[][]} rows
 * @param {import("./limits").QrLimits} limits
 * @returns {Rgba | null}
 */
function stitch(rows, limits) {
  const rowSizes = rows.map((row) => ({
    width: row.reduce((s, p) => s + p.width, 0),
    height: Math.max(...row.map((p) => p.height)),
  }));
  const width = Math.max(...rowSizes.map((r) => r.width));
  const height = rowSizes.reduce((s, r) => s + r.height, 0);
  if (!(width > 0 && height > 0) || width * height > limits.maxImagePixels) return null;
  const out = blank(width, height);
  let y = 0;
  rows.forEach((row, i) => {
    let x = 0;
    for (const piece of row) {
      blit(out, piece, x, y);
      x += piece.width;
    }
    y += rowSizes[i].height;
  });
  return out;
}

module.exports = {
  codedError,
  imageSize,
  sizeProblem,
  decodeImage,
  flattenAlpha,
  resizeNearest,
  padWhite,
  retryVariant,
  stitch,
};
