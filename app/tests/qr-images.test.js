const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { sniff } = require("../src/services/qr/sniff");
const {
  imageSize,
  sizeProblem,
  decodeImage,
  flattenAlpha,
  resizeNearest,
  padWhite,
  retryVariant,
  stitch,
} = require("../src/services/qr/images");
const { DEFAULT_LIMITS } = require("../src/services/qr/limits");

const fx = (name) => fs.readFileSync(path.join(__dirname, "fixtures", "qr", name));

/** Solid image helper: every pixel the same RGBA. */
function solid(width, height, rgba) {
  const data = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < width * height; i++) data.set(rgba, i * 4);
  return { width, height, data };
}
const px = (img, x, y) =>
  Array.from(img.data.subarray((y * img.width + x) * 4, (y * img.width + x) * 4 + 4));

test("sniff: magic bytes, not the declared type", () => {
  assert.equal(sniff(fx("url.png")), "png");
  assert.equal(sniff(fx("url.jpg")), "jpeg");
  assert.equal(sniff(fx("url.gif")), "gif");
  assert.equal(sniff(fx("vector.pdf")), "pdf");
  assert.equal(
    sniff(Buffer.concat([Buffer.from("junk before the header\n"), fx("vector.pdf")])),
    "pdf"
  );
  assert.equal(sniff(Buffer.from("<html></html>")), null);
  assert.equal(sniff(Buffer.alloc(0)), null);
  assert.equal(sniff(new Uint8Array([0x89, 0x50])), null);
});

test("imageSize: reads PNG, JPEG and GIF headers without decoding", () => {
  assert.deepEqual(imageSize(fx("url.png"), "png"), { width: 222, height: 222 });
  assert.deepEqual(imageSize(fx("url.jpg"), "jpeg"), { width: 222, height: 222 });
  assert.deepEqual(imageSize(fx("url.gif"), "gif"), { width: 222, height: 222 });
  assert.deepEqual(imageSize(fx("huge-header.png"), "png"), { width: 100000, height: 100000 });
  assert.equal(imageSize(fx("corrupt.jpg"), "jpeg"), null);
  assert.equal(imageSize(Buffer.from([0x89, 0x50, 0x4e, 0x47]), "png"), null);
});

test("sizeProblem: refuses oversize and empty dimensions", () => {
  assert.equal(sizeProblem({ width: 222, height: 222 }, DEFAULT_LIMITS), null);
  assert.equal(sizeProblem({ width: 100000, height: 100000 }, DEFAULT_LIMITS), "image_too_large");
  assert.equal(sizeProblem({ width: 9000, height: 10 }, DEFAULT_LIMITS), "image_too_large");
  assert.equal(sizeProblem({ width: 0, height: 10 }, DEFAULT_LIMITS), "image_unreadable");
  assert.equal(sizeProblem(null, DEFAULT_LIMITS), "image_unreadable");
});

test("decodeImage: PNG, JPEG and GIF to RGBA frames", () => {
  for (const [name, type] of [
    ["url.png", "png"],
    ["url.jpg", "jpeg"],
    ["url.gif", "gif"],
  ]) {
    const frames = decodeImage(fx(name), type, DEFAULT_LIMITS);
    assert.equal(frames.length, 1, name);
    assert.equal(frames[0].width, 222);
    assert.equal(frames[0].data.length, 222 * 222 * 4);
    assert.ok(px(frames[0], 0, 0)[0] > 200, `${name}: quiet zone is white`);
  }
});

test("decodeImage: a header past the cap is refused before any allocation", () => {
  assert.throws(() => decodeImage(fx("huge-header.png"), "png", DEFAULT_LIMITS), {
    code: "image_too_large",
  });
});

test("decodeImage: truncated and corrupt files throw a coded error", () => {
  assert.throws(() => decodeImage(fx("truncated.png"), "png", DEFAULT_LIMITS), {
    code: "image_unreadable",
  });
  assert.throws(() => decodeImage(fx("corrupt.jpg"), "jpeg", DEFAULT_LIMITS), {
    code: "image_unreadable",
  });
});

test("flattenAlpha: transparent pixels become white, opaque ones keep their colour", () => {
  const frames = decodeImage(fx("url-transparent.png"), "png", DEFAULT_LIMITS);
  const img = frames[0];
  // decodeImage flattens already: corner is the transparent quiet zone.
  assert.deepEqual(px(img, 0, 0), [255, 255, 255, 255]);
  const half = solid(1, 1, [0, 0, 0, 128]);
  flattenAlpha(half);
  assert.ok(px(half, 0, 0)[0] > 120 && px(half, 0, 0)[0] < 135);
});

test("resizeNearest and padWhite", () => {
  const img = solid(2, 2, [0, 0, 0, 255]);
  const big = resizeNearest(img, 6, 4);
  assert.equal(big.width, 6);
  assert.equal(big.height, 4);
  assert.deepEqual(px(big, 5, 3), [0, 0, 0, 255]);
  const padded = padWhite(img, 3);
  assert.equal(padded.width, 8);
  assert.deepEqual(px(padded, 0, 0), [255, 255, 255, 255]);
  assert.deepEqual(px(padded, 3, 3), [0, 0, 0, 255]);
});

test("retryVariant: upscales small images and adds a quiet zone", () => {
  const small = solid(25, 25, [0, 0, 0, 255]);
  const v = retryVariant(small, DEFAULT_LIMITS);
  assert.ok(v.width >= 200, `width ${v.width}`);
  assert.deepEqual(px(v, 0, 0), [255, 255, 255, 255]);
});

test("stitch: a row, a column and a grid, padded white", () => {
  const a = solid(2, 2, [0, 0, 0, 255]);
  const b = solid(3, 1, [10, 10, 10, 255]);
  const row = stitch([[a, b]], DEFAULT_LIMITS);
  assert.equal(row.width, 5);
  assert.equal(row.height, 2);
  assert.deepEqual(px(row, 4, 1), [255, 255, 255, 255]); // under the short piece
  assert.deepEqual(px(row, 2, 0), [10, 10, 10, 255]);
  const col = stitch([[a], [b]], DEFAULT_LIMITS);
  assert.equal(col.width, 3);
  assert.equal(col.height, 3);
  assert.deepEqual(px(col, 0, 2), [10, 10, 10, 255]);
  const grid = stitch(
    [
      [a, a],
      [a, a],
    ],
    DEFAULT_LIMITS
  );
  assert.equal(grid.width, 4);
  assert.equal(grid.height, 4);
});

test("stitch: refuses a result over the pixel cap", () => {
  const a = solid(10, 10, [0, 0, 0, 255]);
  assert.equal(stitch([[a, a, a]], { ...DEFAULT_LIMITS, maxImagePixels: 100 }), null);
});
