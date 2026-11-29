// QR reading with zxing-cpp compiled to WebAssembly (zxing-wasm). The .wasm comes from
// node_modules: left to itself the package would fetch it from a CDN.
const fs = require("node:fs");
const reader = require("zxing-wasm/reader");

/** @type {Promise<unknown> | null} */
let ready = null;

function init() {
  if (!ready) {
    const wasmBinary = fs.readFileSync(require.resolve("zxing-wasm/reader/zxing_reader.wasm"));
    ready = reader.prepareZXingModule({
      overrides: {
        wasmBinary: wasmBinary.buffer.slice(
          wasmBinary.byteOffset,
          wasmBinary.byteOffset + wasmBinary.length
        ),
      },
      fireImmediately: true,
    });
  }
  return ready;
}

/**
 * Texts of the valid QR codes (QR, Micro QR, rMQR) in an RGBA image.
 * @param {import("./images").Rgba} img
 * @returns {Promise<string[]>}
 */
async function readQr(img) {
  await init();
  const data =
    img.data instanceof Uint8ClampedArray
      ? img.data
      : new Uint8ClampedArray(img.data.buffer, img.data.byteOffset, img.data.length);
  const imageData = /** @type {any} */ ({
    data,
    width: img.width,
    height: img.height,
    colorSpace: "srgb",
  });
  const results = await reader.readBarcodes(imageData, {
    formats: ["QRCode"],
    tryHarder: true,
    tryRotate: true,
    tryInvert: true,
    tryDownscale: true,
    maxNumberOfSymbols: 8,
  });
  const texts = [];
  for (const r of results) {
    if (r.isValid && r.text && !texts.includes(r.text)) texts.push(r.text);
  }
  return texts;
}

module.exports = { readQr };
