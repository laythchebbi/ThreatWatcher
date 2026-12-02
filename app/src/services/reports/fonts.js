// The vendored WOFF2 fonts, decompressed to TrueType for pdfkit. fontkit (inside pdfkit)
// cannot subset WOFF2: it reads the transformed glyf table as plain TrueType and fails on
// composite glyphs such as accented letters. Decoded once per process, kept in memory.
const fs = require("node:fs/promises");
const path = require("node:path");
const { decompress } = require("wawoff2");

const DIR = path.join(__dirname, "..", "..", "public", "fonts");

/** pdfkit font name → vendored file. */
const FILES = {
  display: "chakra-petch-latin-700-normal.woff2",
  displaySemi: "chakra-petch-latin-600-normal.woff2",
  sans: "ibm-plex-sans-latin-400-normal.woff2",
  sansSemi: "ibm-plex-sans-latin-600-normal.woff2",
  mono: "jetbrains-mono-latin-400-normal.woff2",
  monoBold: "jetbrains-mono-latin-700-normal.woff2",
};

/** @type {Promise<Record<string, Buffer>> | null} */
let cache = null;

/** @returns {Promise<Record<string, Buffer>>} TrueType bytes by pdfkit font name */
function loadFonts() {
  cache ||= Promise.all(
    Object.entries(FILES).map(async ([name, file]) => {
      const ttf = await decompress(await fs.readFile(path.join(DIR, file)));
      return [name, Buffer.from(ttf)];
    })
  )
    .then(Object.fromEntries)
    .catch((err) => {
      cache = null;
      throw err;
    });
  return cache;
}

module.exports = { loadFonts, FILES };
