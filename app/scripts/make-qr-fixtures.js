#!/usr/bin/env node
// Writes the QR decoder test fixtures to tests/fixtures/qr/. Dev use only: the zxing writer is
// never loaded at runtime. Outputs are committed; rerun only to change a fixture.
//   node app/scripts/make-qr-fixtures.js
const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");
const { PNG } = require("pngjs");
const jpeg = require("jpeg-js");
const { GifWriter } = require("omggif");
const writer = require("zxing-wasm/writer");
const reader = require("zxing-wasm/reader");

const OUT = path.join(__dirname, "..", "tests", "fixtures", "qr");

writer.prepareZXingModule({
  overrides: {
    wasmBinary: fs.readFileSync(require.resolve("zxing-wasm/writer/zxing_writer.wasm")),
  },
});
reader.prepareZXingModule({
  overrides: {
    wasmBinary: fs.readFileSync(require.resolve("zxing-wasm/reader/zxing_reader.wasm")),
  },
});

/** Module matrix (true = dark) for a text, no quiet zone. */
async function matrix(text) {
  const out = await writer.writeBarcode(text, {
    format: "QRCode",
    scale: 1,
    addQuietZones: false,
    ecLevel: "M",
  });
  if (out.error || !out.image) throw new Error(out.error || "no image");
  const img = PNG.sync.read(Buffer.from(await out.image.arrayBuffer()));
  const grid = [];
  for (let y = 0; y < img.height; y++) {
    const row = [];
    for (let x = 0; x < img.width; x++) row.push(img.data[(y * img.width + x) * 4] < 128);
    grid.push(row);
  }
  return grid;
}

/** RGBA image of a matrix: `px` pixels a module, `quiet` modules of white around it. */
function draw(grid, px, quiet, { transparent = false } = {}) {
  const n = grid.length;
  const side = (n + 2 * quiet) * px;
  const data = Buffer.alloc(side * side * 4);
  for (let y = 0; y < side; y++) {
    for (let x = 0; x < side; x++) {
      const my = Math.floor(y / px) - quiet;
      const mx = Math.floor(x / px) - quiet;
      const dark = my >= 0 && mx >= 0 && my < n && mx < n && grid[my][mx];
      const i = (y * side + x) * 4;
      const v = dark ? 0 : 255;
      if (transparent) {
        // Black RGB everywhere; only alpha draws the code. Read naively, it is all black.
        data[i] = data[i + 1] = data[i + 2] = 0;
        data[i + 3] = dark ? 255 : 0;
      } else {
        data[i] = data[i + 1] = data[i + 2] = v;
        data[i + 3] = 255;
      }
    }
  }
  return { width: side, height: side, data };
}

function crop(img, x0, y0, w, h) {
  const data = Buffer.alloc(w * h * 4);
  for (let y = 0; y < h; y++) {
    img.data.copy(
      data,
      y * w * 4,
      ((y0 + y) * img.width + x0) * 4,
      ((y0 + y) * img.width + x0 + w) * 4
    );
  }
  return { width: w, height: h, data };
}

function shrink(img, w) {
  const data = Buffer.alloc(w * w * 4);
  for (let y = 0; y < w; y++) {
    for (let x = 0; x < w; x++) {
      const s =
        (Math.floor((y * img.height) / w) * img.width + Math.floor((x * img.width) / w)) * 4;
      img.data.copy(data, (y * w + x) * 4, s, s + 4);
    }
  }
  return { width: w, height: w, data };
}

function side(a, b) {
  const h = Math.max(a.height, b.height);
  const w = a.width + b.width;
  const data = Buffer.alloc(w * h * 4, 255);
  for (const [img, x0] of [
    [a, 0],
    [b, a.width],
  ]) {
    for (let y = 0; y < img.height; y++) {
      img.data.copy(data, (y * w + x0) * 4, y * img.width * 4, (y + 1) * img.width * 4);
    }
  }
  return { width: w, height: h, data };
}

const png = (img) =>
  PNG.sync.write(
    Object.assign(new PNG({ width: img.width, height: img.height }), { data: img.data })
  );

async function decodes(img) {
  const r = await reader.readBarcodes(
    {
      data: new Uint8ClampedArray(img.data),
      width: img.width,
      height: img.height,
      colorSpace: "srgb",
    },
    { formats: ["QRCode"], tryHarder: true }
  );
  return r.filter((x) => x.isValid).map((x) => x.text);
}

/** Minimal PDF: `pages` is a list of { content: string, image?: { w, h, gray: Buffer } }. */
function pdf(pages) {
  const objs = [];
  const add = (body) => objs.push(body) && objs.length; // returns object number
  add(null); // 1: catalog, filled below
  add(null); // 2: pages
  const kids = [];
  for (const p of pages) {
    let resources = "<< >>";
    if (p.image) {
      const raw = zlib.deflateSync(p.image.gray);
      const head = `<< /Type /XObject /Subtype /Image /Width ${p.image.w} /Height ${p.image.h} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length ${raw.length} >>\nstream\n`;
      const im = add(
        Buffer.concat([Buffer.from(head, "latin1"), raw, Buffer.from("\nendstream", "latin1")])
      );
      resources = `<< /XObject << /Im1 ${im} 0 R >> >>`;
    }
    const c = add(
      `<< /Length ${Buffer.byteLength(p.content, "latin1")} >>\nstream\n${p.content}endstream`
    );
    kids.push(
      add(
        `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources ${resources} /Contents ${c} 0 R >>`
      )
    );
  }
  objs[0] = "<< /Type /Catalog /Pages 2 0 R >>";
  objs[1] = `<< /Type /Pages /Kids [${kids.map((k) => `${k} 0 R`).join(" ")}] /Count ${kids.length} >>`;
  const parts = [Buffer.from("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n", "latin1")];
  let len = parts[0].length;
  const offsets = [];
  objs.forEach((o, i) => {
    offsets.push(len);
    const body = Buffer.isBuffer(o) ? o : Buffer.from(o, "latin1");
    const chunk = Buffer.concat([
      Buffer.from(`${i + 1} 0 obj\n`, "latin1"),
      body,
      Buffer.from("\nendobj\n", "latin1"),
    ]);
    parts.push(chunk);
    len += chunk.length;
  });
  const xref =
    `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` +
    offsets.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("") +
    `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${len}\n%%EOF\n`;
  parts.push(Buffer.from(xref, "latin1"));
  return Buffer.concat(parts);
}

function vectorOps(grid, x0, y0, m) {
  let ops = "0 0 0 rg\n";
  grid.forEach((row, y) =>
    row.forEach((dark, x) => {
      if (dark) ops += `${x0 + x * m} ${y0 - (y + 1) * m} ${m} ${m} re\n`;
    })
  );
  return `${ops}f\n`;
}

function tableHtml(grid, { css = false } = {}) {
  const rows = grid.map((row) => {
    if (!css) {
      return `<tr>${row.map((d) => `<td bgcolor="${d ? "#000000" : "#ffffff"}" width="4" height="4"></td>`).join("")}</tr>`;
    }
    // Run-length colspans; dark cells by class, light cells inherit the table's white.
    const cells = [];
    let i = 0;
    while (i < row.length) {
      let j = i;
      while (j < row.length && row[j] === row[i]) j++;
      const span = j - i > 1 ? ` colspan="${j - i}"` : "";
      cells.push(row[i] ? `<td class="k"${span}></td>` : `<td${span}></td>`);
      i = j;
    }
    return `<tr style="height:4px">${cells.join("")}</tr>`;
  });
  const style = css ? "<style>.k { background-color: #111111; } td { width: 4px; }</style>" : "";
  const tableAttrs = css ? ' bgcolor="white"' : "";
  return `<!doctype html><html><head>${style}</head><body>
<table width="600"><tr><td><p>Your mailbox password expires today. Scan the code with your phone to keep it.</p></td></tr>
<tr><td><table cellspacing="0" cellpadding="0" border="0"${tableAttrs}>
${rows.join("\n")}
</table></td></tr></table>
</body></html>
`;
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  const write = (name, data) => fs.writeFileSync(path.join(OUT, name), data);

  const g = await matrix("https://login-acme.example/verify?id=42");
  const base = draw(g, 6, 4);
  write("url.png", png(base));
  write("url-transparent.png", png(draw(g, 6, 4, { transparent: true })));
  write("url.jpg", jpeg.encode({ ...base }, 85).data);
  {
    const gif = Buffer.alloc(base.width * base.height + 1024);
    const gw = new GifWriter(gif, base.width, base.height, { palette: [0x000000, 0xffffff] });
    const idx = new Uint8Array(base.width * base.height);
    for (let i = 0; i < idx.length; i++) idx[i] = base.data[i * 4] < 128 ? 0 : 1;
    gw.addFrame(0, 0, base.width, base.height, idx);
    write("url.gif", gif.subarray(0, gw.end()));
  }
  write("tiny.png", png(draw(g, 1, 0))); // one pixel a module, no quiet zone
  {
    // About 2 px a module after a nearest-neighbour shrink, quiet zone cropped away: the plain
    // read fails and only the padded, upscaled retry finds it.
    const small = shrink(base, 73);
    const tight = crop(small, 8, 8, 57, 57);
    if ((await decodes(tight)).length) throw new Error("tight.png decodes without the retry");
    write("tight.png", png(tight));
  }
  write(
    "two-codes.png",
    png(
      side(
        draw(await matrix("https://a.example/one"), 5, 4),
        draw(await matrix("https://b.example/two"), 5, 4)
      )
    )
  );
  write("text-only.png", png(draw(await matrix("Call 555-0100 to confirm your account"), 6, 4)));

  // Not a QR: a deterministic noise pattern.
  {
    let s = 7;
    const w = 120;
    const data = Buffer.alloc(w * w * 4);
    for (let i = 0; i < w * w; i++) {
      s = (s * 1103515245 + 12345) & 0x7fffffff;
      data[i * 4] = data[i * 4 + 1] = data[i * 4 + 2] = s & 0xff;
      data[i * 4 + 3] = 255;
    }
    write("not-a-qr.png", png({ width: w, height: w, data }));
  }

  // Malformed.
  const urlPng = png(base);
  write("truncated.png", urlPng.subarray(0, Math.floor(urlPng.length * 0.6)));
  {
    // Valid signature and IHDR (with a correct CRC) claiming 100 000 x 100 000, then nothing.
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(100000, 0);
    ihdr.writeUInt32BE(100000, 4);
    ihdr[8] = 8;
    ihdr[9] = 6;
    const type = Buffer.from("IHDR", "latin1");
    const len = Buffer.alloc(4);
    len.writeUInt32BE(13);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(zlib.crc32(Buffer.concat([type, ihdr])) >>> 0);
    write(
      "huge-header.png",
      Buffer.concat([
        Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        len,
        type,
        ihdr,
        crc,
      ])
    );
  }
  write(
    "corrupt.jpg",
    Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xdb, 0x00, 0x43]), Buffer.alloc(300, 0xab)])
  );
  {
    let s = 11;
    const junk = Buffer.alloc(4000);
    for (let i = 0; i < junk.length; i++) {
      s = (s * 1103515245 + 12345) & 0x7fffffff;
      junk[i] = s & 0xff;
    }
    write("garbage.pdf", Buffer.concat([Buffer.from("%PDF-1.7\n", "latin1"), junk]));
  }

  // PDFs.
  const gv = await matrix("https://pdf-vector.example/pay");
  write("vector.pdf", pdf([{ content: vectorOps(gv, 200, 600, 6) }]));
  {
    const gi = await matrix("https://pdf-image.example/invoice");
    const im = draw(gi, 4, 4);
    const gray = Buffer.alloc(im.width * im.height);
    for (let i = 0; i < gray.length; i++) gray[i] = im.data[i * 4];
    write(
      "image.pdf",
      pdf([
        {
          content: `q 200 0 0 200 150 450 cm /Im1 Do Q\n`,
          image: { w: im.width, h: im.height, gray },
        },
      ])
    );
  }
  {
    const gl = await matrix("https://late-page.example/x");
    const blank = { content: "BT ET\n" };
    write(
      "late-page.pdf",
      pdf([blank, blank, blank, blank, blank, blank, { content: vectorOps(gl, 200, 600, 6) }])
    );
  }

  // HTML tables.
  write("table.html", tableHtml(await matrix("https://table.example/a")));
  write("table-css.html", tableHtml(await matrix("https://table-css.example/b"), { css: true }));

  // Split codes. Each piece must not decode on its own, or the fixture proves nothing.
  {
    const gs = await matrix("https://split.example/half");
    const im = draw(gs, 6, 4);
    const h = Math.floor(im.height / 2);
    const top = crop(im, 0, 0, im.width, h);
    const bottom = crop(im, 0, h, im.width, im.height - h);
    const w = Math.floor(im.width / 2);
    const left = crop(im, 0, 0, w, im.height);
    const right = crop(im, w, 0, im.width - w, im.height);
    for (const piece of [top, bottom, left, right]) {
      if ((await decodes(piece)).length) throw new Error("a split piece decodes alone");
    }
    write("split-top.png", png(top));
    write("split-bottom.png", png(bottom));
    write("split-left.png", png(left));
    write("split-right.png", png(right));
  }
  {
    const gq = await matrix("https://split-grid.example/c");
    const im = draw(gq, 6, 4);
    const h = Math.floor(im.height / 2);
    const w = Math.floor(im.width / 2);
    const q = [
      crop(im, 0, 0, w, h),
      crop(im, w, 0, im.width - w, h),
      crop(im, 0, h, w, im.height - h),
      crop(im, w, h, im.width - w, im.height - h),
    ];
    for (const [i, piece] of q.entries()) {
      if ((await decodes(piece)).length) throw new Error("a grid piece decodes alone");
      write(`split-q${i + 1}.png`, png(piece));
    }
  }
  write(
    "split-column.html",
    `<html><body><p>Scan to review the document</p><div><img src="cid:top@x"><br><img src="cid:bottom@x"></div></body></html>\n`
  );
  write(
    "split-row.html",
    `<html><body><p>Scan to review</p><span><img src="cid:left@x"><img src="cid:right@x"></span></body></html>\n`
  );
  write(
    "split-grid.html",
    `<html><body><table cellspacing="0" cellpadding="0">
<tr><td><img src="cid:q1@x"></td><td><img src="cid:q2@x"></td></tr>
<tr><td><img src="cid:q3@x"></td><td><img src="cid:q4@x"></td></tr>
</table></body></html>\n`
  );

  // Sanity: the whole images decode.
  for (const name of ["url.png", "two-codes.png"]) {
    const img = PNG.sync.read(fs.readFileSync(path.join(OUT, name)));
    if (!(await decodes(img)).length) throw new Error(`${name} does not decode`);
  }
  console.log(`fixtures written to ${OUT}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
