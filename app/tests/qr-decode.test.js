// The decoders in-process (no worker), one test per format plus malformed input.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { readQr } = require("../src/services/qr/zxing");
const { pickScale } = require("../src/services/qr/pdf");
const { decodeImage } = require("../src/services/qr/images");
const { decodeMessage } = require("../src/services/qr/decode");
const { DEFAULT_LIMITS } = require("../src/services/qr/limits");

const fx = (name) => fs.readFileSync(path.join(__dirname, "fixtures", "qr", name));
const att = (name, extra = {}) => ({ content: fx(name), filename: name, ...extra });

async function run(message, limits = {}) {
  const events = [];
  await decodeMessage(message, { ...DEFAULT_LIMITS, ...limits }, (e) => events.push(e));
  return {
    payloads: events.filter((e) => e.type === "payload"),
    skips: events.filter((e) => e.type === "skip"),
  };
}

test("readQr: one code, two codes, no code", async () => {
  const one = decodeImage(fx("url.png"), "png", DEFAULT_LIMITS)[0];
  assert.deepEqual(await readQr(one), ["https://login-acme.example/verify?id=42"]);
  const two = decodeImage(fx("two-codes.png"), "png", DEFAULT_LIMITS)[0];
  assert.deepEqual((await readQr(two)).sort(), ["https://a.example/one", "https://b.example/two"]);
  const none = decodeImage(fx("not-a-qr.png"), "png", DEFAULT_LIMITS)[0];
  assert.deepEqual(await readQr(none), []);
  // tight.png needs the retry; the plain read must fail or the next test proves nothing.
  const tight = decodeImage(fx("tight.png"), "png", DEFAULT_LIMITS)[0];
  assert.deepEqual(await readQr(tight), []);
});

test("images: PNG, transparent PNG, JPEG, GIF, a tiny code and a cropped one decode as attachments", async () => {
  const names = ["url.png", "url-transparent.png", "url.jpg", "url.gif", "tiny.png", "tight.png"];
  const { payloads, skips } = await run({ attachments: names.map((n) => att(n)) });
  assert.deepEqual(skips, []);
  assert.equal(payloads.length, names.length);
  for (const [i, p] of payloads.entries()) {
    assert.equal(p.text, "https://login-acme.example/verify?id=42", names[i]);
    assert.equal(p.kind, "image");
    assert.equal(p.where, `attachment ${i + 1} (${names[i]})`);
  }
});

test("images: the declared content type is ignored, magic bytes decide", async () => {
  const { payloads } = await run({
    attachments: [att("url.png", { contentType: "application/pdf", filename: "invoice.pdf" })],
  });
  assert.equal(payloads.length, 1);
});

test("pdf: vector-drawn and embedded-image codes", async () => {
  const { payloads, skips } = await run({ attachments: [att("vector.pdf"), att("image.pdf")] });
  assert.deepEqual(skips, []);
  assert.deepEqual(
    payloads.map((p) => [p.text, p.kind, p.where]),
    [
      ["https://pdf-vector.example/pay", "pdf", "attachment 1 (vector.pdf) page 1"],
      ["https://pdf-image.example/invoice", "pdf", "attachment 2 (image.pdf) page 1"],
    ]
  );
});

test("pdf: pages past the cap are reported, not read", async () => {
  const capped = await run({ attachments: [att("late-page.pdf")] });
  assert.deepEqual(capped.payloads, []);
  assert.deepEqual(capped.skips, [
    { type: "skip", where: "attachment 1 (late-page.pdf)", reason: "pdf_pages_over_limit" },
  ]);
  const wider = await run({ attachments: [att("late-page.pdf")] }, { maxPdfPages: 7 });
  assert.deepEqual(
    wider.payloads.map((p) => p.where),
    ["attachment 1 (late-page.pdf) page 7"]
  );
});

test("pickScale: fits the page under the pixel cap, at most 3x", () => {
  assert.equal(pickScale(100, 100, DEFAULT_LIMITS.maxPagePixels), 3);
  const s = pickScale(612, 792, DEFAULT_LIMITS.maxPagePixels);
  assert.ok(612 * s * 792 * s <= DEFAULT_LIMITS.maxPagePixels);
  assert.ok(s > 2.5);
  assert.ok(pickScale(14400, 14400, DEFAULT_LIMITS.maxPagePixels) < 0.15);
  assert.equal(pickScale(0, 792, DEFAULT_LIMITS.maxPagePixels), 0);
  assert.equal(pickScale(NaN, 792, DEFAULT_LIMITS.maxPagePixels), 0);
  assert.equal(pickScale(1e9, 1e9, DEFAULT_LIMITS.maxPagePixels), 0);
});

test("html: tables drawn with bgcolor and with CSS classes", async () => {
  const body = await run({ html: fx("table.html").toString("utf8") });
  assert.deepEqual(
    body.payloads.map((p) => [p.text, p.kind, p.where]),
    [["https://table.example/a", "html-table", "html body table 1"]]
  );
  const attached = await run({
    attachments: [att("table-css.html", { contentType: "text/html" })],
  });
  assert.deepEqual(
    attached.payloads.map((p) => [p.text, p.kind, p.where]),
    [["https://table-css.example/b", "html-table", "attachment 1 (table-css.html) table 1"]]
  );
});

test("html: inline cid: and data: images decode once, not again as attachments", async () => {
  const b64 = fx("url.png").toString("base64");
  const { payloads } = await run({
    html: `<p>scan</p><img src="cid:qr1"><img src="data:image/png;base64,${b64}">`,
    attachments: [att("url.png", { cid: "qr1" })],
  });
  assert.deepEqual(
    payloads.map((p) => [p.kind, p.where]),
    [
      ["image", "html body image 1"],
      ["image", "html body image 2"],
    ]
  );
});

test("html: cid matching accepts angle brackets and mailparser's contentId", async () => {
  const { payloads } = await run({
    html: '<img src="cid:%3CQR1@mail%3E">',
    attachments: [att("url.png", { contentId: "<qr1@mail>" })],
  });
  assert.equal(payloads.length, 1);
});

test("split: two halves stacked in a column", async () => {
  const { payloads } = await run({
    html: fx("split-column.html").toString("utf8"),
    attachments: [
      att("split-top.png", { cid: "top@x" }),
      att("split-bottom.png", { cid: "bottom@x" }),
    ],
  });
  assert.deepEqual(
    payloads.map((p) => [p.text, p.kind, p.where]),
    [["https://split.example/half", "split", "html body images 1-2"]]
  );
});

test("split: two halves side by side in a row", async () => {
  const { payloads } = await run({
    html: fx("split-row.html").toString("utf8"),
    attachments: [
      att("split-right.png", { cid: "right@x" }),
      att("split-left.png", { cid: "left@x" }),
    ],
  });
  assert.deepEqual(
    payloads.map((p) => [p.text, p.kind]),
    [["https://split.example/half", "split"]]
  );
});

test("split: four quarters in a 2 x 2 table", async () => {
  const { payloads } = await run({
    html: fx("split-grid.html").toString("utf8"),
    attachments: ["q1", "q2", "q3", "q4"].map((q) => att(`split-${q}.png`, { cid: `${q}@x` })),
  });
  assert.deepEqual(
    payloads.map((p) => [p.text, p.kind, p.where]),
    [["https://split-grid.example/c", "split", "html body images 1-4"]]
  );
});

test("split: attempts stop at the cap", async () => {
  const { payloads } = await run(
    {
      html: fx("split-grid.html").toString("utf8"),
      attachments: ["q1", "q2", "q3", "q4"].map((q) => att(`split-${q}.png`, { cid: `${q}@x` })),
    },
    { maxSplitAttempts: 0 }
  );
  assert.deepEqual(payloads, []);
});

test("malformed: every bad part is a skip, the good part still decodes", async () => {
  const { payloads, skips } = await run({
    html: '<img src="cid:missing"><img src="data:image/png;base64,!!!!">',
    attachments: [
      att("truncated.png"),
      att("huge-header.png"),
      att("corrupt.jpg"),
      att("garbage.pdf"),
      att("not-a-qr.png"),
      { content: "not a buffer", filename: "x.png" },
      att("url.png"),
    ],
  });
  assert.deepEqual(
    payloads.map((p) => p.where),
    ["attachment 7 (url.png)"]
  );
  assert.deepEqual(
    skips.map((s) => [s.where, s.reason]),
    [
      ["html body image 2", "image_unreadable"],
      ["attachment 1 (truncated.png)", "image_unreadable"],
      ["attachment 2 (huge-header.png)", "image_too_large"],
      ["attachment 3 (corrupt.jpg)", "image_unreadable"],
      ["attachment 4 (garbage.pdf)", "pdf_unreadable"],
    ]
  );
});

test("limits: parts past maxParts and oversize files are skipped", async () => {
  const many = await run(
    { attachments: [att("url.png"), att("url.jpg"), att("url.gif")] },
    { maxParts: 2 }
  );
  assert.equal(many.payloads.length, 2);
  assert.deepEqual(
    many.skips.map((s) => s.reason),
    ["too_many_parts"]
  );
  const big = await run({ attachments: [att("vector.pdf")] }, { maxPdfBytes: 100 });
  assert.deepEqual(
    big.skips.map((s) => s.reason),
    ["pdf_too_large"]
  );
  const html = await run({ html: "<p>x</p>".repeat(100) }, { maxHtmlBytes: 50 });
  assert.deepEqual(
    html.skips.map((s) => [s.where, s.reason]),
    [["html body", "html_too_large"]]
  );
});

test("filenames are cleaned before they reach a label", async () => {
  const { payloads } = await run({
    attachments: [att("url.png", { filename: `a\u0000\n${"b".repeat(300)}.png` })],
  });
  assert.ok(![...payloads[0].where].some((ch) => ch.charCodeAt(0) < 32));
  assert.ok(payloads[0].where.length < 140);
});
