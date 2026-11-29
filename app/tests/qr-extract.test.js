// The public entry point: extractQrUrls(parsedMail) through the worker.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { extractQrUrls, _probeWorker } = require("../src/services/qr");

const fx = (name) => fs.readFileSync(path.join(__dirname, "fixtures", "qr", name));

/** The mailparser ParsedMail fields the decoder reads. */
function parsedMail({ html = false, attachments = [] } = {}) {
  return {
    subject: "Action required",
    text: "Scan the code",
    html,
    attachments: attachments.map(([name, extra = {}]) => ({
      type: "attachment",
      content: fx(name),
      contentType: "application/octet-stream",
      contentDisposition: "attachment",
      filename: name,
      size: fx(name).length,
      ...extra,
    })),
  };
}

test("one call returns the URLs of every format in the message", async () => {
  const message = parsedMail({
    html: `${fx("table.html").toString("utf8")}<img src="cid:top@x"><br><img src="cid:bottom@x">`,
    attachments: [
      ["url.png"],
      ["vector.pdf"],
      ["split-top.png", { cid: "top@x", related: true }],
      ["split-bottom.png", { cid: "bottom@x", related: true }],
      ["text-only.png"],
    ],
  });
  const r = await extractQrUrls(message);
  assert.equal(r.timedOut, false);
  assert.deepEqual(r.skipped, []);
  assert.deepEqual(r.urls.map((u) => [u.url, u.sources[0].kind]).sort(), [
    ["https://login-acme.example/verify?id=42", "image"],
    ["https://pdf-vector.example/pay", "pdf"],
    ["https://split.example/half", "split"],
    ["https://table.example/a", "html-table"],
  ]);
  const text = r.payloads.find((p) => p.text.startsWith("Call 555"));
  assert.equal(text.where, "attachment 5 (text-only.png)");
});

test("the same URL from two parts is one entry with two sources", async () => {
  const r = await extractQrUrls(parsedMail({ attachments: [["url.png"], ["url.jpg"]] }));
  assert.equal(r.urls.length, 1);
  assert.deepEqual(
    r.urls[0].sources.map((s) => s.where),
    ["attachment 1 (url.png)", "attachment 2 (url.jpg)"]
  );
});

test("malformed parts are listed in skipped and nothing throws", async () => {
  const r = await extractQrUrls(
    parsedMail({
      attachments: [["garbage.pdf"], ["huge-header.png"], ["truncated.png"], ["url.gif"]],
    })
  );
  assert.deepEqual(
    r.urls.map((u) => u.url),
    ["https://login-acme.example/verify?id=42"]
  );
  assert.deepEqual(
    r.skipped.map((s) => s.reason),
    ["pdf_unreadable", "image_too_large", "image_unreadable"]
  );
});

test("a message with nothing to decode starts no worker and returns empty", async () => {
  const r = await extractQrUrls({
    text: "hello",
    attachments: [{ content: Buffer.from("PK\u0003\u0004") }],
  });
  assert.deepEqual(r, { urls: [], payloads: [], skipped: [], timedOut: false });
});

test("parts over the total byte cap are skipped before the worker", async () => {
  const r = await extractQrUrls(parsedMail({ attachments: [["url.png"], ["vector.pdf"]] }), {
    maxTotalBytes: fx("url.png").length + 10,
  });
  assert.deepEqual(
    r.urls.map((u) => u.url),
    ["https://login-acme.example/verify?id=42"]
  );
  assert.deepEqual(r.skipped, [
    { where: "attachment 2 (vector.pdf)", reason: "message_too_large" },
  ]);
});

test("the timeout kills the worker and returns what it has", async () => {
  const r = await extractQrUrls(parsedMail({ attachments: [["vector.pdf"]] }), { timeoutMs: 1 });
  assert.equal(r.timedOut, true);
  assert.deepEqual(r.skipped.at(-1), { where: "message", reason: "timeout" });
});

test("a part that kills the worker costs only itself", async () => {
  // Close to a million elements: the DOM outgrows a 32 MB heap (heapMb: 1 is raised to the
  // 32 MB floor, so this process survives). The rerun skips the body and reads the image.
  const html = "<i></i>".repeat(900_000);
  const r = await extractQrUrls(parsedMail({ html, attachments: [["url.png"]] }), {
    heapMb: 1,
    maxHtmlBytes: 8 * 1024 * 1024,
  });
  assert.equal(r.timedOut, false);
  assert.deepEqual(
    r.urls.map((u) => u.url),
    ["https://login-acme.example/verify?id=42"]
  );
  assert.deepEqual(r.skipped, [{ where: "html body", reason: "decoder_crashed" }]);
});

test("images the body already read are not read again after a crash", async () => {
  // The body decodes cid:qr, then an HTML attachment kills the worker; the rerun must not
  // report the inline image a second time as a plain attachment.
  const poison = Buffer.from("<b>x".repeat(600_000));
  const r = await extractQrUrls(
    {
      html: '<img src="cid:qr">',
      attachments: [
        { content: fx("url.png"), filename: "url.png", cid: "qr" },
        { content: poison, filename: "page.html", contentType: "text/html" },
      ],
    },
    { maxHtmlBytes: 4 * 1024 * 1024 }
  );
  assert.deepEqual(
    r.payloads.map((p) => p.where),
    ["html body image 1"]
  );
  assert.deepEqual(r.skipped, [{ where: "attachment 2 (page.html)", reason: "decoder_crashed" }]);
});

test("a worker that keeps dying stops after a few restarts", async () => {
  const bomb = () => ({
    content: Buffer.from("<i></i>".repeat(900_000)),
    contentType: "text/html",
    filename: "x.html",
  });
  const r = await extractQrUrls(
    { attachments: [bomb(), bomb(), bomb(), bomb(), bomb()] },
    { heapMb: 32, maxHtmlBytes: 8 * 1024 * 1024 }
  );
  assert.equal(r.skipped.length, 5);
  assert.deepEqual(r.skipped.at(-1), { where: "message", reason: "decoder_crashed" });
});

test("the worker has no environment and no network globals", async () => {
  process.env.QR_PROBE_SECRET = "must-not-leak";
  try {
    const seen = await _probeWorker();
    assert.deepEqual(seen, { envKeys: 0, fetch: "undefined", WebSocket: "undefined" });
  } finally {
    delete process.env.QR_PROBE_SECRET;
  }
});

test("a non-object is a TypeError; unknown options are ignored", async () => {
  await assert.rejects(() => extractQrUrls(null), TypeError);
  await assert.rejects(() => extractQrUrls("raw mime"), TypeError);
  const r = await extractQrUrls({ html: false }, { notALimit: 5, timeoutMs: "x" });
  assert.deepEqual(r.urls, []);
});
