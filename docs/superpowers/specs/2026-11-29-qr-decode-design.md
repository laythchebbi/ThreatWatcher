# QR-code decoding for the report-a-phish inbox (feature 23)

Date: 2026-11-29. Row 23 of `2026-11-29-feature-research.md`. Branch `claude/f23-qr-decode-648afb`.

## Goal

The report-a-phish inbox (Plan 5, item 2 of `2026-10-31-intelligence-roadmap.md`) is not built.
This feature builds the piece it will call to pull URLs out of QR codes in a reported message,
so a "quishing" lure gives the same URLs to the pipeline as a link in the body would.

One entry point:

```js
const { extractQrUrls } = require("./services/qr");
const result = await extractQrUrls(parsedMail); // mailparser ParsedMail, or the same shape
// result.urls     [{ url, sources: [{ kind, where }] }]
// result.payloads [{ text, kind, where }]  every decoded QR text, URL or not
// result.skipped  [{ where, reason }]      what was not read, and why
// result.timedOut boolean
```

`kind` is `image`, `pdf`, `html-table` or `split`. `where` is a short label for the analyst,
for example `attachment 2 (invoice.pdf) page 1` or `html body table 1`.

Every decoded text reaches `result.urls` through one function, `acceptPayload()` in
`services/qr/urls.js`. It runs in the main process, not in the decoder worker. The inbox adds
`result.urls` to the URLs it found in the body and sends both through its own unshortening and
sighting match; it should keep `sources` so the "reported lure" event can say "from a QR code".

`extractQrUrls` never throws on hostile input. A malformed file becomes a `skipped` entry.
It throws a `TypeError` only when the argument is not an object.

## Input

The mailparser `ParsedMail` subset: `html` (string or `false`) and `attachments[]` with
`content` (Buffer), `contentType`, `filename`, `cid` (mailparser strips the angle brackets;
`contentId` with brackets is accepted too). The declared content type is attacker-controlled,
so the decoder sniffs magic bytes: PNG, JPEG, GIF, PDF. HTML attachments are recognised by
type or by a `.htm`/`.html` name and go through the same HTML path as the body.

## What is decoded

1. **Images**: PNG, JPEG, GIF (first frames). Attachments and `<img>` sources that are `cid:`
   references or `data:` base64 URIs. Remote `http(s)` images are never fetched (tracking
   pixels, SSRF, and the attacker sees that we looked). Transparent pixels are composited on
   white, because a transparent QR on black RGB reads as solid black. When the plain image
   gives nothing, one retry with a white quiet zone and nearest-neighbour upscaling of small
   images.
2. **PDF pages**: each of the first `maxPdfPages` pages is rasterised and scanned. This covers
   a QR embedded as an image and a QR drawn with vector paths.
3. **HTML tables**: a table with at least 21 rows and 21 columns (QR version 1) and at most
   200 of either is turned into a module grid. A cell is dark when its background
   (`bgcolor`, inline `background`/`background-color`, or a single-class rule in a `<style>`
   block) has luminance under 50 %. Cells inherit from the row and the table. `colspan` and
   `rowspan` are honoured. The grid is drawn at 4 px a module with a 4-module quiet zone.
4. **Split codes**: images in the HTML that gave nothing alone are stitched. Images in one
   table are placed by row and column. Otherwise runs of consecutive images are tried as a
   row, a column and every r x c grid. `width`/`height` attributes set the drawn size. Pieces
   are capped (`maxSplitPieces`) and so are attempts (`maxSplitAttempts`).

Out of scope, noted for later: QR in SVG, CSS-grid or `<div>` mosaics, QR in Office files,
password-protected PDFs (the password is often in the body; the inbox could pass it later),
WebP and AVIF images. Barcodes other than QR, Micro QR and rMQR are ignored.

## URL rules (`acceptPayload`)

- Finds every `http://` and `https://` token in the text; a token starting `www.` gets
  `http://`; a payload that is a single host-like token (`evil.example/login`) gets `http://`.
- Other schemes (`javascript:`, `data:`, `tel:`, `mailto:`) are not URLs here; the text stays in
  `payloads`.
- Trailing punctuation is trimmed, the URL is parsed with WHATWG `URL`, at most 2 048 characters,
  deduplicated on `href`, at most 50 URLs and 100 payloads per message.

## Libraries (input is hostile)

| Need        | Chosen                                          | Why                                                                                                                                                                                         | Rejected                                                                                                                                                              |
| ----------- | ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| QR decoding | `zxing-wasm` 3.1.8 (MIT)                        | zxing-cpp in WebAssembly, so a memory bug stays inside the WASM heap; released monthly (3.1.8 on 2026-11-24); finds several codes per image, inverted and rotated codes; one small type dep | `jsQR` (no release since 1.4.0, one code per image, weaker on noisy images); `@zxing/library` (TS port in maintenance mode, 11.9 MB)                                  |
| PDF raster  | `@hyzyla/pdfium` 3.0.0 (MIT)                    | PDFium (the Chrome engine, heavily fuzzed) in WebAssembly, renders to an RGBA buffer with no canvas, zero dependencies, no JavaScript engine inside the PDF build                           | `pdfjs-dist` (37.6 MB, needs a native canvas for Node, ran attacker code through fonts in CVE-2024-4367); `mupdf` (AGPL)                                              |
| Images      | `pngjs` 7.0.0, `jpeg-js` 0.4.4, `omggif` 1.0.10 | Pure JavaScript, zero dependencies: a bad file can only cost time and memory, which the caps and the worker bound. `jpeg-js` has its own resolution and memory limits                       | `sharp`/libvips (native code reachable from many formats, SVG through librsvg); letting zxing decode files itself (stb_image, and the split path needs pixels anyway) |

`npm audit` lists no advisory for any of the five on 2026-11-29. Both WASM packages load their
`.wasm` from `node_modules` (`zxing-wasm` would otherwise fetch from jsDelivr), and the worker
removes `fetch` and `WebSocket` before loading them, so a decode can never reach the network.

## Containment

- All decoding runs in a `worker_threads` worker started per message with an empty `env`
  (no `SESSION_PASSWORD` or `MONGODB_URI` inside) and V8 heap limits. The main thread kills it at
  `timeoutMs` and returns what was already reported, with `timedOut: true`.
- The worker marks the start and end of each part (the HTML body, each attachment). When it
  dies (heap exhausted, WASM abort, stack overflow), that part is reported as
  `decoder_crashed` and a new worker reads the remaining parts, at most 3 restarts within the
  same deadline. Images the body already read are not read again. This matters: a 2 MB body of
  unclosed `<p>` tags, or of nested `<b>` runs, exhausts the 256 MB heap in cheerio, so a
  hostile body would otherwise cost the attachments too.
- `heapMb` has a floor of 32. Below about 4 MB, V8 aborts the whole process while it starts the
  worker isolate instead of failing the worker (seen on Node 26.13.1).
- Dimensions are read from the file header before any decode, so a 1 KB PNG claiming
  100 000 x 100 000 pixels is refused without allocating.

Default limits (all overridable per call, used by the tests):

| Limit              | Default                                                |
| ------------------ | ------------------------------------------------------ |
| `timeoutMs`        | 20 000                                                 |
| `maxTotalBytes`    | 40 MB of parts                                         |
| `maxParts`         | 30 images, PDFs and HTML parts                         |
| `maxImageBytes`    | 10 MB                                                  |
| `maxImagePixels`   | 8 388 608 (8 MP), longest side 8 192                   |
| `maxGifFrames`     | 5                                                      |
| `maxPdfBytes`      | 15 MB                                                  |
| `maxPdfPages`      | 5                                                      |
| `maxPagePixels`    | 4 194 304 (render scale is lowered to fit, at most 3x) |
| `maxHtmlBytes`     | 2 MB                                                   |
| `maxTables`        | 20                                                     |
| `maxSplitPieces`   | 6                                                      |
| `maxSplitAttempts` | 40                                                     |
| `heapMb`           | 256                                                    |

`skipped` reasons: `image_too_large`, `image_unreadable`, `data_uri_too_large`, `pdf_too_large`,
`pdf_unreadable`, `pdf_encrypted`, `pdf_page_unreadable`, `pdf_pages_over_limit`,
`html_too_large`, `too_many_tables`, `too_many_parts`, `message_too_large`, `decoder_crashed`,
`timeout`. A message-level entry uses `where: "message"`.

The retry with a quiet zone and upscaling is kept because it earns its place: a 57 px code
(about 2 px a module) with its quiet zone cropped fails the plain read and decodes on the retry
(`tests/fixtures/qr/tight.png`).

## Calls made without asking (recorded per the brief)

- Module lives in `app/src/services/qr/`; no model, route or view changes. The inbox wires it.
- One worker per message rather than a pool: reports are low volume, and a fresh worker per
  hostile message is the safer default. A pool is an easy later change behind the same entry point.
- Payloads that are not URLs are returned too, so a QR holding a phone number or plain text is
  still visible to the analyst.
- `mongoose` is pinned to 8.24.11 to clear the high advisory that fails `npm audit` on
  `features-base`, the same pin the f01 session made, so the lockfiles merge cleanly.
