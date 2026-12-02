// QR-code decoding for the report-a-phish inbox. One entry point:
//
//   const { extractQrUrls } = require("./services/qr");
//   const { urls, payloads, skipped, timedOut } = await extractQrUrls(parsedMail);
//
// `parsedMail` is a mailparser ParsedMail (or the same shape: `html` and `attachments[]` with
// `content`, `contentType`, `filename`, `cid`). Decoding runs in a worker thread with no
// environment, heap limits and a wall-clock timeout; this process only copies the parts in and
// turns the texts that come back into URLs. Spec: docs/superpowers/specs/2026-11-29-qr-decode-design.md.
const path = require("node:path");
const { Worker } = require("node:worker_threads");
const { resolveLimits, DEFAULT_LIMITS } = require("./limits");
const { sniff, looksLikeHtml } = require("./sniff");
const { newResult, acceptPayload, addSkip, cleanLabel } = require("./urls");

const WORKER = path.join(__dirname, "worker.js");
// Below about 4 MB V8 aborts the whole process while it starts the worker isolate (seen on
// Node 26.13), instead of failing the worker. The floor keeps a bad option from doing that.
const MIN_HEAP_MB = 32;
const MAX_RESTARTS = 3;

/**
 * @param {import("./limits").QrLimits} limits
 * @param {object} workerData
 */
function startWorker(limits, workerData) {
  return new Worker(WORKER, {
    workerData,
    env: {},
    stdout: true,
    stderr: true,
    resourceLimits: {
      maxOldGenerationSizeMb: Math.max(MIN_HEAP_MB, limits.heapMb),
      maxYoungGenerationSizeMb: 16,
      stackSizeMb: 4,
    },
  });
}

/**
 * Copy what the worker needs: the HTML and the parts worth decoding, within the byte cap.
 * @param {any} message
 * @param {import("./limits").QrLimits} limits
 * @param {import("./urls").QrResult} result
 */
function workerInput(message, limits, result) {
  const html = typeof message.html === "string" && message.html ? message.html : null;
  let total = html ? Buffer.byteLength(html) : 0;
  const list = Array.isArray(message.attachments) ? message.attachments : [];
  const attachments = list.map((a, i) => {
    const content = a && a.content instanceof Uint8Array ? a.content : null;
    const part = {
      content: null,
      contentType: String((a && a.contentType) || "").slice(0, 100),
      filename: cleanLabel(a && a.filename).slice(0, 100),
      cid: String((a && (a.cid || a.contentId)) || "").slice(0, 200),
    };
    if (!content || (!sniff(content) && !looksLikeHtml(part))) return part; // nothing to decode
    if (total + content.length > limits.maxTotalBytes) {
      addSkip(
        result,
        part.filename ? `attachment ${i + 1} (${part.filename})` : `attachment ${i + 1}`,
        "message_too_large"
      );
      return part;
    }
    total += content.length;
    return { ...part, content: new Uint8Array(content) };
  });
  const work = Boolean(html) || attachments.some((a) => a.content);
  return work ? { html, attachments } : null;
}

/**
 * One worker run. Resolves with how it ended and, after a crash, the part it was on.
 * @param {object} input
 * @param {import("./limits").QrLimits} limits
 * @param {import("./urls").QrResult} result
 * @param {Set<string>} done part keys finished (or given up) so far; updated as parts finish
 * @param {number} deadline epoch ms
 * @returns {Promise<{ status: "done" | "timeout" | "crashed", current: { key: string, where: string } | null }>}
 */
function runOnce(input, limits, result, done, deadline) {
  return new Promise((resolve) => {
    const worker = startWorker(limits, { message: input, limits, exclude: [...done] });
    worker.stdout.resume();
    worker.stderr.resume();
    /** @type {{ key: string, where: string } | null} */
    let current = null;
    let finished = false;
    const finish = (/** @type {"done" | "timeout" | "crashed"} */ status) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      const outcome = { status, current };
      worker.terminate().then(
        () => resolve(outcome),
        () => resolve(outcome)
      );
    };
    const timer = setTimeout(() => finish("timeout"), Math.max(1, deadline - Date.now()));
    worker.on("message", (/** @type {any} */ e) => {
      if (finished || !e || typeof e !== "object") return;
      if (e.type === "payload") acceptPayload(result, e.text, { kind: e.kind, where: e.where });
      else if (e.type === "skip") addSkip(result, e.where, e.reason);
      else if (e.type === "part") current = { key: String(e.key), where: String(e.where) };
      else if (e.type === "part-done") {
        done.add(String(e.key));
        if (current && current.key === String(e.key)) current = null;
      } else if (e.type === "done") finish("done");
      else if (e.type === "failed") finish("crashed");
    });
    worker.on("error", () => finish("crashed"));
    worker.on("exit", () => finish("crashed"));
  });
}

/**
 * Run the worker; when it dies on a part, report that part and run the rest again without it.
 * @param {object} input
 * @param {import("./limits").QrLimits} limits
 * @param {import("./urls").QrResult} result
 */
async function runWorker(input, limits, result) {
  const deadline = Date.now() + Math.max(1, limits.timeoutMs);
  /** @type {Set<string>} */
  const done = new Set();
  for (let run = 0; ; run++) {
    const { status, current } = await runOnce(input, limits, result, done, deadline);
    if (status === "done") return;
    if (status === "timeout") {
      result.timedOut = true;
      addSkip(result, "message", "timeout");
      return;
    }
    if (!current || run >= MAX_RESTARTS || Date.now() >= deadline) {
      if (current) addSkip(result, current.where, "decoder_crashed");
      addSkip(result, "message", "decoder_crashed");
      return;
    }
    addSkip(result, current.where, "decoder_crashed");
    done.add(current.key);
  }
}

/**
 * The QR codes in a reported message, as URLs ready for the inbox pipeline.
 * Never throws on hostile input: unreadable parts are listed in `skipped`.
 * @param {object} message a mailparser ParsedMail, or `{ html, attachments }`
 * @param {Partial<Record<keyof import("./limits").QrLimits, number>>} [options] limit overrides
 * @returns {Promise<import("./urls").QrResult>}
 */
async function extractQrUrls(message, options = {}) {
  if (!message || typeof message !== "object") {
    throw new TypeError("extractQrUrls needs a parsed message object");
  }
  const limits = resolveLimits(options);
  const result = newResult();
  const input = workerInput(message, limits, result);
  if (input) await runWorker(input, limits, result);
  return result;
}

/**
 * What the decoder worker can see. For tests.
 * @returns {Promise<{ envKeys: number, fetch: string, WebSocket: string }>}
 */
function _probeWorker() {
  return new Promise((resolve, reject) => {
    const worker = startWorker(DEFAULT_LIMITS, { probe: true });
    worker.once("message", (/** @type {any} */ e) => {
      const { envKeys, fetch, WebSocket } = e;
      worker.terminate().then(() => resolve({ envKeys, fetch, WebSocket }), reject);
    });
    worker.once("error", reject);
  });
}

module.exports = { extractQrUrls, DEFAULT_LIMITS, _probeWorker };
