const http = require("node:http");
const https = require("node:https");
const net = require("node:net");
const dnsPromises = require("node:dns/promises");
const { guardHost, USER_AGENT } = require("../watch/http");

/**
 * Forensic capture of one page for a WARC. Same SSRF guard as fetchPage (resolve once, vet
 * every address, pin the socket to the vetted one) on every hop, but it keeps what fetchPage
 * throws away: the request as written, the response bytes as read from the socket (headers,
 * chunk framing, no decompression), and the TLS chain. Certificate errors do not stop it.
 */

const TIMEOUT_MS = 10_000;
const MAX_HOPS = 5;
const MAX_RESPONSE = 2 * 1024 * 1024;
const MAX_TOTAL = 6 * 1024 * 1024;

const sameIp = (a, b) => String(a || "").replace(/^::ffff:/, "") === String(b);

function toPem(raw) {
  const b64 = raw
    .toString("base64")
    .replace(/(.{64})/g, "$1\n")
    .replace(/\n$/, "");
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
}

/** The peer chain as Node reports it, leaf first, without the circular root link. */
function chainOf(sock) {
  const out = [];
  const seenFp = new Set();
  let c = sock.getPeerCertificate(true);
  while (c && c.raw && !seenFp.has(c.fingerprint256)) {
    seenFp.add(c.fingerprint256);
    out.push({
      subject: { ...c.subject },
      issuer: { ...c.issuer },
      subjectaltname: c.subjectaltname || null,
      validFrom: c.valid_from,
      validTo: c.valid_to,
      serialNumber: c.serialNumber,
      fingerprint256: c.fingerprint256,
      pem: toPem(c.raw),
    });
    c = c.issuerCertificate;
  }
  return out;
}

/** One request/response on a socket pinned to `vetted.address`. */
function exchange(url, vetted, { maxBytes, timeoutMs, now }) {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === "https:";
    const lookup = (_h, o, cb) =>
      o && o.all
        ? cb(null, [{ address: vetted.address, family: vetted.family }])
        : cb(null, vetted.address, vetted.family);
    const startedAt = now();
    const raw = [];
    const body = [];
    let rawSize = 0;
    let bodySize = 0;
    /** @type {false|"length"|"time"} WARC-Truncated reason */
    let truncated = false;
    let response = null;
    let done = false;
    const req = (isHttps ? https : http).request({
      host: url.hostname,
      port: url.port || (isHttps ? 443 : 80),
      path: `${url.pathname}${url.search}`,
      method: "GET",
      headers: {
        Host: url.host,
        "User-Agent": USER_AGENT,
        Accept: "text/html,application/xhtml+xml,*/*;q=0.5",
        "Accept-Encoding": "identity",
        Connection: "close",
      },
      agent: false,
      lookup,
      timeout: timeoutMs,
      ...(isHttps && {
        servername: net.isIP(url.hostname) ? undefined : url.hostname,
        rejectUnauthorized: false,
      }),
    });
    // A site that answers and then trickles keeps what it sent, cut and marked "time".
    const stopForTime = () => {
      if (response) cut("time");
      else req.destroy(Object.assign(new Error("timeout"), { code: "ETIMEDOUT" }));
    };
    const hardStop = setTimeout(stopForTime, timeoutMs * 2);
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(hardStop);
      if (!response) return reject(Object.assign(new Error("no response"), { code: "ECONNRESET" }));
      resolve({
        url: url.toString(),
        ip: vetted.address,
        startedAt,
        request: Buffer.from(/** @type {any} */ (req)._header || "", "latin1"),
        response: Buffer.concat(raw).subarray(0, maxBytes),
        body: Buffer.concat(body).subarray(0, maxBytes),
        truncated,
        status: response.res.statusCode,
        statusMessage: response.res.statusMessage,
        httpVersion: response.res.httpVersion,
        location: response.res.headers.location || null,
        contentType: response.res.headers["content-type"] || null,
        tls: response.tls,
      });
    };
    const cut = (reason) => {
      if (truncated) return;
      truncated = reason;
      req.destroy();
    };
    req.on("socket", (sock) => {
      sock.on("data", (chunk) => {
        if (truncated) return;
        raw.push(chunk);
        rawSize += chunk.length;
        if (rawSize >= maxBytes) cut("length");
      });
      sock.once("close", () => setImmediate(finish));
    });
    req.on("timeout", stopForTime);
    req.on("response", (res) => {
      const sock = /** @type {any} */ (res.socket);
      if (!sameIp(sock.remoteAddress, vetted.address)) {
        req.destroy(Object.assign(new Error("pin mismatch"), { code: "pin_mismatch" }));
        return;
      }
      // Read TLS facts now: once the socket closes Node reports them as null.
      const chain = isHttps ? chainOf(sock) : [];
      response = {
        res,
        tls: isHttps
          ? {
              protocol: sock.getProtocol?.() || null,
              cipher: sock.getCipher?.()?.name || null,
              authorized: Boolean(sock.authorized),
              authorizationError: sock.authorizationError ? String(sock.authorizationError) : null,
              chain,
              peerSha256: chain[0]?.fingerprint256 || null,
            }
          : null,
      };
      res.on("data", (chunk) => {
        if (truncated || bodySize >= maxBytes) return;
        body.push(chunk);
        bodySize += chunk.length;
      });
      res.on("error", () => {});
    });
    req.on("error", (err) => {
      if (truncated && response) return; // we cut it; finish() runs on close
      if (done) return;
      done = true;
      clearTimeout(hardStop);
      reject(err);
    });
    req.end();
  });
}

/**
 * @param {string} name
 * @param {{ resolver?: any, allowPrivate?: boolean, port?: number, insecure?: boolean,
 *   path?: string, maxHops?: number, maxResponseBytes?: number, maxTotalBytes?: number,
 *   timeoutMs?: number, now?: () => Date }} [opts]
 */
async function capturePage(name, opts = {}) {
  const {
    resolver = dnsPromises,
    allowPrivate = false,
    port,
    insecure = false,
    path = "/",
    maxHops = MAX_HOPS,
    maxResponseBytes = MAX_RESPONSE,
    maxTotalBytes = MAX_TOTAL,
    timeoutMs = TIMEOUT_MS,
    now = () => new Date(),
  } = opts;
  const startedAt = now();
  let result = { startedAt, exchanges: [], finalUrl: null, error: "not_attempted" };
  for (const scheme of insecure ? ["http"] : ["https", "http"]) {
    const exchanges = [];
    let budget = maxTotalBytes;
    let href = `${scheme}://${name}${port ? `:${port}` : ""}${path}`;
    result = { startedAt, exchanges, finalUrl: null, error: null };
    try {
      for (let hop = 0; ; hop++) {
        if (hop > maxHops) return { ...result, error: "too_many_redirects" };
        const url = new URL(href);
        if (url.protocol !== "http:" && url.protocol !== "https:")
          return { ...result, error: "bad_scheme" };
        const vetted = await guardHost(url.hostname, { resolver, allowPrivate });
        if (vetted.error) return { ...result, error: vetted.error };
        if (budget <= 0) return { ...result, error: "size_budget" };
        const ex = await exchange(url, vetted, {
          maxBytes: Math.min(maxResponseBytes, budget),
          timeoutMs,
          now,
        });
        exchanges.push(ex);
        budget -= ex.response.length;
        if (ex.status >= 300 && ex.status < 400 && ex.location) {
          href = new URL(ex.location, href).toString();
          continue;
        }
        return { ...result, finalUrl: ex.url };
      }
    } catch (err) {
      result.error = err.code || err.name || "error";
      if (exchanges.length) return result; // the site answered; do not retry another scheme
    }
  }
  return result;
}

module.exports = { capturePage };
