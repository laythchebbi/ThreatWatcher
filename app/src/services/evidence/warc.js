const crypto = require("node:crypto");

/** WARC/1.1 (ISO 28500:2017) writer for one page capture. */

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** RFC 4648 base32 without padding, the form WARC digests conventionally use. */
function base32(buf) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

const digest = (buf) => `sha256:${base32(crypto.createHash("sha256").update(buf).digest())}`;
const clean = (v) => String(v).replace(/[\r\n]+/g, "");
const newId = () => `<urn:uuid:${crypto.randomUUID()}>`;

/**
 * @param {{ type: string, date: Date, block: Buffer, contentType: string, targetUri?: string,
 *   ip?: string, concurrentTo?: string, warcinfoId?: string, payload?: Buffer,
 *   truncated?: boolean | string, id?: string }} r
 * @returns {{ id: string, buf: Buffer }}
 */
function record(r) {
  const id = r.id || newId();
  const headers = [
    ["WARC-Type", r.type],
    ["WARC-Record-ID", id],
    ["WARC-Date", r.date.toISOString()],
    r.targetUri && ["WARC-Target-URI", r.targetUri],
    r.ip && ["WARC-IP-Address", r.ip],
    r.concurrentTo && ["WARC-Concurrent-To", r.concurrentTo],
    r.warcinfoId && ["WARC-Warcinfo-ID", r.warcinfoId],
    ["WARC-Block-Digest", digest(r.block)],
    // A cut record's payload is incomplete; a digest over part of it would mislead.
    r.payload && !r.truncated && ["WARC-Payload-Digest", digest(r.payload)],
    r.truncated && ["WARC-Truncated", r.truncated === true ? "length" : String(r.truncated)],
    ["Content-Type", r.contentType],
    ["Content-Length", String(r.block.length)],
  ].filter(Boolean);
  const head = `WARC/1.1\r\n${headers.map(([k, v]) => `${k}: ${clean(v)}\r\n`).join("")}\r\n`;
  return { id, buf: Buffer.concat([Buffer.from(head, "utf8"), r.block, Buffer.from("\r\n\r\n")]) };
}

const fields = (obj) =>
  Buffer.from(
    Object.entries(obj)
      .filter(([, v]) => v != null && v !== "")
      .map(([k, v]) => `${k}: ${clean(v)}\r\n`)
      .join(""),
    "utf8"
  );

/**
 * warcinfo, then request + response (+ metadata when TLS facts exist) for each hop.
 * @param {{ startedAt: Date, exchanges: any[] }} capture
 * @param {{ software: string, operator?: string, description?: string, userAgent?: string }} info
 */
function fromCapture(capture, info) {
  const parts = [];
  const winfo = record({
    type: "warcinfo",
    date: capture.startedAt,
    contentType: "application/warc-fields",
    block: fields({
      software: info.software,
      format: "WARC File Format 1.1",
      conformsTo: "https://iipc.github.io/warc-specifications/specifications/warc-format/warc-1.1/",
      operator: info.operator,
      description: info.description,
      "http-header-user-agent": info.userAgent,
    }),
  });
  parts.push(winfo.buf);
  for (const ex of capture.exchanges) {
    const res = record({
      type: "response",
      date: ex.startedAt,
      targetUri: ex.url,
      ip: ex.ip,
      warcinfoId: winfo.id,
      contentType: "application/http;msgtype=response",
      block: ex.response,
      payload: ex.body,
      truncated: ex.truncated || false,
    });
    const req = record({
      type: "request",
      date: ex.startedAt,
      targetUri: ex.url,
      ip: ex.ip,
      concurrentTo: res.id,
      warcinfoId: winfo.id,
      contentType: "application/http;msgtype=request",
      block: ex.request,
    });
    parts.push(req.buf, res.buf);
    if (ex.tls) {
      parts.push(
        record({
          type: "metadata",
          date: ex.startedAt,
          targetUri: ex.url,
          concurrentTo: res.id,
          warcinfoId: winfo.id,
          contentType: "application/warc-fields",
          block: fields({
            "tls-protocol": ex.tls.protocol,
            "tls-cipher": ex.tls.cipher,
            "tls-authorized": ex.tls.authorized === undefined ? null : String(ex.tls.authorized),
            "tls-authorization-error": ex.tls.authorizationError,
            "peer-certificate-sha256": ex.tls.peerSha256,
          }),
        }).buf
      );
    }
  }
  return Buffer.concat(parts);
}

module.exports = { record, fromCapture, digest, base32 };
