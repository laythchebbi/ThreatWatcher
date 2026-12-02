/**
 * Just enough DER (X.690) to build an RFC 3161 request and read the reply.
 * Single-byte tags only, which covers every structure TSP and CMS use here.
 */

/**
 * @typedef {{ tag: number, constructed: boolean, cls: number, num: number,
 *   start: number, end: number, value: Buffer, raw: Buffer }} Node
 */

/** Read one TLV at `pos`. @returns {Node} */
function read(buf, pos = 0) {
  if (pos + 2 > buf.length) throw new Error("der: truncated header");
  const tag = buf[pos];
  if ((tag & 0x1f) === 0x1f) throw new Error("der: multi-byte tags are not supported");
  let len = buf[pos + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error("der: unsupported length");
    if (pos + 2 + n > buf.length) throw new Error("der: truncated length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[pos + 2 + i];
    hdr += n;
  }
  const end = pos + hdr + len;
  if (end > buf.length) throw new Error("der: truncated value");
  return {
    tag,
    constructed: Boolean(tag & 0x20),
    cls: tag >> 6,
    num: tag & 0x1f,
    start: pos,
    end,
    value: buf.subarray(pos + hdr, end),
    raw: buf.subarray(pos, end),
  };
}

/** The TLVs inside a constructed node. @returns {Node[]} */
function children(node) {
  const out = [];
  let pos = 0;
  while (pos < node.value.length) {
    const child = read(node.value, pos);
    out.push(child);
    pos = child.end;
  }
  return out;
}

function lengthBytes(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/** @param {number} tag @param {Buffer} content */
function encode(tag, content) {
  return Buffer.concat([Buffer.from([tag]), lengthBytes(content.length), content]);
}

const seq = (...parts) => encode(0x30, Buffer.concat(parts));
const set = (...parts) => encode(0x31, Buffer.concat(parts));
const octets = (buf) => encode(0x04, Buffer.from(buf));
const nul = () => Buffer.from([0x05, 0x00]);
const bool = (v) => encode(0x01, Buffer.from([v ? 0xff : 0x00]));
const utf8 = (s) => encode(0x0c, Buffer.from(String(s), "utf8"));
/** Context-specific constructed [n] around `inner` (explicit tagging). */
const explicit = (n, inner) => encode(0xa0 | n, inner);

/** Non-negative integer, minimal two's complement. @param {number|bigint} v */
function int(v) {
  let n = BigInt(v);
  if (n < 0n) throw new Error("der: negative integers are not needed here");
  const bytes = [];
  do {
    bytes.unshift(Number(n & 0xffn));
    n >>= 8n;
  } while (n > 0n);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return encode(0x02, Buffer.from(bytes));
}

/** @param {Buffer} buf @returns {bigint} two's complement, so a leading 0x80 bit means negative */
function decodeInt(buf) {
  let n = 0n;
  for (const b of buf) n = (n << 8n) | BigInt(b);
  if (buf.length && buf[0] & 0x80) n -= 1n << BigInt(buf.length * 8);
  return n;
}

/** @param {string} dotted */
function oid(dotted) {
  const parts = dotted.split(".").map((p) => BigInt(p));
  const out = [Number(parts[0] * 40n + parts[1])];
  for (const p of parts.slice(2)) {
    const chunk = [];
    let v = p;
    do {
      chunk.unshift(Number(v & 0x7fn));
      v >>= 7n;
    } while (v > 0n);
    for (let i = 0; i < chunk.length - 1; i++) chunk[i] |= 0x80;
    out.push(...chunk);
  }
  return encode(0x06, Buffer.from(out));
}

/** @param {Buffer} buf */
function decodeOid(buf) {
  const parts = [];
  let v = 0n;
  for (const b of buf) {
    v = (v << 7n) | BigInt(b & 0x7f);
    if (!(b & 0x80)) {
      parts.push(v);
      v = 0n;
    }
  }
  if (!parts.length) return "";
  const first = parts[0];
  const head = first < 40n ? [0n, first] : first < 80n ? [1n, first - 40n] : [2n, first - 80n];
  return [...head, ...parts.slice(1)].map(String).join(".");
}

/** GeneralizedTime (0x18) or UTCTime (0x17) to a Date. @param {Node} node */
function decodeTime(node) {
  const s = node.value.toString("latin1");
  const m =
    node.tag === 0x18
      ? s.match(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:[.,](\d+))?Z$/)
      : s.match(/^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)()Z$/);
  if (!m) throw new Error("der: bad time");
  let year = Number(m[1]);
  if (node.tag === 0x17) year += year < 50 ? 2000 : 1900;
  const ms = m[7] ? Number(`0.${m[7]}`) * 1000 : 0;
  return new Date(
    Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]), ms)
  );
}

module.exports = {
  read,
  children,
  encode,
  seq,
  set,
  octets,
  nul,
  bool,
  utf8,
  explicit,
  int,
  oid,
  decodeInt,
  decodeOid,
  decodeTime,
};
