// File type from magic bytes. The declared Content-Type of a reported message is the
// attacker's word, so the decoder never trusts it for binary parts.

const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/** @param {Uint8Array} buf @param {number[]} sig */
function startsWith(buf, sig) {
  if (buf.length < sig.length) return false;
  for (let i = 0; i < sig.length; i++) if (buf[i] !== sig[i]) return false;
  return true;
}

/**
 * @param {Uint8Array} buf
 * @returns {"png" | "jpeg" | "gif" | "pdf" | null}
 */
function sniff(buf) {
  if (!buf || !buf.length) return null;
  if (startsWith(buf, PNG_SIG)) return "png";
  if (startsWith(buf, [0xff, 0xd8, 0xff])) return "jpeg";
  if (
    startsWith(buf, [0x47, 0x49, 0x46, 0x38]) &&
    (buf[4] === 0x37 || buf[4] === 0x39) &&
    buf[5] === 0x61
  ) {
    return "gif";
  }
  // PDF readers accept the header anywhere in the first 1 024 bytes, so attackers put junk first.
  const head = Buffer.from(buf.buffer, buf.byteOffset, Math.min(buf.length, 1024)).toString(
    "latin1"
  );
  if (head.includes("%PDF-")) return "pdf";
  return null;
}

/**
 * HTML parts are text, so the type comes from the declared type or the file name.
 * @param {{ contentType?: string, filename?: string }} part
 */
function looksLikeHtml(part) {
  const type = String(part.contentType || "").toLowerCase();
  const name = String(part.filename || "").toLowerCase();
  return type.startsWith("text/html") || /\.(?:x?html?|shtml)$/.test(name);
}

module.exports = { sniff, looksLikeHtml };
