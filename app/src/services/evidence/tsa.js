const crypto = require("node:crypto");
const tls = require("node:tls");
const der = require("./der");

/** RFC 3161 time-stamp protocol client: build the request, read and check the token. */

const OID = {
  signedData: "1.2.840.113549.1.7.2",
  tstInfo: "1.2.840.113549.1.9.16.1.4",
  contentType: "1.2.840.113549.1.9.3",
  messageDigest: "1.2.840.113549.1.9.4",
  timeStamping: "1.3.6.1.5.5.7.3.8",
  signingCertificate: "1.2.840.113549.1.9.16.2.12",
  signingCertificateV2: "1.2.840.113549.1.9.16.2.47",
};
const HASH_BY_OID = {
  "1.3.14.3.2.26": "sha1",
  "2.16.840.1.101.3.4.2.1": "sha256",
  "2.16.840.1.101.3.4.2.2": "sha384",
  "2.16.840.1.101.3.4.2.3": "sha512",
};
const OID_BY_HASH = Object.fromEntries(Object.entries(HASH_BY_OID).map(([k, v]) => [v, k]));
/** Signature algorithm OID → the hash it implies (null: take the digestAlgorithm). */
const SIG_ALGS = {
  "1.2.840.113549.1.1.1": null, // rsaEncryption
  "1.2.840.113549.1.1.11": "sha256",
  "1.2.840.113549.1.1.12": "sha384",
  "1.2.840.113549.1.1.13": "sha512",
  "1.2.840.10045.4.3.2": "sha256",
  "1.2.840.10045.4.3.3": "sha384",
  "1.2.840.10045.4.3.4": "sha512",
  "1.2.840.10045.2.1": null, // id-ecPublicKey, used by some signers
};
const MAX_REPLY = 256 * 1024;

/** The body, or null once it passes `max` bytes (stops reading there). */
async function readCapped(res, max) {
  const reader = res.body?.getReader?.();
  if (!reader) {
    const buf = Buffer.from(await res.arrayBuffer());
    return buf.length > max ? null : buf;
  }
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > max) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

/** A random positive 64-bit nonce. */
function randomNonce() {
  return BigInt(`0x${crypto.randomBytes(8).toString("hex")}`) | 1n;
}

/**
 * TimeStampReq (RFC 3161 2.4.1) for a precomputed hash.
 * @param {Buffer} hash
 * @param {{ nonce: bigint, alg?: string }} opts
 */
function buildRequest(hash, { nonce, alg = "sha256" }) {
  const algOid = OID_BY_HASH[alg];
  if (!algOid) throw new Error(`tsa: unsupported hash ${alg}`);
  return der.seq(
    der.int(1),
    der.seq(der.seq(der.oid(algOid), der.nul()), der.octets(hash)),
    der.int(nonce),
    der.bool(true)
  );
}

/**
 * TimeStampResp (2.4.2). Status 0 granted, 1 granted with mods, 2+ refused.
 * @returns {{ status: number, statusText: string[], token: Buffer | null }}
 */
function parseResponse(buf) {
  const top = der.read(Buffer.from(buf));
  if (top.tag !== 0x30) throw new Error("tsa: not a TimeStampResp");
  const [statusInfo, token] = der.children(top);
  if (!statusInfo || statusInfo.tag !== 0x30) throw new Error("tsa: no PKIStatusInfo");
  const [statusNode, maybeText] = der.children(statusInfo);
  if (!statusNode || statusNode.tag !== 0x02) throw new Error("tsa: no status");
  const statusText =
    maybeText && maybeText.tag === 0x30
      ? der.children(maybeText).map((n) => n.value.toString("utf8"))
      : [];
  return {
    status: Number(der.decodeInt(statusNode.value)),
    statusText,
    token: token ? Buffer.from(token.raw) : null,
  };
}

/** @param {any} node */
const expectTag = (node, tag, what) => {
  if (!node || node.tag !== tag) throw new Error(`tsa: expected ${what}`);
  return node;
};

function parseTstInfo(buf) {
  const fields = der.children(expectTag(der.read(buf), 0x30, "TSTInfo"));
  const [version, policy, imprint, serial, genTime, ...rest] = fields;
  const [algId, digest] = der.children(expectTag(imprint, 0x30, "MessageImprint"));
  const info = {
    version: Number(der.decodeInt(expectTag(version, 0x02, "version").value)),
    policy: der.decodeOid(expectTag(policy, 0x06, "policy").value),
    hashAlg: HASH_BY_OID[der.decodeOid(der.children(algId)[0].value)] || "unknown",
    hash: Buffer.from(expectTag(digest, 0x04, "hashedMessage").value),
    serial: der.decodeInt(expectTag(serial, 0x02, "serialNumber").value),
    genTime: der.decodeTime(genTime),
    nonce: /** @type {bigint|null} */ (null),
  };
  for (const n of rest) if (n.tag === 0x02) info.nonce = der.decodeInt(n.value);
  return info;
}

let rootCache;
function publicRoots() {
  rootCache ||= tls.rootCertificates.map((pem) => new crypto.X509Certificate(pem));
  return rootCache;
}

/** Serial, issuer DER, subject key id and the EKU extension, read from the certificate DER. */
function certFields(cert) {
  const tbs = der.children(der.children(der.read(cert.raw))[0]);
  const fields = tbs[0].tag === 0xa0 ? tbs.slice(1) : tbs;
  const [serial, , issuer] = fields;
  const out = {
    serial: der.decodeInt(serial.value),
    issuerRaw: Buffer.from(issuer.raw),
    ski: /** @type {Buffer|null} */ (null),
    eku: /** @type {{ critical: boolean, purposes: string[] } | null} */ (null),
  };
  const extWrap = fields.find((n) => n.tag === 0xa3);
  for (const ext of extWrap ? der.children(der.children(extWrap)[0]) : []) {
    const parts = der.children(ext);
    const id = der.decodeOid(parts[0].value);
    const critical = parts.length === 3 && parts[1].tag === 0x01 && parts[1].value[0] !== 0;
    const value = der.read(parts[parts.length - 1].value);
    if (id === "2.5.29.14") out.ski = Buffer.from(value.value);
    if (id === "2.5.29.37")
      out.eku = { critical, purposes: der.children(value).map((n) => der.decodeOid(n.value)) };
  }
  return out;
}

/** The certificate the SignerInfo names: issuer + serial, or subject key identifier. */
function signerBySid(sid, certs) {
  if (sid.tag === 0x30) {
    const [issuer, serial] = der.children(sid);
    const want = der.decodeInt(serial.value);
    return certs.find((c) => {
      const f = certFields(c);
      return f.serial === want && f.issuerRaw.equals(Buffer.from(issuer.raw));
    });
  }
  if (sid.tag === 0x80) return certs.find((c) => certFields(c).ski?.equals(Buffer.from(sid.value)));
  return undefined;
}

const validAt = (c, at) => at >= Date.parse(c.validFrom) && at <= Date.parse(c.validTo);

/**
 * Walk from `cert` through `pool` to an anchor. Parents must be CAs valid at `at`.
 * @returns {"pinned"|"public-tls-store"|null}
 */
function anchorOf(cert, pool, pinned, at) {
  let cur = cert;
  for (let depth = 0; depth < 6; depth++) {
    const issuedBy = (r) => r.ca && validAt(r, at) && cur.checkIssued(r) && cur.verify(r.publicKey);
    if (pinned.some(issuedBy) || pinned.some((r) => r.fingerprint256 === cur.fingerprint256))
      return "pinned";
    if (publicRoots().some(issuedBy)) return "public-tls-store";
    const parent = pool.find((c) => c.fingerprint256 !== cur.fingerprint256 && issuedBy(c));
    if (!parent) return null;
    cur = parent;
  }
  return null;
}

/**
 * Check a TimeStampToken against the hash and nonce we sent (RFC 3161 2.4.2, RFC 5816).
 * `ok` means the token is bound to our request and validly signed by the certificate it names,
 * which carries the critical timeStamping-only EKU. `anchor` says what vouches for that
 * certificate: a pinned root (EVIDENCE_TSA_CA_FILE), Node's public TLS root store, or nothing.
 * @param {Buffer} token
 * @param {{ hash: Buffer, nonce?: bigint | null, anchors?: crypto.X509Certificate[] }} expected
 */
function inspectToken(token, { hash, nonce, anchors = [] }) {
  const problems = [];
  const out = {
    ok: false,
    problems,
    genTime: /** @type {Date|null} */ (null),
    serial: null,
    policy: null,
    hashAlg: null,
    signer: /** @type {any} */ (null),
    certsPem: "",
    anchor: /** @type {string|null} */ (null),
    chainsToPublicRoot: false,
  };
  try {
    const [type, wrapped] = der.children(expectTag(der.read(token), 0x30, "ContentInfo"));
    if (der.decodeOid(type.value) !== OID.signedData) throw new Error("tsa: not SignedData");
    const signedData = der.children(expectTag(wrapped, 0xa0, "[0]"))[0];
    const sd = der.children(expectTag(signedData, 0x30, "SignedData"));
    const encap = der.children(expectTag(sd[2], 0x30, "EncapsulatedContentInfo"));
    if (der.decodeOid(encap[0].value) !== OID.tstInfo) problems.push("not_tstinfo");
    const eContent = Buffer.from(der.children(expectTag(encap[1], 0xa0, "eContent"))[0].value);
    const certNode = sd.find((n, i) => i > 2 && n.tag === 0xa0);
    const signerInfos = sd[sd.length - 1];
    const certs = certNode
      ? der.children(certNode).map((c) => new crypto.X509Certificate(Buffer.from(c.raw)))
      : [];
    out.certsPem = certs.map((c) => c.toString()).join("");

    const tst = parseTstInfo(eContent);
    out.genTime = tst.genTime;
    out.serial = tst.serial.toString(16);
    out.policy = tst.policy;
    out.hashAlg = tst.hashAlg;
    if (tst.hashAlg !== "sha256" || !tst.hash.equals(hash)) problems.push("imprint_mismatch");
    if (nonce != null && tst.nonce !== nonce) problems.push("nonce_mismatch");

    const si = der.children(der.children(expectTag(signerInfos, 0x31, "SignerInfos"))[0]);
    const [, sid, digestAlg, signedAttrs, sigAlg, signature] = si;
    expectTag(signedAttrs, 0xa0, "signedAttrs");
    const digestName = HASH_BY_OID[der.decodeOid(der.children(digestAlg)[0].value)];
    const sigOid = der.decodeOid(der.children(sigAlg)[0].value);
    if (!digestName || digestName === "sha1" || !(sigOid in SIG_ALGS)) {
      problems.push("unsupported_signature");
      return out;
    }
    const attrs = der.children(signedAttrs).map((a) => {
      const [t, vals] = der.children(a);
      return { type: der.decodeOid(t.value), values: der.children(vals) };
    });
    const md = attrs.find((a) => a.type === OID.messageDigest)?.values[0]?.value;
    const actual = crypto.createHash(digestName).update(eContent).digest();
    if (!md || !actual.equals(md)) problems.push("digest_mismatch");
    const ct = attrs.find((a) => a.type === OID.contentType)?.values[0];
    if (!ct || der.decodeOid(ct.value) !== OID.tstInfo) problems.push("content_type_mismatch");

    const signer = signerBySid(sid, certs);
    if (!signer) {
      problems.push("signer_not_found");
      return out;
    }
    // Signed attributes are signed as a SET OF, not as the [0] they are stored under.
    const signedBytes = Buffer.from(signedAttrs.raw);
    signedBytes[0] = 0x31;
    let good = false;
    try {
      good = crypto.verify(
        SIG_ALGS[sigOid] || digestName,
        signedBytes,
        signer.publicKey,
        Buffer.from(signature.value)
      );
    } catch {
      good = false;
    }
    if (!good) {
      problems.push("bad_signature");
      return out;
    }
    // ESS signing-certificate attribute binds the signature to this exact certificate.
    const essV2 = attrs.find((a) => a.type === OID.signingCertificateV2)?.values[0];
    const essV1 = attrs.find((a) => a.type === OID.signingCertificate)?.values[0];
    const ess = essV2 || essV1;
    if (!ess) problems.push("no_signing_certificate");
    else {
      const first = der.children(der.children(ess)[0])[0];
      const parts = der.children(first);
      let alg = essV2 ? "sha256" : "sha1";
      let certHash = parts[0];
      if (essV2 && parts[0].tag === 0x30) {
        alg = HASH_BY_OID[der.decodeOid(der.children(parts[0])[0].value)] || "unknown";
        certHash = parts[1];
      }
      const ok =
        alg !== "unknown" &&
        crypto.createHash(alg).update(signer.raw).digest().equals(Buffer.from(certHash.value));
      if (!ok) problems.push("signing_certificate_mismatch");
    }
    const eku = certFields(signer).eku;
    if (!eku || !eku.critical || eku.purposes.length !== 1 || eku.purposes[0] !== OID.timeStamping)
      problems.push("signer_not_tsa");
    const at = tst.genTime.getTime();
    if (!validAt(signer, at)) problems.push("signer_expired");
    out.signer = {
      subject: signer.subject,
      issuer: signer.issuer,
      serialNumber: signer.serialNumber,
      fingerprint256: signer.fingerprint256,
      validFrom: signer.validFrom,
      validTo: signer.validTo,
    };
    out.anchor = anchorOf(signer, certs, anchors, at);
    out.chainsToPublicRoot = out.anchor === "public-tls-store";
  } catch (err) {
    problems.push("malformed");
    out.error = err.message;
  }
  out.ok = problems.length === 0;
  return out;
}

const nextSlot = new Map();
/** At most one request per `spacingMs` per TSA URL (FreeTSA asks for 1/s per IP). */
async function waitTurn(url, spacingMs) {
  if (!spacingMs) return;
  const now = Date.now();
  const at = Math.max(now, nextSlot.get(url) || 0);
  nextSlot.set(url, at + spacingMs);
  if (at > now) await new Promise((r) => setTimeout(r, at - now));
}

/**
 * Timestamp `data` (SHA-256) at one TSA.
 * @param {Buffer} data
 * @param {{ url: string, fetchImpl?: typeof fetch, nonce?: bigint, spacingMs?: number,
 *   timeoutMs?: number, anchors?: crypto.X509Certificate[] }} opts
 */
async function requestTimestamp(data, opts) {
  const { url, fetchImpl = fetch, nonce = randomNonce(), spacingMs = 1100, anchors = [] } = opts;
  const hash = crypto.createHash("sha256").update(data).digest();
  const base = { url, ok: false, nonce: nonce.toString(16), requestedAt: new Date() };
  try {
    await waitTurn(url, spacingMs);
    const res = await fetchImpl(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/timestamp-query",
        Accept: "application/timestamp-reply",
        "User-Agent": "ThreatWatcher/2",
      },
      body: new Uint8Array(buildRequest(hash, { nonce })),
      signal: AbortSignal.timeout(opts.timeoutMs || 15_000),
    });
    if (!res.ok) return { ...base, error: `http_${res.status}` };
    const reply = await readCapped(res, MAX_REPLY);
    if (!reply) return { ...base, error: "too_large" };
    let parsed;
    try {
      parsed = parseResponse(reply);
    } catch {
      return { ...base, error: "bad_response" };
    }
    if (parsed.status > 1 || !parsed.token)
      return { ...base, error: `rejected_${parsed.status}`, statusText: parsed.statusText };
    const info = inspectToken(parsed.token, { hash, nonce, anchors });
    return {
      ...base,
      ...info,
      token: parsed.token,
      // The whole TimeStampResp: what `.tsr` means and what `openssl ts -verify -in` reads.
      reply,
      error: info.ok ? undefined : `invalid_token:${info.problems.join(",")}`,
    };
  } catch (err) {
    return { ...base, error: err.code || err.name || "error" };
  }
}

module.exports = {
  buildRequest,
  parseResponse,
  inspectToken,
  requestTimestamp,
  randomNonce,
  readCapped,
};
