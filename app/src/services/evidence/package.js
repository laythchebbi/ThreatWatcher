const crypto = require("node:crypto");
const fs = require("node:fs");
const { TextDecoder } = require("node:util");
const cheerio = require("cheerio");
const { domainToUnicode } = require("node:url");
const { env } = require("../../config");
const logger = require("../../logger");
const EvidencePackage = require("../../models/evidencePackage");
const { Event, Domain, Sighting } = require("../../models");
const { capturePage } = require("./capture");
const { snapshotDns } = require("./dns-snapshot");
const { fetchRdapRaw } = require("./rdap-raw");
const { requestTimestamp } = require("./tsa");
const warc = require("./warc");
const custody = require("./custody");
const { makeInert, pageText } = require("./inert");
const { renderSummary } = require("./summary");
const { zip } = require("./zip");
const { termRegex } = require("../watch/leaks");
const { USER_AGENT } = require("../watch/http");
const { caseLabel } = require("../../lib/view-helpers");

/** Build an evidence package for one sighting. Spec: 2026-11-29-evidence-package-design.md */

const SOFTWARE = "Threat Watcher 2 evidence capture";
const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const json = (v) => Buffer.from(`${JSON.stringify(v, null, 2)}\n`, "utf8");
const stamp = (d) =>
  d
    .toISOString()
    .replace(/[-:]/g, "")
    .replace(/\.\d{3}Z$/, "Z");
/** Mongoose `lean()` hands back BSON Binary for Buffer fields. */
const toBuffer = (d) => (Buffer.isBuffer(d) ? d : Buffer.from(d.buffer ?? d));

/** Roots an operator pinned for the TSAs (EVIDENCE_TSA_CA_FILE, PEM bundle). */
function pinnedAnchors(file = env.EVIDENCE_TSA_CA_FILE) {
  if (!file) return [];
  const pem = fs.readFileSync(file, "utf8");
  return (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || []).map(
    (c) => new crypto.X509Certificate(c)
  );
}

/** Default collectors and TSA client; tests replace them. */
function defaultDeps() {
  const anchors = pinnedAnchors();
  return {
    capture: (name) => capturePage(name),
    dns: (name) => snapshotDns(name),
    rdap: (name) => fetchRdapRaw(name),
    tsaUrls: env.EVIDENCE_TSA_URLS,
    timestamp: (data, url) => requestTimestamp(data, { url, anchors }),
    now: () => new Date(),
  };
}

/** Registrar, registration date and abuse address from a raw RDAP body. */
function rdapFacts(raw) {
  if (!raw || raw.error || !raw.body) return { error: raw?.error || "no_answer" };
  const body = raw.body;
  const fn = (entity) => (entity?.vcardArray?.[1] || []).find((row) => row[0] === "fn")?.[3];
  const email = (entity) => (entity?.vcardArray?.[1] || []).find((row) => row[0] === "email")?.[3];
  const registrar = (body.entities || []).find((e) => (e.roles || []).includes("registrar"));
  const abuse =
    (registrar?.entities || []).find((e) => (e.roles || []).includes("abuse")) ||
    (body.entities || []).find((e) => (e.roles || []).includes("abuse"));
  const reg = (body.events || []).find((e) => e.eventAction === "registration");
  return {
    registrar: fn(registrar) || registrar?.handle || null,
    registeredAt: reg?.eventDate || null,
    abuseEmail: email(abuse) || null,
    source: raw.finalUrl,
  };
}

const dn = (o) => (o ? o.CN || o.O || Object.values(o).join(" ") : null);

/** Decode a body with the charset the server or the page declared; UTF-8 otherwise. */
function decodeBody(body, contentType) {
  const head = body.subarray(0, 4096).toString("latin1");
  const label =
    /charset\s*=\s*["']?([\w.:-]+)/i.exec(contentType || "")?.[1] ||
    /<meta[^>]+charset\s*=\s*["']?([\w.:-]+)/i.exec(head)?.[1] ||
    "utf-8";
  try {
    return new TextDecoder(label).decode(body);
  } catch {
    return new TextDecoder("utf-8").decode(body);
  }
}

/** Is `url` on the lookalike itself (or a name under it)? */
const onLookalike = (url, lookalike) => {
  const host = new URL(url).hostname;
  return host === lookalike || host.endsWith(`.${lookalike}`);
};

/** The new files, in package order, plus the facts the summaries and the list page show. */
function assemble({ pkg, domain, sighting, events, capture, dns, rdap }) {
  const files = [];
  const add = (name, data) => files.push({ name, data });
  const last = capture.exchanges[capture.exchanges.length - 1];
  const final = capture.finalUrl ? last : null;
  // The summary describes the lookalike's own certificate, not one of a site it redirects to.
  const ownTls =
    capture.exchanges.find((e) => e.tls && onLookalike(e.url, pkg.lookalike))?.tls || null;

  if (capture.exchanges.length) {
    add(
      "capture/page.warc",
      warc.fromCapture(capture, {
        software: SOFTWARE,
        userAgent: USER_AGENT,
        description: `Capture of ${pkg.lookalike} for ${domain.target ? caseLabel(domain.target) : domain.name}`,
      })
    );
  }
  let title = "";
  let hasPasswordForm = false;
  let brandTermFound = false;
  if (final && final.body.length) {
    const html = decodeBody(final.body, final.contentType);
    add(
      "capture/page-view.html",
      Buffer.from(makeInert(html, { sourceUrl: final.url, capturedAt: final.startedAt }))
    );
    add("capture/page-text.txt", Buffer.from(pageText(html)));
    const $ = cheerio.load(html);
    title = $("title").first().text().replace(/\s+/g, " ").trim().slice(0, 200);
    hasPasswordForm = $('input[type="password"]').length > 0;
    const text = pageText(html);
    const terms = [...(domain.terms || []), domain.name.split(".")[0]];
    brandTermFound = terms.some((t) => termRegex(t).test(text));
  }
  const hops = capture.exchanges.map((e) => ({
    url: e.url,
    ip: e.ip,
    status: e.status,
    startedAt: e.startedAt,
    truncated: e.truncated || false,
    responseBytes: e.response.length,
  }));
  add(
    "records/capture.json",
    json({
      startedAt: capture.startedAt,
      finalUrl: capture.finalUrl,
      error: capture.error,
      userAgent: USER_AGENT,
      hops,
    })
  );
  add("records/dns.json", json(dns));
  add("records/rdap.json", json(rdap));
  add(
    "records/certificates.json",
    json({
      seenDuringCapture: capture.exchanges
        .filter((e) => e.tls)
        .map((e) => ({ url: e.url, ...e.tls })),
      certificateTransparency: sighting.cert || null,
      lookup: `https://crt.sh/?q=${encodeURIComponent(pkg.lookalike)}`,
    })
  );
  add(
    "records/sighting.json",
    json({
      protectedDomain: domain.name,
      caseNumber: domain.target ? caseLabel(domain.target) : null,
      lookalike: sighting.lookalike,
      firstSeenAt: sighting.firstSeenAt,
      lastSeenAt: sighting.lastSeenAt,
      severity: sighting.severity,
      state: sighting.state,
      similarity: sighting.similarity ?? null,
      punycode: sighting.punycode,
      containsBrand: sighting.substring,
      dns: sighting.dns,
      rdap: sighting.rdap,
      certificate: sighting.cert,
      page: sighting.http ? { ...sighting.http, headers: undefined } : null,
      infrastructure: sighting.infra,
      events: events.map((e) => ({
        at: e.at,
        kind: e.kind,
        severity: e.severity,
        payload: e.payload,
      })),
    })
  );

  const leaf = ownTls?.chain?.[0];
  const facts = {
    lookalike: pkg.lookalike,
    unicode:
      domainToUnicode(pkg.lookalike) !== pkg.lookalike ? domainToUnicode(pkg.lookalike) : null,
    protectedDomain: domain.name,
    caseLabel: domain.target ? caseLabel(domain.target) : domain.name,
    requestedBy: pkg.requestedBy,
    capturedAt: capture.startedAt,
    hops,
    captureError: capture.error,
    finalUrl: final ? final.url : null,
    finalStatus: final ? final.status : null,
    title,
    hasPasswordForm,
    brandTermFound,
    dns: dns.records,
    rdap: rdapFacts(rdap),
    tls: leaf
      ? {
          subject: dn(leaf.subject),
          issuer: dn(leaf.issuer),
          validFrom: leaf.validFrom ? new Date(leaf.validFrom) : null,
          validTo: leaf.validTo ? new Date(leaf.validTo) : null,
          authorized: ownTls.authorized,
          authorizationError: ownTls.authorizationError,
        }
      : null,
    firstSeenAt: sighting.firstSeenAt,
    severity: sighting.severity,
    tsaUrls: [],
    files: [],
  };
  return { files, facts };
}

/**
 * Create the package row; the caller runs buildPackage() after the response is sent.
 * @param {{ user: any, domain: any, sighting: any, now?: Date }} p
 */
async function startPackage({ user, domain, sighting, now = new Date() }) {
  await EvidencePackage.init(); // the one-building-per-sighting index must exist before inserts
  const entries = custody.append([], {
    at: now,
    actor: user.email,
    action: "package.requested",
    detail: `lookalike ${sighting.lookalike} of ${domain.name}`,
  });
  return EvidencePackage.create({
    userId: user._id,
    domainId: domain._id,
    sightingId: sighting._id,
    lookalike: sighting.lookalike,
    folder: `evidence-${String(sighting.lookalike).replace(/[^a-z0-9.-]/gi, "_")}-${stamp(now)}`,
    requestedBy: user.email,
    requestedAt: now,
    custody: entries,
  });
}

/** Collect, write, hash, timestamp and seal. Never throws; failures mark the package failed. */
async function buildPackage(pkgId, deps = defaultDeps()) {
  const pkg = await EvidencePackage.findById(pkgId).lean();
  if (!pkg || pkg.status !== "building") return null;
  let log = /** @type {any[]} */ (pkg.custody);
  const note = (action, detail, actor = "system") => {
    log = custody.append(log, { at: deps.now(), actor, action, detail });
  };
  try {
    const [domain, sighting] = await Promise.all([
      Domain.findById(pkg.domainId).lean(),
      Sighting.findById(pkg.sightingId).lean(),
    ]);
    if (!domain || !sighting) throw new Error("sighting_gone");
    note("capture.started", `${pkg.lookalike} https then http, user agent ${USER_AGENT}`);
    const [capture, dns, rdap, events] = await Promise.all([
      deps.capture(pkg.lookalike),
      deps.dns(pkg.lookalike),
      deps.rdap(pkg.lookalike),
      Event.find({ sightingId: sighting._id }).sort({ at: 1 }).limit(500).lean(),
    ]);
    note(
      "capture.finished",
      capture.exchanges.length
        ? `${capture.exchanges.length} exchange(s), final ${capture.finalUrl || "none"}${capture.error ? `, stopped: ${capture.error}` : ""}`
        : `no answer: ${capture.error}`
    );
    const { files, facts } = assemble({ pkg, domain, sighting, events, capture, dns, rdap });
    facts.tsaUrls = deps.tsaUrls;
    facts.files = [
      "summary.en.txt",
      "summary.fr.txt",
      ...files.map((f) => f.name),
      "records/custody-at-capture.txt",
    ];
    const all = [
      { name: "summary.en.txt", data: Buffer.from(renderSummary(facts, "en"), "utf8") },
      { name: "summary.fr.txt", data: Buffer.from(renderSummary(facts, "fr"), "utf8") },
      ...files,
    ];
    const stored = all.map((f) => ({
      ...f,
      sha256: sha256(f.data),
      size: f.data.length,
      manifest: true,
    }));
    for (const f of stored)
      note("artifact.recorded", `${f.name} sha256=${f.sha256} bytes=${f.size}`);
    // The log up to here goes inside the manifest, so the timestamp anchors the capture's
    // custody too; the live log only adds the seal, the tokens and the downloads after it.
    const snapshot = Buffer.from(custody.render(log), "utf8");
    stored.push({
      name: "records/custody-at-capture.txt",
      data: snapshot,
      sha256: sha256(snapshot),
      size: snapshot.length,
      manifest: true,
    });
    note(
      "artifact.recorded",
      `records/custody-at-capture.txt sha256=${sha256(snapshot)} bytes=${snapshot.length} (lines 1-${log.length})`
    );

    const manifest = Buffer.from(
      [...stored]
        .sort((a, b) => (a.name < b.name ? -1 : 1))
        .map((f) => `${f.sha256}  ${f.name}\n`)
        .join(""),
      "utf8"
    );
    const manifestSha256 = sha256(manifest);
    stored.push({
      name: "manifest-sha256.txt",
      data: manifest,
      sha256: manifestSha256,
      size: manifest.length,
      manifest: false,
    });
    note(
      "manifest.sealed",
      `manifest-sha256.txt sha256=${manifestSha256} files=${stored.length - 1}`
    );

    const timestamps = [];
    if (!deps.tsaUrls.length) note("timestamp.skipped", "no timestamp authority configured");
    const usedNames = new Set();
    for (const [i, url] of deps.tsaUrls.entries()) {
      const ts = /** @type {any} */ (await deps.timestamp(manifest, url));
      let host = new URL(url).hostname;
      if (usedNames.has(host)) host = `${host}-${i + 1}`; // two URLs on one host
      usedNames.add(host);
      timestamps.push({
        url,
        ok: Boolean(ts.ok),
        error: ts.error,
        genTime: ts.genTime,
        serial: ts.serial,
        policy: ts.policy,
        signerSubject: ts.signer?.subject,
        chainsToPublicRoot: ts.chainsToPublicRoot,
        anchor: ts.anchor || null,
        problems: ts.problems || [],
      });
      if (!ts.ok || !ts.reply) {
        note("timestamp.failed", `${url} ${ts.error || "no reply"}`);
        continue;
      }
      const token = toBuffer(ts.reply);
      const certs = Buffer.from(ts.certsPem || "", "utf8");
      stored.push({
        name: `timestamps/${host}.tsr`,
        data: token,
        sha256: sha256(token),
        size: token.length,
        manifest: false,
      });
      stored.push({
        name: `timestamps/${host}-certs.pem`,
        data: certs,
        sha256: sha256(certs),
        size: certs.length,
        manifest: false,
      });
      note(
        "timestamp.obtained",
        `${url} time=${new Date(ts.genTime).toISOString()} serial=${ts.serial} anchor=${ts.anchor || "none"} reply sha256=${sha256(token)}`
      );
    }
    const sealedAt = deps.now();
    note(
      "package.sealed",
      `manifest sha256=${manifestSha256}; timestamps ${timestamps.filter((t) => t.ok).length} of ${deps.tsaUrls.length}`
    );
    // Only a build still marked building may seal: one expired as stale stays failed.
    const sealed = await EvidencePackage.updateOne(
      { _id: pkg._id, status: "building" },
      {
        $set: {
          status: "ready",
          sealedAt,
          manifestSha256,
          files: stored,
          timestamps,
          custody: log,
          facts: {
            finalUrl: facts.finalUrl,
            finalStatus: facts.finalStatus,
            title: facts.title,
            captureError: facts.captureError,
            hasPasswordForm: facts.hasPasswordForm,
          },
        },
      }
    );
    if (!sealed.modifiedCount)
      logger.warn({ pkg: String(pkg._id) }, "evidence build finished after it was expired");
  } catch (err) {
    logger.warn({ err: { message: err.message }, pkg: String(pkg._id) }, "evidence build failed");
    note("package.failed", err.message);
    await EvidencePackage.updateOne(
      { _id: pkg._id, status: "building" },
      { $set: { status: "failed", error: err.message, custody: log } }
    );
  }
  return EvidencePackage.findById(pkg._id).lean();
}

/**
 * Log a download in the custody chain and return the zip that includes that line. The zip is
 * built before the line is written, so a failure leaves no line for a download that never was.
 * @returns {Promise<{ pkg: any, zip: Buffer } | null>} null if the package is not ready
 */
async function recordDownload(pkgId, actor, now = new Date()) {
  for (let attempt = 0; attempt < 5; attempt++) {
    const pkg = await EvidencePackage.findOne({ _id: pkgId, status: "ready" }).lean();
    if (!pkg) return null;
    const entries = custody.append(pkg.custody, {
      at: now,
      actor,
      action: "package.downloaded",
      detail: `${pkg.folder}.zip`,
    });
    const next = { ...pkg, custody: entries };
    const body = packageZip(next);
    const res = await EvidencePackage.updateOne(
      { _id: pkg._id, custody: { $size: pkg.custody.length } },
      { $push: { custody: entries[entries.length - 1] } }
    );
    if (res.modifiedCount === 1) return { pkg: next, zip: body };
  }
  throw new Error("custody log busy");
}

/** The zip: stored files under the package folder, plus the custody log as it stands. */
function packageZip(pkg) {
  const sealed = pkg.sealedAt ? new Date(pkg.sealedAt) : new Date(pkg.requestedAt);
  const last = pkg.custody[pkg.custody.length - 1];
  return zip([
    ...pkg.files.map((f) => ({
      name: `${pkg.folder}/${f.name}`,
      data: toBuffer(f.data),
      mtime: sealed,
    })),
    {
      name: `${pkg.folder}/custody-log.txt`,
      data: Buffer.from(custody.render(pkg.custody), "utf8"),
      mtime: last ? new Date(last.at) : sealed,
    },
  ]);
}

module.exports = {
  pinnedAnchors,
  decodeBody,
  startPackage,
  buildPackage,
  recordDownload,
  packageZip,
  defaultDeps,
  rdapFacts,
};
