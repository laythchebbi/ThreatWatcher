const crypto = require("node:crypto");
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

/** Default collectors and TSA client; tests replace them. */
function defaultDeps() {
  return {
    capture: (name) => capturePage(name),
    dns: (name) => snapshotDns(name),
    rdap: (name) => fetchRdapRaw(name),
    tsaUrls: env.EVIDENCE_TSA_URLS,
    timestamp: (data, url) => requestTimestamp(data, { url }),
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

/** The new files, in package order, plus the facts the summaries and the list page show. */
function assemble({ pkg, domain, sighting, events, capture, dns, rdap }) {
  const files = [];
  const add = (name, data) => files.push({ name, data });
  const last = capture.exchanges[capture.exchanges.length - 1];
  const final = capture.finalUrl ? last : null;
  const lastTls = [...capture.exchanges].reverse().find((e) => e.tls)?.tls || null;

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
    const html = final.body.toString("utf8");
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
    truncated: Boolean(e.truncated),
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
      seenDuringCapture: lastTls,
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

  const leaf = lastTls?.chain?.[0];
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
          authorized: lastTls.authorized,
          authorizationError: lastTls.authorizationError,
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
    folder: `evidence-${sighting.lookalike}-${stamp(now)}`,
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
    facts.files = ["summary.en.txt", "summary.fr.txt", ...files.map((f) => f.name)];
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
    for (const url of deps.tsaUrls) {
      const ts = /** @type {any} */ (await deps.timestamp(manifest, url));
      const host = new URL(url).hostname;
      timestamps.push({
        url,
        ok: Boolean(ts.ok),
        error: ts.error,
        genTime: ts.genTime,
        serial: ts.serial,
        policy: ts.policy,
        signerSubject: ts.signer?.subject,
        chainsToPublicRoot: ts.chainsToPublicRoot,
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
        `${url} time=${new Date(ts.genTime).toISOString()} serial=${ts.serial} reply sha256=${sha256(token)}`
      );
    }
    const sealedAt = deps.now();
    note(
      "package.sealed",
      `manifest sha256=${manifestSha256}; timestamps ${timestamps.filter((t) => t.ok).length} of ${deps.tsaUrls.length}`
    );
    await EvidencePackage.updateOne(
      { _id: pkg._id },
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
  } catch (err) {
    logger.warn({ err: { message: err.message }, pkg: String(pkg._id) }, "evidence build failed");
    note("package.failed", err.message);
    await EvidencePackage.updateOne(
      { _id: pkg._id },
      { $set: { status: "failed", error: err.message, custody: log } }
    );
  }
  return EvidencePackage.findById(pkg._id).lean();
}

/**
 * Append a download to the custody log, atomically against concurrent downloads.
 * @returns {Promise<any|null>} the package with the new entry, or null if not ready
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
    const next = entries[entries.length - 1];
    const res = await EvidencePackage.updateOne(
      { _id: pkg._id, custody: { $size: pkg.custody.length } },
      { $push: { custody: next } }
    );
    if (res.modifiedCount === 1) return { ...pkg, custody: entries };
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

module.exports = { startPackage, buildPackage, recordDownload, packageZip, defaultDeps, rdapFacts };
