require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { withDb } = require("./helpers/db");
const { unzip } = require("./helpers/unzip");
const EvidencePackage = require("../src/models/evidencePackage");
const evidence = require("../src/services/evidence/package");
const custody = require("../src/services/evidence/custody");
const { schema } = require("../src/config");

const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
const T0 = new Date("2026-11-29T17:00:00.000Z");
const clock = () => {
  let t = T0.getTime();
  return () => new Date((t += 1000));
};

const rdapBody = JSON.parse(
  fs.readFileSync(path.join(__dirname, "fixtures/rdap-acme-c0rp.json"), "utf8")
);
rdapBody.entities[0].entities = [
  {
    roles: ["abuse"],
    vcardArray: [
      "vcard",
      [
        ["fn", {}, "text", "Abuse"],
        ["email", {}, "text", "abuse@namecheap.com"],
      ],
    ],
  },
];

const html =
  '<html><head><title>Acme Corp sign in</title><script>steal()</script></head><body><h1>Acme Corp</h1><form action="/p"><input type="password"></form></body></html>';
function fakeCapture() {
  const body = Buffer.from(html);
  return {
    startedAt: T0,
    finalUrl: "https://acme-c0rp.com/login",
    error: null,
    exchanges: [
      {
        url: "http://acme-c0rp.com/",
        ip: "203.0.113.7",
        startedAt: T0,
        request: Buffer.from("GET / HTTP/1.1\r\nHost: acme-c0rp.com\r\n\r\n"),
        response: Buffer.from(
          "HTTP/1.1 301 Moved\r\nLocation: https://acme-c0rp.com/login\r\n\r\n"
        ),
        body: Buffer.alloc(0),
        status: 301,
        tls: null,
      },
      {
        url: "https://acme-c0rp.com/login",
        ip: "203.0.113.7",
        startedAt: T0,
        request: Buffer.from("GET /login HTTP/1.1\r\nHost: acme-c0rp.com\r\n\r\n"),
        response: Buffer.concat([
          Buffer.from(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n`),
          body,
        ]),
        body,
        status: 200,
        tls: {
          protocol: "TLSv1.3",
          cipher: "TLS_AES_128_GCM_SHA256",
          authorized: true,
          authorizationError: null,
          peerSha256: "AA:BB",
          chain: [
            {
              subject: { CN: "acme-c0rp.com" },
              issuer: { O: "Let's Encrypt", CN: "R11" },
              validFrom: "Nov 20 00:00:00 2026 GMT",
              validTo: "Feb 18 00:00:00 2027 GMT",
              fingerprint256: "AA:BB",
              pem: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            },
          ],
        },
      },
    ],
  };
}

const okTsa = async () => ({
  ok: true,
  reply: Buffer.from("token-bytes"),
  genTime: new Date("2026-11-29T17:00:09Z"),
  serial: "3f",
  policy: "1.2.3",
  signer: { subject: "CN=Test TSA" },
  chainsToPublicRoot: false,
  certsPem: "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n",
  problems: [],
});

function deps(over = {}) {
  return {
    capture: async () => fakeCapture(),
    dns: async (name) => ({
      name,
      queriedAt: T0.toISOString(),
      resolvers: ["192.0.2.53"],
      records: {
        A: ["203.0.113.7"],
        MX: [{ exchange: "mx.acme-c0rp.com", priority: 10 }],
        NS: ["ns1.x.net"],
      },
      errors: { AAAA: "ENODATA" },
    }),
    rdap: async () => ({
      requestUrl: "https://rdap.org/domain/acme-c0rp.com",
      finalUrl: "https://rdap.verisign.com/com/v1/domain/acme-c0rp.com",
      status: 200,
      body: rdapBody,
      error: null,
    }),
    tsaUrls: ["https://tsa.test/tsr"],
    timestamp: okTsa,
    now: clock(),
    ...over,
  };
}

async function setup(t) {
  const models = await withDb(t);
  const user = await models.User.create({
    email: "p@example.com",
    passwordHash: "x",
    emailVerifiedAt: new Date(),
  });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    target: 3,
    terms: ["acme corp"],
  });
  const sighting = await models.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-c0rp.com",
    severity: "high",
    firstSeenAt: new Date("2026-11-20T08:00:00Z"),
    cert: { issuer: "Let's Encrypt R11", notBefore: new Date("2026-11-20T00:00:00Z") },
    http: { status: 200, title: "Acme Corp sign in", headers: { "set-cookie": ["x=1"] } },
  });
  await models.Event.create({
    userId: user._id,
    domainId: domain._id,
    sightingId: sighting._id,
    kind: "page_mimics_login",
    severity: "high",
    at: new Date("2026-11-21T00:00:00Z"),
  });
  return { ...models, user, domain, sighting };
}

const files = (pkg) =>
  new Map(pkg.files.map((f) => [f.name, Buffer.from(f.data.buffer ?? f.data)]));

test("a build stores every artifact, a manifest over them and a timestamp over the manifest", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  assert.equal(started.status, "building");
  assert.equal(started.folder, "evidence-acme-c0rp.com-20261129T170000Z");
  const pkg = await evidence.buildPackage(started._id, deps());
  assert.equal(pkg.status, "ready");
  const f = files(pkg);
  assert.deepEqual(
    [...f.keys()],
    [
      "summary.en.txt",
      "summary.fr.txt",
      "capture/page.warc",
      "capture/page-view.html",
      "capture/page-text.txt",
      "records/capture.json",
      "records/dns.json",
      "records/rdap.json",
      "records/certificates.json",
      "records/sighting.json",
      "records/custody-at-capture.txt",
      "manifest-sha256.txt",
      "timestamps/tsa.test.tsr",
      "timestamps/tsa.test-certs.pem",
    ]
  );
  // the manifest covers every evidence file and nothing else, in sha256sum format
  const manifest = f.get("manifest-sha256.txt").toString();
  const lines = manifest.trim().split("\n");
  assert.equal(lines.length, 11);
  for (const line of lines) {
    const [, hash, name] = line.match(/^([0-9a-f]{64}) {2}(.+)$/);
    assert.equal(sha(f.get(name)), hash, name);
  }
  assert.equal(pkg.manifestSha256, sha(f.get("manifest-sha256.txt")));
  assert.equal(pkg.timestamps[0].ok, true);
  assert.deepEqual(f.get("timestamps/tsa.test.tsr"), Buffer.from("token-bytes"));

  // custody: in order, chained, sealed with the manifest hash
  const actions = pkg.custody.map((e) => e.action);
  assert.deepEqual(actions.slice(0, 3), [
    "package.requested",
    "capture.started",
    "capture.finished",
  ]);
  assert.equal(actions.filter((a) => a === "artifact.recorded").length, 11);
  // the custody up to the recording of the files sits inside the manifest
  const snapshot = f.get("records/custody-at-capture.txt").toString();
  assert.equal(custody.verify(snapshot).ok, true);
  assert.equal(custody.verify(snapshot).lines, 13);
  assert.ok(custody.render(pkg.custody).startsWith(snapshot));
  assert.deepEqual(actions.slice(-3), ["manifest.sealed", "timestamp.obtained", "package.sealed"]);
  assert.equal(pkg.custody[0].actor, "p@example.com");
  assert.match(pkg.custody.at(-1).detail, new RegExp(pkg.manifestSha256));
  assert.equal(custody.verify(custody.render(pkg.custody)).ok, true);

  // what the records say
  const sightingJson = JSON.parse(f.get("records/sighting.json").toString());
  assert.equal(sightingJson.caseNumber, "TARGET 03");
  assert.equal(sightingJson.events[0].kind, "page_mimics_login");
  assert.equal(sightingJson.page.headers, undefined);
  assert.doesNotMatch(f.get("capture/page-view.html").toString(), /<script/i);
  assert.match(f.get("capture/page.warc").toString("latin1"), /^WARC\/1\.1\r\nWARC-Type: warcinfo/);
  const certs = JSON.parse(f.get("records/certificates.json").toString());
  assert.equal(certs.seenDuringCapture[0].protocol, "TLSv1.3");
  assert.equal(certs.certificateTransparency.issuer, "Let's Encrypt R11");
  assert.equal(pkg.facts.hasPasswordForm, true);
});

test("summaries state the facts in English and French, without dashes", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  const f = files(await evidence.buildPackage(started._id, deps()));
  const en = f.get("summary.en.txt").toString();
  const fr = f.get("summary.fr.txt").toString();
  for (const want of [
    "EVIDENCE PACKAGE: acme-c0rp.com",
    "Case TARGET 03, protected domain acme-corp.com",
    "Captured 2026-11-29 17:00:00 UTC by Threat Watcher at the request of p@example.com.",
    "IPv4 addresses (A): 203.0.113.7",
    "Mail servers (MX): mx.acme-c0rp.com (10)",
    "IPv6 addresses (AAAA): none",
    "Registrar: NameCheap, Inc., registered 2026-10-21",
    "Registrar abuse contact: abuse@namecheap.com",
    'Web page: https://acme-c0rp.com/login answered HTTP 200, title "Acme Corp sign in".',
    "  1. http://acme-c0rp.com/ from 203.0.113.7: HTTP 301",
    "The page contains a password field: yes.",
    "The page names the protected brand: yes.",
    "The chain validates against the public root store Threat Watcher uses (revocation not checked).",
    "rates it high",
    "capture/page.warc: the HTTP exchanges as received",
    "records/custody-at-capture.txt: the custody log as it stood when the files were recorded",
    "No screenshot is included.",
    "https://tsa.test/tsr",
    "It is not legal advice.",
  ])
    assert.ok(en.includes(want), `EN missing: ${want}`);
  for (const want of [
    "DOSSIER DE PREUVE\u00a0: acme-c0rp.com",
    "Dossier TARGET 03, domaine protégé acme-corp.com",
    "Registraire\u00a0: NameCheap, Inc., enregistré le 2026-10-21",
    "Serveurs de courriel (MX)\u00a0: mx.acme-c0rp.com (10)",
    "Adresses IPv4 (A)\u00a0: 203.0.113.7",
    "La page contient un champ de mot de passe\u00a0: oui.",
    "la gravité élevée",
    "Aucune capture d'écran n'est incluse.",
    "Il ne constitue pas un avis juridique.",
  ])
    assert.ok(fr.includes(want), `FR missing: ${want}`);
  for (const text of [en, fr]) {
    assert.doesNotMatch(text, /[\u2013\u2014]/);
    assert.doesNotMatch(text, /\[object Object\]|undefined|null|NaN/);
  }
  // French puts a no-break space before every colon that follows a label
  const bare = fr
    .replace(/https?:|`[^`]*`/g, "")
    .split("\n")
    .filter((l) => /[^\u00a0]:(\s|$)/.test(l));
  assert.deepEqual(bare, []);
});

test("the summary describes the lookalike's certificate, not a redirect target's", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const cap = fakeCapture();
  cap.exchanges[1].url = "https://www.real-bank.example/";
  cap.finalUrl = cap.exchanges[1].url;
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  const pkg = await evidence.buildPackage(started._id, deps({ capture: async () => cap }));
  const en = files(pkg).get("summary.en.txt").toString();
  assert.doesNotMatch(en, /^TLS certificate:/m);
  const certs = JSON.parse(files(pkg).get("records/certificates.json").toString());
  assert.equal(certs.seenDuringCapture[0].url, "https://www.real-bank.example/"); // still recorded
});

test("a capture that stopped mid-chain lists the hops it made", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const cap = fakeCapture();
  cap.exchanges = [cap.exchanges[0]];
  cap.finalUrl = null;
  cap.error = "private_target";
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  const pkg = await evidence.buildPackage(started._id, deps({ capture: async () => cap }));
  const en = files(pkg).get("summary.en.txt").toString();
  assert.match(en, /The capture stopped before a final page: private_target\./);
  assert.match(en, /1\. http:\/\/acme-c0rp\.com\/ from 203\.0\.113\.7: HTTP 301/);
  assert.doesNotMatch(en, /no answer/);
});

test("bodies are decoded with their declared charset", () => {
  const cp1251 = Buffer.from([0xcf, 0xf0, 0xe8, 0xe2, 0xe5, 0xf2]); // "Привет"
  assert.equal(evidence.decodeBody(cp1251, "text/html; charset=windows-1251"), "Привет");
  const meta = Buffer.concat([Buffer.from('<meta charset="windows-1251">'), cp1251]);
  assert.match(evidence.decodeBody(meta, "text/html"), /Привет$/);
  assert.equal(evidence.decodeBody(Buffer.from("é"), null), "é");
  assert.equal(evidence.decodeBody(Buffer.from("x"), "text/html; charset=bogus-9"), "x");
});

test("two TSA URLs on one host get distinct files", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  const pkg = await evidence.buildPackage(
    started._id,
    deps({ tsaUrls: ["https://tsa.test/a", "https://tsa.test/b"] })
  );
  const names = pkg.files.map((f) => f.name).filter((n) => n.startsWith("timestamps/"));
  assert.deepEqual(names, [
    "timestamps/tsa.test.tsr",
    "timestamps/tsa.test-certs.pem",
    "timestamps/tsa.test-2.tsr",
    "timestamps/tsa.test-2-certs.pem",
  ]);
  const { zip } = await evidence.recordDownload(pkg._id, "p@example.com");
  assert.ok(zip.length > 0);
});

test("a build expired as stale stays failed when it finishes late", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  const pkg = await evidence.buildPackage(
    started._id,
    deps({
      capture: async () => {
        await EvidencePackage.updateOne(
          { _id: started._id },
          { status: "failed", error: "interrupted" }
        );
        return fakeCapture();
      },
    })
  );
  assert.equal(pkg.status, "failed");
  assert.equal(pkg.error, "interrupted");
});

test("a TSA failure still seals the package and says so in the log", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  const pkg = await evidence.buildPackage(
    started._id,
    deps({ timestamp: async () => ({ ok: false, error: "http_503" }) })
  );
  assert.equal(pkg.status, "ready");
  assert.equal(pkg.timestamps[0].ok, false);
  assert.ok(!pkg.files.some((f) => f.name.startsWith("timestamps/")));
  assert.ok(pkg.custody.some((e) => e.action === "timestamp.failed" && /http_503/.test(e.detail)));
});

test("no TSA configured is recorded, and the summary says the folder is empty", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  const pkg = await evidence.buildPackage(started._id, deps({ tsaUrls: [] }));
  assert.ok(pkg.custody.some((e) => e.action === "timestamp.skipped"));
  assert.match(
    files(pkg).get("summary.en.txt").toString(),
    /no timestamp authority was configured/
  );
});

test("a site that does not answer still gives a package of the records", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  const pkg = await evidence.buildPackage(
    started._id,
    deps({
      capture: async () => ({
        startedAt: T0,
        finalUrl: null,
        error: "ECONNREFUSED",
        exchanges: [],
      }),
    })
  );
  assert.equal(pkg.status, "ready");
  const f = files(pkg);
  assert.ok(!f.has("capture/page.warc"));
  assert.match(f.get("summary.en.txt").toString(), /Web page: no answer \(ECONNREFUSED\)/);
});

test("a collector that throws marks the package failed", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  const pkg = await evidence.buildPackage(
    started._id,
    deps({
      dns: async () => {
        throw new Error("resolver down");
      },
    })
  );
  assert.equal(pkg.status, "failed");
  assert.equal(pkg.error, "resolver down");
  assert.equal(pkg.custody.at(-1).action, "package.failed");
});

test("downloads are logged before the zip is made, and concurrent ones keep the chain", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  const built = await evidence.buildPackage(started._id, deps());
  const [{ pkg: a }, { pkg: b }] = await Promise.all([
    evidence.recordDownload(built._id, "p@example.com", new Date("2026-11-30T09:00:00Z")),
    evidence.recordDownload(built._id, "p@example.com", new Date("2026-11-30T09:00:01Z")),
  ]);
  assert.ok(a && b);
  const stored = await EvidencePackage.findById(built._id).lean();
  assert.equal(stored.custody.length, built.custody.length + 2);
  assert.equal(custody.verify(custody.render(stored.custody)).ok, true);

  const z = unzip(evidence.packageZip(stored));
  const folder = built.folder;
  const log = z.get(`${folder}/custody-log.txt`).data.toString();
  assert.equal((log.match(/package\.downloaded/g) || []).length, 2);
  assert.equal(custody.verify(log).ok, true);
  for (const f of built.files)
    assert.deepEqual(z.get(`${folder}/${f.name}`).data, Buffer.from(f.data.buffer ?? f.data));
  // the zip passes its own manifest check
  const manifest = z.get(`${folder}/manifest-sha256.txt`).data.toString().trim().split("\n");
  for (const line of manifest) {
    const [hash, name] = line.split("  ");
    assert.equal(sha(z.get(`${folder}/${name}`).data), hash);
  }
});

test("a package that is not ready cannot be downloaded", async (t) => {
  const { user, domain, sighting } = await setup(t);
  const started = await evidence.startPackage({ user, domain, sighting, now: T0 });
  assert.equal(await evidence.recordDownload(started._id, "p@example.com"), null);
});

test("EVIDENCE_TSA_URLS parses a comma list, defaults to FreeTSA and rejects junk", () => {
  const base = {
    MONGODB_URI: "mongodb://x/y",
    BASE_URL: "http://localhost:1",
    SESSION_PASSWORD: "x".repeat(32),
  };
  assert.deepEqual(schema.parse(base).EVIDENCE_TSA_URLS, ["https://freetsa.org/tsr"]);
  assert.deepEqual(
    schema.parse({
      ...base,
      EVIDENCE_TSA_URLS: "https://freetsa.org/tsr, http://timestamp.digicert.com",
    }).EVIDENCE_TSA_URLS,
    ["https://freetsa.org/tsr", "http://timestamp.digicert.com"]
  );
  assert.deepEqual(schema.parse({ ...base, EVIDENCE_TSA_URLS: "" }).EVIDENCE_TSA_URLS, []);
  assert.equal(schema.safeParse({ ...base, EVIDENCE_TSA_URLS: "not a url" }).success, false);
});

test("rdapFacts reads registrar, date and abuse address", () => {
  const facts = evidence.rdapFacts({ body: rdapBody, finalUrl: "u" });
  assert.deepEqual(facts, {
    registrar: "NameCheap, Inc.",
    registeredAt: "2026-10-21T14:05:00Z",
    abuseEmail: "abuse@namecheap.com",
    source: "u",
  });
  assert.deepEqual(evidence.rdapFacts({ error: "http_404" }), { error: "http_404" });
});
