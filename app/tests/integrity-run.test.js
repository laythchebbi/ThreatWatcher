require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { fetchCertificates } = require("../src/services/watch/certs");
const { createBucket, createCache } = require("../src/services/watch/providers");
const { runIntegrity } = require("../src/services/watch/integrity");
const { runCycle } = require("../src/services/watch/cycle");
const ownFixture = require("./fixtures/rdap-own-acme-corp.json");

const NOW = new Date("2026-11-29T00:00:00Z");
const DAY = 24 * 3600_000;
const err = (code) => Object.assign(new Error(code), { code });
const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

test("Cert Spotter rows keep the issuer's CAA identifiers", async () => {
  const urls = [];
  const out = await fetchCertificates("acme-corp.com", {
    fetchImpl: async (u) => {
      urls.push(String(u));
      if (/certspotter/.test(String(u)) && !/after=/.test(String(u)))
        return json([
          {
            id: "7",
            tbs_sha256: "t7",
            dns_names: ["login.acme-corp.com"],
            not_before: "2026-11-28T00:00:00Z",
            issuer: { friendly_name: "DigiCert", caa_domains: ["digicert.com", "symantec.com"] },
          },
        ]);
      return json([]);
    },
    apiKey: "k",
    cursor: null,
    cache: createCache({ ttlMs: 1000 }),
    buckets: {
      certspotter: createBucket({ perMinute: 1000 }),
      crtsh: createBucket({ perMinute: 1000 }),
    },
  });
  assert.match(urls[0], /expand=issuer\.caa_domains/);
  assert.deepEqual(out.certs[0].caaDomains, ["digicert.com", "symantec.com"]);
});

/** A world where acme-corp.com is mostly fine, with one problem of each kind. */
function world({ ns = ["ns1.acme-dns.net", "ns2.acme-dns.net"], rdap = ownFixture } = {}) {
  const table = {
    "NS acme-corp.com": ns,
    "A ns1.acme-dns.net": ["198.51.100.1"],
    "A ns2.acme-dns.net": ["198.51.100.2"],
    "TXT acme-corp.com": [["v=spf1 include:spf.old-mailer.example -all"]],
    "MX acme-corp.com": [{ exchange: "mx.mailhost.example", priority: 10 }],
    "CAA acme-corp.com": [{ critical: 0, issue: "letsencrypt.org" }],
  };
  const look = (type) => async (name) => {
    const v = table[`${type} ${name}`];
    if (v === undefined) throw err(type === "CAA" ? "ENODATA" : "ENOTFOUND");
    return v;
  };
  const resolver = {
    resolve4: look("A"),
    resolveNs: look("NS"),
    resolveMx: look("MX"),
    resolveTxt: look("TXT"),
    resolveCname: look("CNAME"),
    resolveCaa: look("CAA"),
  };
  const resolverFor = (ip) => ({
    resolveSoa: async () => {
      if (ip === "198.51.100.2") throw err("EREFUSED");
      return { nsname: "ns1.acme-dns.net" };
    },
  });
  const urls = [];
  const fetchImpl = async (u) => {
    const url = String(u);
    urls.push(url);
    if (/rdap\.org\/domain\/acme-corp\.com$/.test(url)) return json(rdap);
    if (/rdap\.org\/domain\/(old-mailer\.example|retired-brand\.com)$/.test(url))
      return json({}, 404);
    if (/rdap\.org\/domain\//.test(url)) return json({ ...ownFixture, ldhName: "OTHER" });
    if (/crt\.sh/.test(url))
      return json([
        {
          id: 1,
          name_value: "shop.acme-corp.com",
          not_before: "2026-11-27T00:00:00",
          issuer_name: "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA",
        },
      ]);
    return json({}, 404);
  };
  return { resolver, resolverFor, fetchImpl, urls, table };
}

async function seed(t, over = {}) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "i@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    retiredDomains: [{ name: "retired-brand.com", addedAt: NOW }],
    ...over,
  });
  return { ...models, user, domain };
}

test("first run: state findings fire as baseline, retired entries get their first state", async (t) => {
  const { Domain, domain } = await seed(t);
  const w = world();
  const out = await runIntegrity(domain, {
    resolver: w.resolver,
    resolverFor: w.resolverFor,
    fetchImpl: w.fetchImpl,
    now: NOW,
    cache: createCache({ ttlMs: 1000 }),
  });
  const kinds = out.events.map((e) => e.kind).sort();
  assert.deepEqual(kinds, [
    "own_cert_unauthorized",
    "own_chain_registrable",
    "own_expiring",
    "own_lame_delegation",
  ]);
  assert.ok(out.events.every((e) => e.payload.baseline));
  const s = out.snapshot;
  assert.equal(s.rdap.registrar, "GoDaddy.com, LLC");
  assert.deepEqual(s.ns, ["ns1.acme-dns.net", "ns2.acme-dns.net"]);
  assert.deepEqual(s.lame, [{ host: "ns2.acme-dns.net", reason: "EREFUSED" }]);
  assert.equal(s.chain.find((c) => c.base === "old-mailer.example").state, "free");
  assert.equal(s.chain.find((c) => c.base === "mailhost.example").state, "registered");
  assert.ok(!s.chain.some((c) => c.base === "acme-corp.com"), "own zone is not a chain base");
  assert.deepEqual(s.caa.issue, ["letsencrypt.org"]);
  assert.equal(s.alertedCerts.length, 1);
  assert.ok(s.findings.length >= 3);
  const retired = (await Domain.findById(domain._id)).retiredDomains[0];
  assert.equal(retired.state, "free");
  assert.ok(retired.checkedAt);
});

test("second run: hijack-style changes fire, repeats are silent", async (t) => {
  const { Domain, domain } = await seed(t);
  const w = world();
  const cache = createCache({ ttlMs: 1 });
  const first = await runIntegrity(domain, { ...w, now: NOW, cache });
  await Domain.updateOne({ _id: domain._id }, { $set: { integrity: first.snapshot } });

  const later = new Date(NOW.getTime() + DAY + 1000);
  const hijacked = world({
    ns: ["ns1.attacker.example", "ns2.attacker.example"],
    rdap: {
      ...ownFixture,
      entities: [{ handle: "9", roles: ["registrar"] }],
      status: ["ok"],
      secureDNS: { delegationSigned: false },
    },
  });
  // Someone registered the retired domain.
  hijacked.fetchImpl = ((inner) => async (u) =>
    /retired-brand\.com$/.test(String(u))
      ? json({
          ...ownFixture,
          events: [{ eventAction: "registration", eventDate: "2026-11-29T12:00:00Z" }],
          entities: [
            { roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Cheap Names"]]] },
          ],
        })
      : inner(u))(hijacked.fetchImpl);
  const second = await runIntegrity(await Domain.findById(domain._id), {
    ...hijacked,
    now: later,
    cache,
  });
  const kinds = second.events.map((e) => e.kind).sort();
  // The attacker's name servers have no address in this world, so they are lame too.
  assert.deepEqual(kinds, [
    "own_dnssec_off",
    "own_lame_delegation",
    "own_ns_changed",
    "own_registrar_changed",
    "own_transfer_unlocked",
    "retired_reregistered",
  ]);
  assert.ok(second.events.every((e) => !e.payload.baseline));
  const re = second.events.find((e) => e.kind === "retired_reregistered");
  assert.equal(re.payload.subject, "retired-brand.com");
  assert.equal((await Domain.findById(domain._id)).retiredDomains[0].registrar, "Cheap Names");
});

test("nothing new on a quiet repeat; RDAP and chain lookups are cached", async (t) => {
  const { Domain, domain } = await seed(t);
  const w = world();
  const cache = createCache({ ttlMs: 1 });
  const first = await runIntegrity(domain, { ...w, now: NOW, cache });
  await Domain.updateOne({ _id: domain._id }, { $set: { integrity: first.snapshot } });
  const before = w.urls.filter((u) => /rdap\.org/.test(u)).length;
  const again = await runIntegrity(await Domain.findById(domain._id), {
    ...w,
    now: new Date(NOW.getTime() + 6 * 3600_000),
    cache,
  });
  assert.deepEqual(again.events, []);
  assert.equal(w.urls.filter((u) => /rdap\.org/.test(u)).length, before, "no RDAP inside the TTLs");
});

test("without resolverFor and with a stub resolver, the lame check never touches the network", async (t) => {
  const { domain } = await seed(t);
  const w = world();
  const out = await runIntegrity(domain, {
    resolver: w.resolver,
    fetchImpl: w.fetchImpl,
    now: NOW,
    cache: createCache({ ttlMs: 1 }),
  });
  assert.ok(!out.events.some((e) => e.kind === "own_lame_delegation"));
});

test("runCycle stores the snapshot and inserts the integrity events", async (t) => {
  const { Domain, Event, domain } = await seed(t);
  const w = world();
  await runCycle(domain, {
    worker: { permute: async () => [] },
    resolver: w.resolver,
    resolverFor: w.resolverFor,
    fetchImpl: w.fetchImpl,
    connect: () => {
      throw new Error("no tls in tests");
    },
    lists: { parkingNs: new Set(), cdnCidrs: [] },
    now: NOW,
    random: () => Buffer.alloc(32, 1),
    cache: createCache({ ttlMs: 1000 }),
  });
  const d = await Domain.findById(domain._id);
  assert.ok(d.integrity.checkedAt);
  assert.equal(d.integrity.rdap.registrar, "GoDaddy.com, LLC");
  const kinds = (await Event.find({ domainId: domain._id })).map((e) => e.kind);
  assert.ok(kinds.includes("own_chain_registrable"), kinds.join(","));
  assert.ok(kinds.includes("own_expiring"), kinds.join(","));
  const ev = await Event.findOne({ domainId: domain._id, kind: "own_expiring" });
  assert.equal(ev.sightingId, undefined);
});

test("a throwing integrity step leaves the rest of the cycle running", async (t) => {
  const { Domain, domain } = await seed(t);
  const w = world();
  const broken = {
    ...w.resolver,
    resolveCaa: undefined,
    resolveNs: () => {
      throw new Error("x");
    },
  };
  await runCycle(domain, {
    worker: { permute: async () => [] },
    resolver: broken,
    fetchImpl: w.fetchImpl,
    connect: () => {
      throw new Error("no tls in tests");
    },
    lists: { parkingNs: new Set(), cdnCidrs: [] },
    now: NOW,
    random: () => Buffer.alloc(32, 1),
    cache: createCache({ ttlMs: 1000 }),
  });
  const d = await Domain.findById(domain._id);
  assert.ok(d.lastWatchedAt, "cycle finished");
  assert.ok(d.posture.checkedAt, "posture still ran");
});
