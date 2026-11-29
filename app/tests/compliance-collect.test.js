require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { collect, parsePeriod } = require("../src/services/compliance/collect");
const { buildRows } = require("../src/services/compliance/rows");
const { BANNED } = require("../src/services/compliance/frameworks");

const IN = new Date("2026-11-10T09:00:00Z");
const BEFORE = new Date("2026-08-01T09:00:00Z");
const PERIOD = { from: new Date("2026-09-01T00:00:00Z"), to: new Date("2026-12-01T00:00:00Z") };

async function seed(m) {
  const a = await m.User.create({ email: "a@example.com", passwordHash: "x" });
  const b = await m.User.create({ email: "b@example.com", passwordHash: "x" });
  const own = await m.Domain.create({
    userId: a._id,
    name: "acme.com",
    posture: {
      checkedAt: IN,
      spf: { present: true, policy: "-all" },
      dmarc: { present: true, policy: "reject" },
      dkim: { selectorsFound: ["selector1", "s2"] },
      grade: "A",
    },
  });
  // Supplier domains come from the f08 branch; the base schema has no `kind`, so go raw.
  const { insertedId: supplierId } = await m.Domain.collection.insertOne({
    userId: a._id,
    name: "supplier.com",
    kind: "supplier",
  });
  const other = await m.Domain.create({ userId: b._id, name: "bee.com" });

  const look = await m.Sighting.create({
    userId: a._id,
    domainId: own._id,
    lookalike: "acme-login.com",
    firstSeenAt: IN,
    lastSeenAt: IN,
    severity: "critical",
    state: "open",
    dns: { resolves: true, mx: ["mx.acme-login.com"] },
    cert: { firstIssuedAt: IN },
    http: { hasPasswordForm: true, similarity: 0.91 },
  });
  await m.Sighting.create({
    userId: a._id,
    domainId: own._id,
    lookalike: "old-acme.com",
    firstSeenAt: BEFORE,
  });
  await m.Sighting.create({ userId: b._id, domainId: other._id, lookalike: "bee-pay.com" });
  const supLook = await m.Sighting.create({
    userId: a._id,
    domainId: supplierId,
    lookalike: "supp1ier.com",
    firstSeenAt: IN,
    severity: "high",
  });

  const ev = (domainId, extra) => m.Event.create({ userId: a._id, domainId, at: IN, ...extra });
  await ev(own._id, {
    sightingId: look._id,
    kind: "page_mimics_login",
    severity: "critical",
    payload: { lookalike: "acme-login.com" },
  });
  await ev(own._id, {
    sightingId: look._id,
    kind: "gone",
    severity: "high",
    payload: { lookalike: "acme-login.com" },
  });
  await ev(own._id, { kind: "posture_weak", severity: "low", payload: { grade: "D" } });
  await ev(supplierId, {
    sightingId: supLook._id,
    kind: "mx_live",
    severity: "high",
    payload: { lookalike: "supp1ier.com" },
  });
  await m.Event.create({
    userId: a._id,
    domainId: own._id,
    at: BEFORE,
    kind: "dns_live",
    severity: "high",
    payload: { lookalike: "old-acme.com" },
  });
  await m.Event.create({
    userId: b._id,
    domainId: other._id,
    at: IN,
    kind: "dns_live",
    severity: "critical",
    payload: { lookalike: "bee-pay.com" },
  });

  const mention = await m.Mention.create({
    userId: a._id,
    domainId: own._id,
    source: "hibp",
    sourceRef: "hibp:ExampleBreach",
    excerpt: "jane.doe@acme.com:hunter2 SECRET-EXCERPT",
    excerptHash: "h1",
    matchedTerms: ["acme.com"],
    severity: "high",
    firstSeenAt: IN,
  });
  await ev(own._id, {
    mentionId: mention._id,
    kind: "leak_mention",
    severity: "high",
    payload: {
      source: "hibp",
      sourceRef: "hibp:ExampleBreach",
      matchedTerms: ["acme.com"],
      excerpt: "jane.doe@acme.com:hunter2 SECRET-EXCERPT",
    },
  });
  await m.Mention.create({
    userId: a._id,
    domainId: supplierId,
    source: "darkweb",
    sourceRef: "http://example.onion/p/1",
    excerptHash: "h2",
    firstSeenAt: IN,
  });
  await m.Mention.create({
    userId: b._id,
    domainId: other._id,
    source: "hibp",
    sourceRef: "hibp:B",
    excerptHash: "h3",
    firstSeenAt: IN,
  });
  return { a, b };
}

const csvText = (r) => [r.headers, ...r.rows].flat().map(String).join("\n");

test("parsePeriod: defaults to the last 90 days, end day inclusive, rejects nonsense", () => {
  const now = new Date("2026-11-29T15:00:00Z");
  const d = parsePeriod({}, now);
  assert.equal(d.from.toISOString(), "2026-08-31T00:00:00.000Z");
  assert.equal(d.to.toISOString(), "2026-11-30T00:00:00.000Z");
  assert.equal(d.fromLabel, "2026-08-31");
  assert.equal(d.toLabel, "2026-11-29");
  const given = parsePeriod({ from: "2026-09-01", to: "2026-09-30" }, now);
  assert.equal(given.to.toISOString(), "2026-10-01T00:00:00.000Z");
  assert.equal(parsePeriod({ from: "2026-10-01", to: "2026-09-01" }, now), null);
  assert.equal(parsePeriod({ from: "yesterday" }, now), null);
  assert.equal(parsePeriod({ from: "2026-02-30" }, now), null);
  assert.equal(parsePeriod({ from: "2020-01-01", to: "2026-11-29" }, now), null, "over 3 years");
});

test("collect takes only the user's own rows inside the period, and never the excerpt", async (t) => {
  const m = await withDb(t);
  const { a } = await seed(m);
  const data = await collect(m, a._id, PERIOD);
  assert.deepEqual(data.sightings.map((s) => s.lookalike).sort(), [
    "acme-login.com",
    "supp1ier.com",
  ]);
  assert.equal(data.events.length, 5, "5 events of A in the period");
  assert.ok(data.events.every((e) => String(e.userId) === String(a._id)));
  assert.equal(data.mentions.length, 2);
  assert.ok(
    data.mentions.every((x) => x.excerpt === undefined),
    "mention excerpt not loaded"
  );
  assert.ok(
    data.events.every((e) => !e.payload || e.payload.excerpt === undefined),
    "event excerpt"
  );
  assert.equal(data.domains.length, 2);
  assert.equal(data.truncated, false);
});

test("PCI rows: one per lookalike in the period and one email posture row", async (t) => {
  const m = await withDb(t);
  const { a } = await seed(m);
  const data = await collect(m, a._id, PERIOD);
  const r = buildRows("pci", data, "en");
  assert.equal(r.rows.length, 3);
  const types = r.rows.map((row) => row[r.headers.indexOf("Record type")]);
  assert.deepEqual(types.sort(), ["email posture", "lookalike detection", "lookalike detection"]);
  const posture = r.rows.find((row) => row.includes("email posture"));
  assert.ok(posture.includes("reject") && posture.includes("-all") && posture.includes("A"));
  assert.ok(r.rows.every((row) => row[1] === "Supports evidence for PCI DSS 5.4.1"));
  const fr = buildRows("pci", data, "fr");
  assert.ok(fr.headers.includes("Domaine protégé"));
  assert.ok(fr.rows.some((row) => row.includes("détection de sosie") && row.includes("critique")));
  assert.ok(fr.rows.every((row) => row[1] === "Appuie la preuve à l’égard de PCI DSS 5.4.1"));
});

test("ISO rows: every event in the period, with its source, analysis and outcome", async (t) => {
  const m = await withDb(t);
  const { a } = await seed(m);
  const r = buildRows("iso", await collect(m, a._id, PERIOD), "en");
  assert.equal(r.rows.length, 5);
  const login = r.rows.find((row) => row.includes("Login page copy is live"));
  assert.ok(
    login.includes("acme-login.com") && login.includes("Web page fetch") && login.includes("open")
  );
  const leak = r.rows.find((row) => row.includes("Mentioned in a leak"));
  assert.ok(leak.includes("Have I Been Pwned") && leak.includes("hibp:ExampleBreach"));
  assert.doesNotMatch(csvText(r), /SECRET-EXCERPT|hunter2/);
});

test("NIS2 rows: high and critical own-domain events except gone, with the deadlines", async (t) => {
  const m = await withDb(t);
  const { a } = await seed(m);
  const r = buildRows("nis2", await collect(m, a._id, PERIOD), "en");
  const kinds = r.rows.map((row) => row[r.headers.indexOf("What was detected")]).sort();
  assert.deepEqual(kinds, ["Login page copy is live", "Mentioned in a leak"]);
  const row = r.rows.find((x) => x.includes("Login page copy is live"));
  const at = (h) => row[r.headers.findIndex((x) => x.startsWith(h))];
  assert.equal(at("Detected").toISOString(), "2026-11-10T09:00:00.000Z");
  assert.equal(at("Early warning due").toISOString(), "2026-11-11T09:00:00.000Z");
  assert.equal(at("Notification due").toISOString(), "2026-11-13T09:00:00.000Z");
  assert.equal(at("Final report due").toISOString(), "2026-12-13T09:00:00.000Z");
  assert.equal(at("Significant incident"), "");
  assert.doesNotMatch(csvText(r), /supp1ier/, "supplier domain left out");
});

test("Law 25 rows: own-domain mentions with items 2 and 4 filled, the rest blank", async (t) => {
  const m = await withDb(t);
  const { a } = await seed(m);
  const data = await collect(m, a._id, PERIOD);
  for (const lang of ["en", "fr"]) {
    const r = buildRows("law25", data, lang);
    assert.equal(r.rows.length, 1, `${lang}: the supplier mention is left out`);
    const item = (n) => r.rows[0][r.headers.findIndex((h) => h.startsWith(`${n} `))];
    assert.match(item(2), /acme\.com/);
    assert.match(item(2), /Have I Been Pwned/);
    assert.equal(item(4).toISOString(), IN.toISOString());
    for (const n of [1, 3, 5, 6, 7, 8]) assert.equal(item(n), "", `${lang} item ${n} blank`);
    const keep = r.rows[0][r.headers.length - 1];
    assert.equal(keep.toISOString(), "2031-11-10T09:00:00.000Z");
    assert.doesNotMatch(csvText(r), /SECRET-EXCERPT|hunter2|jane\.doe/);
    assert.doesNotMatch(csvText(r), BANNED);
  }
});

test("headers and values never say compliant, in either language", async (t) => {
  const m = await withDb(t);
  const { a } = await seed(m);
  const data = await collect(m, a._id, PERIOD);
  for (const id of ["pci", "iso", "nis2", "law25"]) {
    for (const lang of ["en", "fr"]) {
      const r = buildRows(id, data, lang);
      assert.match(r.filename, new RegExp(`_${lang}\\.csv$`));
      for (const row of r.rows) assert.equal(row.length, r.headers.length, `${id}.${lang} width`);
      assert.doesNotMatch(csvText(r), BANNED, `${id}.${lang}`);
    }
  }
});
