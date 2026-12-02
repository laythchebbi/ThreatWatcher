require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  integrityEvents,
  retiredOutcome,
  integrityFindings,
} = require("../src/services/watch/integrity/diff");

const NOW = new Date("2026-11-29T00:00:00Z");
const DAY = 24 * 3600_000;
const rdap = (over = {}) => ({
  registrar: "GoDaddy.com, LLC",
  registeredAt: new Date("2009-03-02T00:00:00Z"),
  expiresAt: new Date(NOW.getTime() + 200 * DAY),
  statuses: ["client transfer prohibited"],
  ns: ["ns1.acme-dns.net", "ns2.acme-dns.net"],
  dnssec: true,
  ...over,
});
const prevState = (over = {}) => ({
  checkedAt: new Date(NOW.getTime() - DAY),
  rdap: rdap(),
  ns: ["ns1.acme-dns.net", "ns2.acme-dns.net"],
  lame: [],
  chain: [],
  expiryStage: null,
  ...over,
});
const run = (input) =>
  integrityEvents({
    prev: prevState(),
    rdap: rdap(),
    ns: ["ns1.acme-dns.net", "ns2.acme-dns.net"],
    lame: [],
    chain: [],
    certs: [],
    expiryDays: 30,
    now: NOW,
    ...input,
  });
const kinds = (out) => out.events.map((e) => e.kind).sort();

test("nothing changed, nothing fires", () => {
  assert.deepEqual(run({}).events, []);
});

test("registrar, name servers, transfer lock and DNSSEC changes", () => {
  const out = run({
    rdap: rdap({ registrar: "Evil Registrar Ltd", statuses: ["ok"], dnssec: false }),
    ns: ["ns1.attacker.example", "ns2.acme-dns.net"],
  });
  assert.deepEqual(kinds(out), [
    "own_dnssec_off",
    "own_ns_changed",
    "own_registrar_changed",
    "own_transfer_unlocked",
  ]);
  const ns = out.events.find((e) => e.kind === "own_ns_changed");
  assert.deepEqual(ns.payload.added, ["ns1.attacker.example"]);
  assert.deepEqual(ns.payload.removed, ["ns1.acme-dns.net"]);
  assert.equal(ns.severity, "high");
  const reg = out.events.find((e) => e.kind === "own_registrar_changed");
  assert.equal(reg.payload.subject, "Evil Registrar Ltd");
  assert.equal(reg.payload.from, "GoDaddy.com, LLC");
  assert.equal(reg.payload.detail, "was GoDaddy.com, LLC");
});

test("server transfer prohibited also counts as locked; case of registrar is ignored", () => {
  const out = run({
    prev: prevState({ rdap: rdap({ statuses: ["server transfer prohibited"] }) }),
    rdap: rdap({ registrar: "GODADDY.COM, LLC", statuses: ["client transfer prohibited"] }),
  });
  assert.deepEqual(out.events, []);
});

test("failed lookups (null) keep the previous value and raise nothing", () => {
  const out = run({ rdap: null, ns: null, lame: null });
  assert.deepEqual(out.events, []);
  assert.equal(out.expiryStage, null);
});

test("first run: no change kinds, state kinds tagged baseline", () => {
  const out = run({
    prev: null,
    rdap: rdap({
      statuses: ["redemption period"],
      expiresAt: new Date(NOW.getTime() + 5 * DAY),
    }),
    lame: [{ host: "ns2.acme-dns.net", reason: "EREFUSED" }],
    chain: [
      {
        base: "oldmailer.example",
        state: "free",
        hosts: [{ host: "spf.oldmailer.example", via: "spf" }],
      },
    ],
    certs: [
      {
        key: "k",
        names: ["login.acme-corp.com"],
        issuer: "C=US, O=DigiCert Inc",
        notBefore: new Date("2026-11-28T00:00:00Z"),
        allowed: ["letsencrypt.org"],
      },
    ],
  });
  assert.deepEqual(kinds(out), [
    "own_cert_unauthorized",
    "own_chain_registrable",
    "own_expiring",
    "own_lame_delegation",
    "own_pending_delete",
  ]);
  assert.ok(out.events.every((e) => e.payload.baseline === true));
  const chain = out.events.find((e) => e.kind === "own_chain_registrable");
  assert.equal(chain.severity, "critical");
  assert.equal(chain.payload.subject, "oldmailer.example");
  assert.equal(chain.payload.detail, "in SPF via spf.oldmailer.example; anyone can register it");
  const exp = out.events.find((e) => e.kind === "own_expiring");
  assert.equal(exp.severity, "high");
  assert.equal(exp.payload.daysLeft, 5);
  assert.equal(out.expiryStage, "high");
});

test("expiry fires once per stage, worsens, and resets after a renewal", () => {
  const at = (days) => rdap({ expiresAt: new Date(NOW.getTime() + days * DAY) });
  const a = run({ rdap: at(25) });
  assert.deepEqual(kinds(a), ["own_expiring"]);
  assert.equal(a.events[0].severity, "medium");
  assert.equal(a.expiryStage, "medium");
  const same = run({ prev: prevState({ rdap: at(25), expiryStage: "medium" }), rdap: at(24) });
  assert.deepEqual(same.events, []);
  const worse = run({ prev: prevState({ rdap: at(25), expiryStage: "medium" }), rdap: at(6) });
  assert.equal(worse.events[0].severity, "high");
  const last = run({ prev: prevState({ rdap: at(6), expiryStage: "high" }), rdap: at(0.5) });
  assert.equal(last.events[0].severity, "critical");
  const renewed = run({ prev: prevState({ rdap: at(6), expiryStage: "high" }), rdap: at(365) });
  assert.deepEqual(renewed.events, []);
  assert.equal(renewed.expiryStage, null);
  const window = run({ rdap: at(50), expiryDays: 60 });
  assert.deepEqual(kinds(window), ["own_expiring"]);
});

test("only newly lame servers and newly free bases fire", () => {
  const out = run({
    prev: prevState({
      lame: [{ host: "ns2.acme-dns.net", reason: "ETIMEOUT" }],
      chain: [{ base: "old.example", state: "free" }],
    }),
    lame: [
      { host: "ns2.acme-dns.net", reason: "ETIMEOUT" },
      { host: "ns3.acme-dns.net", reason: "no_address" },
    ],
    chain: [
      { base: "old.example", state: "free", hosts: [{ host: "old.example", via: "mx" }] },
      { base: "new.example", state: "free", hosts: [{ host: "x.new.example", via: "cname" }] },
      { base: "fine.example", state: "registered", hosts: [{ host: "fine.example", via: "mx" }] },
    ],
  });
  assert.deepEqual(kinds(out), ["own_chain_registrable", "own_lame_delegation"]);
  assert.deepEqual(out.events.find((e) => e.kind === "own_lame_delegation").payload.hosts, [
    "ns3.acme-dns.net",
  ]);
  assert.equal(
    out.events.find((e) => e.kind === "own_chain_registrable").payload.subject,
    "new.example"
  );
});

test("retired: free → registered fires, first check and unknown do not", () => {
  const entry = { name: "old-brand.com", state: "free", checkedAt: new Date(NOW - DAY) };
  const reg = {
    state: "registered",
    registrar: "Some Registrar",
    registeredAt: new Date("2026-11-28T00:00:00Z"),
  };
  const fired = retiredOutcome(entry, reg, NOW);
  assert.equal(fired.event.kind, "retired_reregistered");
  assert.equal(fired.event.severity, "high");
  assert.equal(fired.event.payload.subject, "old-brand.com");
  assert.equal(fired.event.payload.detail, "registered 2026-11-28 at Some Registrar");
  assert.equal(fired.patch.state, "registered");
  const first = retiredOutcome({ name: "old-brand.com" }, reg, NOW);
  assert.equal(first.event, null);
  assert.equal(first.patch.state, "registered");
  const unknown = retiredOutcome(entry, { state: "unknown" }, NOW);
  assert.equal(unknown.event, null);
  assert.equal(unknown.patch.state, undefined, "unknown keeps the last known state");
  assert.ok(unknown.patch.checkedAt);
  const dropped = retiredOutcome(
    { ...entry, state: "registered", registeredAt: new Date("2020-01-01T00:00:00Z") },
    reg,
    NOW
  );
  assert.equal(
    dropped.event.kind,
    "retired_reregistered",
    "a newer registration date is a new owner"
  );
  const same = retiredOutcome(
    { ...entry, state: "registered", registeredAt: reg.registeredAt },
    reg,
    NOW
  );
  assert.equal(same.event, null);
});

test("findings list what the panel should say", () => {
  const f = integrityFindings(
    {
      rdap: rdap({
        statuses: ["ok"],
        dnssec: false,
        expiresAt: new Date(NOW.getTime() + 10 * DAY),
      }),
      lame: [{ host: "ns2.acme-dns.net", reason: "EREFUSED" }],
      chain: [{ base: "old.example", state: "free", hosts: [{ host: "old.example", via: "mx" }] }],
      caa: { at: null, issue: [], issuewild: [] },
    },
    NOW
  );
  assert.ok(f.some((s) => /expires in 10 days/.test(s)));
  assert.ok(f.some((s) => /transfer lock/i.test(s)));
  assert.ok(f.some((s) => /DNSSEC/.test(s)));
  assert.ok(f.some((s) => /ns2\.acme-dns\.net/.test(s)));
  assert.ok(f.some((s) => /old\.example/.test(s)));
  assert.ok(f.some((s) => /CAA/.test(s)));
});
