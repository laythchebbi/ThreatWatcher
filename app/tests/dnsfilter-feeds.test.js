require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const feeds = require("../src/services/dnsfilter/feeds");

const NOW = new Date("2026-11-29T12:00:00Z");
const t = (iso) => new Date(iso);

const ENTRIES = [
  {
    _id: "e2",
    host: "b-login.com",
    state: "active",
    activatedAt: t("2026-11-28T10:00:00Z"),
    expiresAt: t("2026-12-28T10:00:00Z"),
  },
  {
    _id: "e1",
    host: "a-login.com",
    state: "active",
    activatedAt: t("2026-11-29T09:00:00Z"),
    expiresAt: t("2026-12-29T09:00:00Z"),
  },
  // expired a minute ago, not yet cleaned: must not be listed, and its expiry moves the serial
  {
    _id: "e3",
    host: "old-login.com",
    state: "active",
    activatedAt: t("2026-10-30T11:00:00Z"),
    expiresAt: t("2026-11-29T11:59:00Z"),
  },
  // still in its warning period
  {
    _id: "e4",
    host: "pending-login.com",
    state: "pending",
    activatesAt: t("2026-11-30T00:00:00Z"),
    expiresAt: t("2026-12-30T00:00:00Z"),
  },
  // removed earlier
  {
    _id: "e5",
    host: "gone-login.com",
    state: "removed",
    activatedAt: t("2026-11-01T00:00:00Z"),
    endedAt: t("2026-11-20T00:00:00Z"),
    expiresAt: t("2026-12-01T00:00:00Z"),
  },
];

test("listed() keeps only active, unexpired entries, sorted by host", () => {
  assert.deepEqual(
    feeds.listed(ENTRIES, NOW).map((e) => e.host),
    ["a-login.com", "b-login.com"]
  );
});

test("the RPZ serial is the second of the last change to the listed set", () => {
  // latest change: e3 expired at 11:59, after e1 activated at 09:00
  assert.equal(feeds.rpzSerial(ENTRIES, NOW), Date.parse("2026-11-29T11:59:00Z") / 1000);
  assert.equal(feeds.rpzSerial([], NOW), 1);
  // the pending entry does not count
  assert.equal(
    feeds.rpzSerial([ENTRIES[3]], NOW),
    1,
    "nothing was ever listed, so the serial stays at 1"
  );
});

test("the RPZ zone has an SOA, an NS and two NXDOMAIN records per host", () => {
  const zone = feeds.rpzZone(ENTRIES, NOW);
  const lines = zone.split("\n").filter((l) => l && !l.startsWith(";"));
  const serial = feeds.rpzSerial(ENTRIES, NOW);
  assert.deepEqual(lines, [
    "$TTL 300",
    `@ IN SOA localhost. hostmaster.localhost. ( ${serial} 300 60 604800 300 )`,
    "@ IN NS localhost.",
    "a-login.com CNAME .",
    "*.a-login.com CNAME .",
    "b-login.com CNAME .",
    "*.b-login.com CNAME .",
  ]);
  assert.ok(zone.endsWith("\n"));
  assert.match(zone, /; a-login\.com until 2026-12-29T09:00:00Z/);
  assert.doesNotMatch(zone, /pending-login|old-login|gone-login/);
});

test("a host that fails the syntax check never reaches the zone", () => {
  const zone = feeds.rpzZone(
    [
      {
        host: "evil.com\n@ IN NS x.",
        state: "active",
        activatedAt: NOW,
        expiresAt: t("2027-01-01"),
      },
    ],
    NOW
  );
  assert.doesNotMatch(zone, /evil/);
});

test("the Windows feed carries account, times, protected names and entries", () => {
  const feed = feeds.windowsFeed({
    account: "u1",
    entries: ENTRIES,
    protectedDomains: ["acme.com", "northwind.example"],
    now: NOW,
  });
  assert.deepEqual(feed, {
    v: 1,
    account: "u1",
    generatedAt: "2026-11-29T12:00:00.000Z",
    notAfter: "2026-12-02T12:00:00.000Z",
    protected: ["acme.com", "northwind.example"],
    entries: [
      { id: "e1", host: "a-login.com", expiresAt: "2026-12-29T09:00:00.000Z" },
      { id: "e2", host: "b-login.com", expiresAt: "2026-12-28T10:00:00.000Z" },
    ],
  });
});

test("an origin, when asked for, becomes the first directive; a bad one is ignored", () => {
  const zone = feeds.rpzZone(ENTRIES, NOW, { origin: "TW.rpz." });
  const lines = zone.split("\n").filter((l) => l && !l.startsWith(";"));
  assert.equal(lines[0], "$ORIGIN tw.rpz.");
  const bad = feeds.rpzZone(ENTRIES, NOW, { origin: "x.\n@ NS evil." });
  assert.doesNotMatch(bad, /\$ORIGIN|evil/);
});
