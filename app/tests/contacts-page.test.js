require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { withDb } = require("./helpers/db");
const { fetchPage } = require("../src/services/watch/http");
const { runCycle } = require("../src/services/watch/cycle");
const { createCache } = require("../src/services/watch/providers");

const scam = fs.readFileSync(path.join(__dirname, "fixtures/page-support-scam.html"), "utf8");
const EXPECTED = [
  { kind: "iban", value: "FR1420041010050500013M02606" },
  { kind: "phone", value: "+18005550199" },
  { kind: "whatsapp", value: "+447700900123" },
  { kind: "telegram", value: "@acmehelpdesk" },
];

const resolver = {
  resolve4: async (n) =>
    n === "acme-corp-help.com" ? ["1.1.1.1"] : Promise.reject(new Error("ENOTFOUND")),
  resolve6: async () => [],
  resolveMx: async () => [],
  resolveNs: async () => [],
  resolveTxt: async () => Promise.reject(new Error("ENODATA")),
};
const fetchImpl = async (url) =>
  /^https?:\/\/acme-corp-help\.com\//.test(String(url))
    ? new Response(scam, { status: 200, headers: { "content-type": "text/html" } })
    : new Response("nope", { status: 404 });

test("fetchPage returns the contacts on a scam page, not hidden or scripted ones", async () => {
  const facts = await fetchPage("acme-corp-help.com", { fetchImpl, resolver });
  assert.equal(facts.status, 200);
  assert.deepEqual(facts.contacts, EXPECTED);
});

test("a page with no contacts has an empty list", async () => {
  const facts = await fetchPage("acme-corp-help.com", {
    resolver,
    fetchImpl: async () =>
      new Response("<html><body><p>Hello</p></body></html>", {
        status: 200,
        headers: { "content-type": "text/html" },
      }),
  });
  assert.deepEqual(facts.contacts, []);
});

test("the watch cycle stores the contacts on the sighting", async (t) => {
  const { User, Domain, Sighting } = await withDb(t);
  const user = await User.create({ email: "c@example.com", passwordHash: "x" });
  const domain = await Domain.create({ userId: user._id, name: "acme-corp.com" });
  await runCycle(domain, {
    worker: { permute: async () => ["acme-corp-help.com"] },
    resolver,
    fetchImpl,
    apiKey: "k",
    connect: () => {
      throw new Error("no tls in tests");
    },
    lists: { parkingNs: new Set(), cdnCidrs: [] },
    now: new Date("2026-11-29T00:00:00Z"),
    random: () => Buffer.alloc(32, 1),
    cache: createCache({ ttlMs: 6 * 3600_000 }),
  });
  const s = await Sighting.findOne({
    domainId: domain._id,
    lookalike: "acme-corp-help.com",
  }).lean();
  assert.ok(s, "sighting stored");
  assert.deepEqual(
    s.http.contacts.map(({ kind, value }) => ({ kind, value })),
    EXPECTED
  );
});
