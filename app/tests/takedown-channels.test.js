require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const channels = require("../src/services/takedown/channels");
const text = require("../src/services/takedown/report-text");

const ctx = {
  user: { email: "p@example.com", name: "Pat Doe", company: "Acme Corp" },
  settings: null,
};
const kase = {
  lookalike: "acme-c0rp.com",
  protectedDomain: "acme-corp.com",
  url: "http://acme-c0rp.com/",
  evidence: {
    registrar: "Example Registrar, Inc.",
    registeredAt: new Date("2026-10-30T00:00:00Z"),
    a: ["203.0.113.7"],
    ns: ["ns1.example-dns.net"],
    mx: [],
    pageStatus: 200,
    pageTitle: "Acme Corp sign in",
    hasPasswordForm: true,
    firstSeenAt: new Date("2026-10-31T12:00:00Z"),
  },
  reports: [],
};

/** A stub transport that records the request and answers with `reply`. */
function stub(status, reply) {
  const seen = [];
  const fn = async (url, init) => {
    seen.push({ url: String(url), init, body: init.body ? JSON.parse(init.body) : null });
    return new Response(JSON.stringify(reply), {
      status,
      headers: { "content-type": "application/json" },
    });
  };
  fn.seen = seen;
  return fn;
}

test("every channel prepares a subject and text naming the lookalike and the evidence", () => {
  for (const ch of channels.all()) {
    const p = ch.prepare(kase, ctx);
    assert.match(p.subject, /acme-c0rp\.com/, ch.id);
    assert.match(p.body, /acme-c0rp\.com/, ch.id);
    assert.match(p.body, /203\.0\.113\.7/, ch.id);
    assert.match(p.body, /Pat Doe, Acme Corp <p@example\.com>/, ch.id);
    assert.ok(p.formUrl || p.to, `${ch.id} says where to send it`);
  }
});

test("report text skips facts we do not hold and says why it is phishing", () => {
  const lines = text.evidenceLines({ ...kase, evidence: { a: [], ns: [], mx: [] } });
  assert.deepEqual(lines, [
    "Lookalike domain: acme-c0rp.com",
    "URL: http://acme-c0rp.com/",
    "Imitates: acme-corp.com",
  ]);
  assert.match(text.summary(kase), /login page that asks for a password/);
  const reporter = text.reporter({ user: ctx.user, settings: { reporterEmail: "soc@acme.test" } });
  assert.equal(reporter.email, "soc@acme.test");
});

test("only Netcraft and a configured Cloudflare submit through an API", () => {
  assert.equal(channels.get("netcraft").canSubmit(null), true);
  assert.equal(channels.get("cloudflare").canSubmit(null), false);
  assert.equal(
    channels
      .get("cloudflare")
      .canSubmit({ cloudflare: { accountId: "a".repeat(32), apiToken: "t" } }),
    true
  );
  for (const id of ["netbeacon", "apwg", "icann"])
    assert.equal(channels.get(id).canSubmit({}), false);
  assert.equal(channels.get("apwg").prepare(kase, ctx).to, "reportphishing@apwg.org");
});

test("Netcraft: POST /report/urls with email, reason and the URL; returns the uuid", async () => {
  const fetchImpl = stub(200, { message: "Successfully reported", uuid: "abc123" });
  const out = await channels
    .get("netcraft")
    .submit(kase, { body: "the text" }, { ...ctx, fetchImpl });
  assert.equal(out.externalId, "abc123");
  const [req] = fetchImpl.seen;
  assert.equal(req.url, "https://report.netcraft.com/api/v3/report/urls");
  assert.equal(req.init.method, "POST");
  assert.equal(req.body.email, "p@example.com");
  assert.equal(req.body.reason, "the text");
  assert.equal(req.body.urls[0].url, "http://acme-c0rp.com/");
  assert.equal(req.init.headers.authorization, undefined);
});

test("Netcraft: a duplicate within the hour keeps the earlier uuid; other errors throw", async () => {
  const dup = stub(400, { error: "Bad Request", uuid: "earlier", details: [] });
  const out = await channels
    .get("netcraft")
    .submit(kase, { body: "x" }, { ...ctx, fetchImpl: dup });
  assert.equal(out.externalId, "earlier");
  assert.match(out.note, /duplicate/);
  const limited = stub(429, {});
  await assert.rejects(
    channels.get("netcraft").submit(kase, { body: "x" }, { ...ctx, fetchImpl: limited }),
    /HTTP 429/
  );
});

test("Netcraft status: resolved → removed, in progress → acknowledged, else a note", async () => {
  const ch = channels.get("netcraft");
  const r = { externalId: "abc123" };
  const ask = (state) =>
    ch.checkStatus(kase, r, {
      fetchImpl: stub(200, { urls: [{ url_state: "malicious", url_takedown_state: state }] }),
    });
  assert.equal((await ask("resolved")).status, "removed");
  assert.equal((await ask("in progress")).status, "acknowledged");
  const quiet = await ask("not started");
  assert.equal(quiet.status, undefined);
  assert.match(quiet.note, /malicious; takedown not started/);
});

test("Cloudflare: abuse_phishing with the documented fields and a Bearer token", async () => {
  const fetchImpl = stub(200, {
    abuse_rand: "r-77",
    request: { act: "abuse_phishing" },
    result: "success",
  });
  const settings = {
    cloudflare: { accountId: "0123456789abcdef0123456789abcdef", apiToken: "tok" },
  };
  const out = await channels
    .get("cloudflare")
    .submit(kase, { body: "x".repeat(6000) }, { ...ctx, settings, fetchImpl });
  assert.equal(out.externalId, "r-77");
  const [req] = fetchImpl.seen;
  assert.equal(
    req.url,
    "https://api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/abuse-reports/abuse_phishing"
  );
  assert.equal(req.init.headers.authorization, "Bearer tok");
  const b = req.body;
  assert.equal(b.act, "abuse_phishing");
  assert.equal(b.email, "p@example.com");
  assert.equal(b.email2, b.email);
  assert.equal(b.name, "Pat Doe");
  assert.equal(typeof b.urls, "string");
  assert.equal(b.urls, "http://acme-c0rp.com/");
  assert.equal(b.justification.length, 5000);
  assert.equal(b.host_notification, "send");
  assert.equal(b.owner_notification, "send-anon");
});

test("Cloudflare: an error envelope becomes a readable error", async () => {
  const settings = { cloudflare: { accountId: "0".repeat(32), apiToken: "tok" } };
  const fetchImpl = stub(401, {
    success: false,
    errors: [{ code: 10000, message: "Authentication error" }],
  });
  await assert.rejects(
    channels
      .get("cloudflare")
      .submit(kase, { body: "x".repeat(30) }, { ...ctx, settings, fetchImpl }),
    /HTTP 401: Authentication error/
  );
});

test("ICANN complaint names the registrar, the report date and the RAA duty", () => {
  const sentAt = new Date("2026-11-02T09:30:00Z");
  const c = {
    ...kase,
    reports: [{ channel: "netbeacon", sentAt, status: "refused", note: "not our problem" }],
  };
  const p = channels.get("icann").prepare(c, ctx);
  assert.match(p.body, /Registrar: Example Registrar, Inc\./);
  assert.match(p.body, /2026-11-02 09:30 UTC/);
  assert.match(p.body, /declined to act: "not our problem"/);
  assert.match(p.body, /3\.18\.2/);
  assert.equal(p.formUrl, "https://icann-nsp.my.site.com/compliance/s/abuse-domain");
});

test("ladderChoices keeps the ladder order and lists the rest, never ICANN", () => {
  const ids = channels.ladderChoices(["netbeacon", "netcraft"]).map((c) => c.id);
  assert.deepEqual(ids, ["netbeacon", "netcraft", "cloudflare", "apwg"]);
});
