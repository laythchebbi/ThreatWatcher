// PSA ticket builders. No network: each builder returns the request it would send, and the
// shapes below follow the vendors' docs as recorded in the MSP console spec §10.
require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const psa = require("../src/services/psa");
const { ticketText } = require("../src/services/psa/ticket");
const cw = require("../src/services/psa/connectwise");
const at = require("../src/services/psa/autotask");
const halo = require("../src/services/psa/halopsa");

const NOW = new Date("2026-11-29T10:00:00Z");
const INPUT = {
  client: { name: "Acme Dental", ref: "CW-42" },
  domain: "acmedental.com",
  sighting: {
    lookalike: "acmedenta1.com",
    severity: "high",
    firstSeenAt: new Date("2026-11-28T08:00:00Z"),
    dns: { resolves: true, mx: ["mx.acmedenta1.com"] },
    http: { hasPasswordForm: true },
  },
  link: "http://localhost:3000/domains/abc",
};

test("ticket text is plain, names the lookalike, and carries the link", () => {
  const t = ticketText(INPUT);
  assert.equal(t.summary, "Lookalike of acmedental.com: acmedenta1.com (high)");
  assert.match(t.details, /Client: Acme Dental \(CW-42\)/);
  assert.match(t.details, /Mail server \(MX\): yes/);
  assert.match(t.details, /Sign-in form on the page: yes/);
  assert.match(t.details, /http:\/\/localhost:3000\/domains\/abc/);
  assert.doesNotMatch(t.details, /<[a-z]/i, "no HTML");
});

test("ConnectWise: Basic auth of company+public:private, clientId header, service/tickets", () => {
  const cfg = cw.config.parse({
    host: "api-na.myconnectwise.net",
    codebase: "v4_6_release/",
    companyId: "northside",
    publicKey: "pub",
    privateKey: "priv",
    clientId: "3f1c2b4a-9d8e-4f7a-b6c5-1a2b3c4d5e6f",
    companyRecId: 250,
    boardId: 1,
  });
  const req = cw.buildTicket(INPUT, cfg);
  assert.equal(req.method, "POST");
  assert.equal(req.url, "https://api-na.myconnectwise.net/v4_6_release/apis/3.0/service/tickets");
  assert.equal(
    req.headers.Authorization,
    `Basic ${Buffer.from("northside+pub:priv").toString("base64")}`
  );
  assert.equal(req.headers.clientId, cfg.clientId);
  const body = JSON.parse(req.body);
  assert.equal(body.summary, "Lookalike of acmedental.com: acmedenta1.com (high)");
  assert.ok(body.summary.length <= 100);
  assert.deepEqual(body.company, { id: 250 });
  assert.deepEqual(body.board, { id: 1 });
  assert.equal(body.severity, "High");
  assert.match(body.initialDescription, /acmedenta1\.com/);
  assert.equal(body.priority, undefined, "only sent when configured");

  const long = cw.buildTicket(
    { ...INPUT, sighting: { ...INPUT.sighting, lookalike: `${"x".repeat(120)}.com` } },
    cfg
  );
  assert.equal(JSON.parse(long.body).summary.length, 100);

  const look = cw.buildCodebaseLookup(cfg);
  assert.equal(look.url, "https://api-na.myconnectwise.net/login/companyinfo/northside");
  assert.equal(cw.parseCodebase(200, { Codebase: "v2025_1/" }), "v2025_1/");
  assert.equal(cw.parseCodebase(200, { Codebase: "../evil" }), null);
  assert.deepEqual(cw.parseResult(201, { id: 9876 }), { ok: true, id: "9876" });
  const failed = cw.parseResult(400, {
    code: "InvalidObject",
    errors: [{ message: "Board required" }],
  });
  assert.equal(failed.ok, false);
  assert.match(failed.error, /Board required/);
  assert.equal(cw.parseResult(429, {}).retry, true);
  assert.equal(cw.parseResult(500, {}).retry, false, "a 5xx may already have made the ticket");
});

test("ConnectWise config refuses URLs, IPs and bad codebases", () => {
  const base = {
    codebase: "v4_6_release/",
    companyId: "c",
    publicKey: "p",
    privateKey: "q",
    clientId: "3f1c2b4a-9d8e-4f7a-b6c5-1a2b3c4d5e6f",
    companyRecId: 1,
  };
  for (const host of [
    "https://api-na.myconnectwise.net",
    "10.0.0.1",
    "localhost",
    "a.com:8443",
    "a.com/x",
  ]) {
    assert.equal(cw.config.safeParse({ ...base, host }).success, false, host);
  }
  assert.equal(
    cw.config.safeParse({ ...base, host: "api-eu.myconnectwise.net", codebase: "../" }).success,
    false
  );
});

test("Autotask: zone lookup, the three auth headers, required ticket fields and lengths", () => {
  const zone = at.buildZoneLookup("api@northside.example");
  assert.equal(
    zone.url,
    "https://webservices.autotask.net/atservicesrest/v1.0/zoneInformation?user=api%40northside.example"
  );
  assert.equal(zone.method, "GET");
  assert.equal(
    at.parseZone(200, {
      zoneName: "Zone 3",
      url: "https://webservices3.autotask.net/atservicesrest/",
    }),
    "https://webservices3.autotask.net/atservicesrest/"
  );
  assert.equal(at.parseZone(200, { url: "https://evil.example/atservicesrest/" }), null);

  const cfg = at.config.parse({
    baseUrl: "https://webservices3.autotask.net/atservicesrest/",
    username: "api@northside.example",
    integrationCode: "TRACKING",
    secret: "s3cret",
    companyId: 175,
    status: 1,
    priority: 2,
    queueId: 29683354,
  });
  const req = at.buildTicket(INPUT, cfg, NOW);
  assert.equal(req.url, "https://webservices3.autotask.net/atservicesrest/v1.0/Tickets");
  assert.equal(req.headers.ApiIntegrationCode, "TRACKING");
  assert.equal(req.headers.UserName, "api@northside.example");
  assert.equal(req.headers.Secret, "s3cret");
  assert.equal(req.headers["Content-Type"], "application/json");
  const body = JSON.parse(req.body);
  assert.equal(body.companyID, 175);
  assert.equal(body.status, 1);
  assert.equal(body.priority, 2);
  assert.equal(body.queueID, 29683354);
  assert.equal(body.dueDateTime, "2026-11-30T10:00:00.000Z", "24 h by default");
  assert.ok(body.title.length <= 255);

  const huge = at.buildTicket({ ...INPUT, client: { name: "y".repeat(9000), ref: "" } }, cfg, NOW);
  assert.ok(JSON.parse(huge.body).description.length <= 8000);
  assert.deepEqual(at.parseResult(200, { itemId: 7 }), { ok: true, id: "7" });
  assert.match(at.parseResult(500, { errors: ["Queue is required"] }).error, /Queue is required/);
  assert.equal(at.parseResult(429, {}).retry, true);
});

test("Autotask config only talks to autotask.net zones", () => {
  const base = {
    username: "a@b.co",
    integrationCode: "x",
    secret: "y",
    companyId: 1,
    status: 1,
    priority: 1,
  };
  for (const baseUrl of [
    "http://webservices3.autotask.net/atservicesrest/",
    "https://webservices3.autotask.net.evil.example/atservicesrest/",
    "https://evil.example/atservicesrest/",
  ]) {
    assert.equal(at.config.safeParse({ ...base, baseUrl }).success, false, baseUrl);
  }
});

test("HaloPSA: client-credentials token (tenant optional), then an array of tickets", () => {
  const cfg = halo.config.parse({
    host: "northside.halopsa.com",
    tenant: "northside",
    clientId: "cid",
    clientSecret: "csecret",
    haloClientId: 12,
    tickettypeId: 3,
  });
  const tok = halo.buildTokenRequest(cfg);
  assert.equal(tok.method, "POST");
  assert.equal(tok.url, "https://northside.halopsa.com/auth/token?tenant=northside");
  assert.equal(tok.headers["Content-Type"], "application/x-www-form-urlencoded");
  assert.deepEqual(Object.fromEntries(new URLSearchParams(tok.body)), {
    grant_type: "client_credentials",
    client_id: "cid",
    client_secret: "csecret",
    scope: "all",
  });
  const noTenant = halo.buildTokenRequest(halo.config.parse({ ...cfg, tenant: undefined }));
  assert.equal(noTenant.url, "https://northside.halopsa.com/auth/token");

  const token = halo.parseToken(
    200,
    { token_type: "Bearer", access_token: "abc", expires_in: 3600 },
    NOW
  );
  assert.deepEqual(token, { accessToken: "abc", expiresAt: new Date("2026-11-29T11:00:00Z") });
  assert.equal(halo.parseToken(401, {}, NOW), null);

  const req = halo.buildTicket(INPUT, cfg, token.accessToken);
  assert.equal(req.url, "https://northside.halopsa.com/api/Tickets");
  assert.equal(req.headers.Authorization, "Bearer abc");
  const body = JSON.parse(req.body);
  assert.ok(Array.isArray(body), "Halo takes an array");
  assert.equal(body.length, 1);
  assert.equal(body[0].summary, "Lookalike of acmedental.com: acmedenta1.com (high)");
  assert.equal(body[0].client_id, 12);
  assert.equal(body[0].tickettype_id, 3);
  assert.match(body[0].details, /acmedenta1\.com/);
  assert.deepEqual(halo.parseResult(201, { id: 55 }), { ok: true, id: "55" });
  assert.deepEqual(halo.parseResult(201, [{ id: 56 }]), { ok: true, id: "56" });
  assert.equal(halo.parseResult(429, "").retry, true);
});

test("the index names the three vendors and refuses others", () => {
  assert.deepEqual(Object.keys(psa.VENDORS).sort(), ["autotask", "connectwise", "halopsa"]);
  assert.throws(() => psa.vendor("jira"), /unknown PSA/);
  assert.equal(psa.vendor("halopsa"), halo);
});
