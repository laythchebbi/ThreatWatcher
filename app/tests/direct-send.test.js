const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  isMicrosoftMx,
  lookupTenant,
  checkDirectSend,
  directSendFix,
} = require("../src/services/watch/direct-send");

const NOW = new Date("2026-11-29T00:00:00Z");
const TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47";

function oidcOk(tenantId = TENANT, extra = {}) {
  return new Response(
    JSON.stringify({
      issuer: `https://login.microsoftonline.com/${tenantId}/v2.0`,
      token_endpoint: `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`,
      tenant_region_scope: "NA",
      cloud_instance_name: "microsoftonline.com",
      ...extra,
    }),
    { status: 200, headers: { "content-type": "application/json" } }
  );
}

function oidcNotFound() {
  return new Response(
    JSON.stringify({
      error: "invalid_tenant",
      error_description: "AADSTS90002: Tenant 'x.example' not found.",
    }),
    { status: 400, headers: { "content-type": "application/json" } }
  );
}

/** resolver stub: mx = array of {exchange, priority} | Error; txt = { name: [string] } */
function makeResolver({ mx = [], txt = {} } = {}) {
  return {
    resolveMx: async () => {
      if (mx instanceof Error) throw mx;
      return mx;
    },
    resolveTxt: async (name) => {
      if (name in txt) return txt[name].map((s) => [s]);
      const err = /** @type {Error & {code?: string}} */ (new Error("ENODATA"));
      err.code = "ENODATA";
      throw err;
    },
  };
}

const GATEWAY_MX = [{ exchange: "mx1.gateway.example", priority: 10 }];
const MS_MX = [{ exchange: "acme-corp-com.mail.protection.outlook.com", priority: 0 }];
const WEAK = { "_dmarc.acme-corp.com": ["v=DMARC1; p=quarantine; rua=mailto:d@acme-corp.com"] };
const STRONG = { "_dmarc.acme-corp.com": ["v=DMARC1; p=reject"] };

function noDnsError(code) {
  const err = /** @type {Error & {code?: string}} */ (new Error(code));
  err.code = code;
  return err;
}

test("isMicrosoftMx knows the Exchange Online endpoints", () => {
  assert.equal(isMicrosoftMx("acme-com.mail.protection.outlook.com"), true);
  assert.equal(isMicrosoftMx("ACME-COM.MAIL.PROTECTION.OUTLOOK.COM."), true);
  assert.equal(isMicrosoftMx("acme-com.o-v1.mx.microsoft"), true);
  assert.equal(isMicrosoftMx("acme-com.mail.eo.outlook.com"), true);
  assert.equal(isMicrosoftMx("acme-com.mail.protection.outlook.de"), true);
  assert.equal(isMicrosoftMx("acme-com.mail.protection.office365.us"), true);
  assert.equal(isMicrosoftMx("mx1.gateway.example"), false);
  assert.equal(isMicrosoftMx("outlook.com.evil.example"), false);
  assert.equal(isMicrosoftMx("mail.protection.outlook.com.example"), false);
});

test("lookupTenant reads the tenant ID from the issuer", async () => {
  const urls = [];
  const signals = [];
  const t = await lookupTenant("Acme-Corp.com", {
    fetchImpl: async (url, init) => {
      urls.push(String(url));
      signals.push(init && init.signal);
      return oidcOk();
    },
  });
  assert.equal(t.state, "tenant");
  assert.equal(t.tenantId, TENANT);
  assert.equal(t.cloud, "microsoftonline.com");
  assert.equal(t.regionScope, "NA");
  assert.equal(
    urls[0],
    "https://login.microsoftonline.com/acme-corp.com/v2.0/.well-known/openid-configuration"
  );
  assert.ok(signals[0], "a timeout signal is passed");
});

test("lookupTenant treats AADSTS90002 as no tenant", async () => {
  const t = await lookupTenant("nobody.example", { fetchImpl: async () => oidcNotFound() });
  assert.equal(t.state, "none");
  assert.equal(t.tenantId, null);
});

test("lookupTenant is unknown on 5xx, bad JSON, a 200 without issuer, or a throw", async () => {
  const cases = [
    async () => new Response("down", { status: 503 }),
    async () => new Response("<html>", { status: 200 }),
    async () => new Response(JSON.stringify({ hello: 1 }), { status: 200 }),
    async () => new Response(JSON.stringify({ error: "other" }), { status: 400 }),
    async () => {
      throw new Error("timeout");
    },
  ];
  for (const fetchImpl of cases) {
    const t = await lookupTenant("acme-corp.com", { fetchImpl });
    assert.equal(t.state, "unknown");
    assert.ok(t.error);
  }
});

test("lookupTenant refuses names that are not a hostname", async () => {
  let called = false;
  const t = await lookupTenant("../common", {
    fetchImpl: async () => {
      called = true;
      return oidcOk();
    },
  });
  assert.equal(t.state, "unknown");
  assert.equal(called, false);
});

test("gateway MX + tenant + quarantine is exposed", async () => {
  const r = await checkDirectSend("acme-corp.com", {
    resolver: makeResolver({ mx: GATEWAY_MX, txt: WEAK }),
    fetchImpl: async () => oidcOk(),
    now: () => NOW,
  });
  assert.equal(r.status, "exposed");
  assert.equal(r.checkedAt, NOW);
  assert.deepEqual(r.mx, ["mx1.gateway.example"]);
  assert.equal(r.mxMicrosoft, false);
  assert.equal(r.tenant.state, "tenant");
  assert.equal(r.tenant.tenantId, TENANT);
  assert.deepEqual(r.dmarc, { policy: "quarantine", pct: 100 });
  assert.equal(r.reasons.length, 3);
});

test("Microsoft MX is clear without asking for the tenant", async () => {
  let fetched = false;
  const r = await checkDirectSend("acme-corp.com", {
    resolver: makeResolver({ mx: MS_MX, txt: WEAK }),
    fetchImpl: async () => {
      fetched = true;
      return oidcOk();
    },
    now: () => NOW,
  });
  assert.equal(r.status, "clear");
  assert.equal(r.mxMicrosoft, true);
  assert.equal(fetched, false);
});

test("mixed MX is judged on the most preferred hosts", async () => {
  const backupGateway = [{ exchange: "mx9.gateway.example", priority: 50 }, ...MS_MX];
  const primaryGateway = [
    { exchange: "mx1.gateway.example", priority: 5 },
    { exchange: "acme-corp-com.mail.protection.outlook.com", priority: 20 },
  ];
  const deps = (mx) => ({
    resolver: makeResolver({ mx, txt: WEAK }),
    fetchImpl: async () => oidcOk(),
    now: () => NOW,
  });
  assert.equal((await checkDirectSend("acme-corp.com", deps(backupGateway))).status, "clear");
  assert.equal((await checkDirectSend("acme-corp.com", deps(primaryGateway))).status, "exposed");
});

test("no MX record is clear", async () => {
  const r = await checkDirectSend("acme-corp.com", {
    resolver: makeResolver({ mx: noDnsError("ENODATA"), txt: WEAK }),
    fetchImpl: async () => oidcOk(),
    now: () => NOW,
  });
  assert.equal(r.status, "clear");
  assert.deepEqual(r.mx, []);
  assert.equal(r.mxMicrosoft, null);
});

test("no tenant is clear", async () => {
  const r = await checkDirectSend("acme-corp.com", {
    resolver: makeResolver({ mx: GATEWAY_MX, txt: WEAK }),
    fetchImpl: async () => oidcNotFound(),
    now: () => NOW,
  });
  assert.equal(r.status, "clear");
  assert.equal(r.tenant.state, "none");
});

test("DMARC reject is clear, reject at pct 50 is exposed, missing is exposed", async () => {
  const deps = (txt) => ({
    resolver: makeResolver({ mx: GATEWAY_MX, txt }),
    fetchImpl: async () => oidcOk(),
    now: () => NOW,
  });
  assert.equal((await checkDirectSend("acme-corp.com", deps(STRONG))).status, "clear");
  const half = await checkDirectSend(
    "acme-corp.com",
    deps({ "_dmarc.acme-corp.com": ["v=DMARC1; p=reject; pct=50"] })
  );
  assert.equal(half.status, "exposed");
  assert.deepEqual(half.dmarc, { policy: "reject", pct: 50 });
  const missing = await checkDirectSend("acme-corp.com", deps({}));
  assert.equal(missing.status, "exposed");
  assert.deepEqual(missing.dmarc, { policy: null, pct: null });
});

test("a failed tenant lookup is unknown", async () => {
  const r = await checkDirectSend("acme-corp.com", {
    resolver: makeResolver({ mx: GATEWAY_MX, txt: WEAK }),
    fetchImpl: async () => {
      throw new Error("network down");
    },
    now: () => NOW,
  });
  assert.equal(r.status, "unknown");
  assert.equal(r.tenant.state, "unknown");
});

test("a DNS failure on MX is unknown unless DMARC already clears it", async () => {
  const servfail = noDnsError("ESERVFAIL");
  const weak = await checkDirectSend("acme-corp.com", {
    resolver: makeResolver({ mx: servfail, txt: WEAK }),
    fetchImpl: async () => oidcOk(),
    now: () => NOW,
  });
  assert.equal(weak.status, "unknown");
  assert.equal(weak.mx, null);
  const strong = await checkDirectSend("acme-corp.com", {
    resolver: makeResolver({ mx: servfail, txt: STRONG }),
    fetchImpl: async () => oidcOk(),
    now: () => NOW,
  });
  assert.equal(strong.status, "clear");
});

test("a US government cloud tenant is noted", async () => {
  const r = await checkDirectSend("acme-corp.com", {
    resolver: makeResolver({ mx: GATEWAY_MX, txt: WEAK }),
    fetchImpl: async () =>
      oidcOk(TENANT, { tenant_region_scope: "USGov", cloud_instance_name: "microsoftonline.us" }),
    now: () => NOW,
  });
  assert.equal(r.status, "exposed");
  assert.equal(r.tenant.cloud, "microsoftonline.us");
  const fix = directSendFix(r);
  assert.ok(
    fix.notes.some((n) => /US government/.test(n)),
    fix.notes.join("\n")
  );
});

test("the fix names the cmdlet, the partner connector and the search, with caveats", async () => {
  const r = await checkDirectSend("acme-corp.com", {
    resolver: makeResolver({ mx: GATEWAY_MX, txt: WEAK }),
    fetchImpl: async () => oidcOk(),
    now: () => NOW,
  });
  const fix = directSendFix(r);
  const commands = fix.steps.map((s) => s.command || "").join("\n");
  assert.match(commands, /Set-OrganizationConfig -RejectDirectSend \$true/);
  assert.match(commands, /Get-OrganizationConfig \| Format-List RejectDirectSend/);
  assert.match(commands, /New-InboundConnector .*-ConnectorType Partner/);
  assert.match(commands, /Start-HistoricalSearch .*-ConnectorType NoConnector/);
  assert.match(commands, /p=reject/);
  const caveats = fix.caveats.join("\n");
  assert.match(caveats, /envelope sender/);
  assert.match(caveats, /5\.7\.68/);
  assert.match(caveats, /forward/i);
  assert.ok(fix.cannotSee.length >= 4);
  assert.ok(fix.cannotSee.some((c) => /already on/i.test(c)));
});

test("a clear result has no fix steps", async () => {
  const r = await checkDirectSend("acme-corp.com", {
    resolver: makeResolver({ mx: MS_MX, txt: WEAK }),
    fetchImpl: async () => oidcOk(),
    now: () => NOW,
  });
  assert.deepEqual(directSendFix(r).steps, []);
});
