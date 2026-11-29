require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");

const PW = "correct horse battery";

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function setup(t, directSend) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "ds@example.com", password: PW });
  await models.User.updateOne({ email: "ds@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "ds@example.com" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    nextWatchAt: new Date(Date.now() + 3600_000),
    baselineDoneAt: new Date(),
    ...(directSend ? { directSend } : {}),
  });
  const res = await app.fetchWithCookies(`/domains/${domain._id}`);
  assert.equal(res.status, 200);
  return res.text();
}

const EXPOSED = {
  checkedAt: new Date("2026-11-28T00:00:00Z"),
  status: "exposed",
  mx: ["mx1.gateway.example"],
  mxMicrosoft: false,
  tenant: {
    state: "tenant",
    tenantId: "11111111-2222-3333-4444-555555555555",
    cloud: "microsoftonline.com",
  },
  dmarc: { policy: "quarantine", pct: 100 },
  reasons: [
    "MX points to mx1.gateway.example, not to Exchange Online.",
    "DMARC is p=quarantine, weaker than p=reject.",
    "Verified in Microsoft 365 tenant 11111111-2222-3333-4444-555555555555.",
  ],
};

test("an exposed domain shows the flag, the RejectDirectSend fix and what we cannot see", async (t) => {
  const html = await setup(t, EXPOSED);
  assert.match(html, /id="direct-send-h"/);
  assert.match(html, /data-ds-status="exposed"/);
  assert.match(html, /mx1\.gateway\.example/);
  assert.match(html, /Set-OrganizationConfig -RejectDirectSend \$true/);
  assert.match(html, /-ConnectorType Partner/);
  assert.match(html, /5\.7\.68/);
  assert.match(html, /What this check cannot see/);
  assert.match(html, /already on/);
});

test("a clear domain shows the reasons and no commands", async (t) => {
  const html = await setup(t, {
    ...EXPOSED,
    status: "clear",
    mx: ["acme-corp-com.mail.protection.outlook.com"],
    mxMicrosoft: true,
    reasons: ["MX points to Exchange Online, so Direct Send gets the same filtering."],
  });
  assert.match(html, /data-ds-status="clear"/);
  assert.match(html, /MX points to Exchange Online/);
  assert.doesNotMatch(html, /Set-OrganizationConfig/);
});

test("a domain not checked yet says when it will be", async (t) => {
  const html = await setup(t, null);
  assert.match(html, /id="direct-send-h"/);
  assert.match(html, /Checked on the next watch cycle\./);
  assert.doesNotMatch(html, /data-ds-status=/);
});
