require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { schema } = require("../src/config");

const TENANT = "84841066-274d-4ec0-a5c1-276be684bdd3";
const BASE = {
  MONGODB_URI: "mongodb://x",
  BASE_URL: "http://localhost:4200",
  SESSION_PASSWORD: "x".repeat(32),
};

test("M365 app credentials are optional but come as a pair", () => {
  assert.equal(schema.safeParse(BASE).success, true);
  assert.equal(
    schema.safeParse({ ...BASE, M365_CLIENT_ID: "c", M365_CLIENT_SECRET: "s" }).success,
    true
  );
  const half = schema.safeParse({ ...BASE, M365_CLIENT_ID: "c" });
  assert.equal(half.success, false);
  assert.match(JSON.stringify(half.error.issues), /M365_CLIENT_SECRET/);
});

test("one tenant link per account and per tenant; findings unique per account and key", async (t) => {
  const { User, TenantLink, TenantFinding } = await withDb(t);
  const a = await User.create({ email: "a@example.com", passwordHash: "x" });
  const b = await User.create({ email: "b@example.com", passwordHash: "x" });
  const link = await TenantLink.create({ userId: a._id, tenantId: TENANT.toUpperCase() });
  assert.equal(link.tenantId, TENANT, "tenant ids are stored lower-case");
  assert.equal(link.status, "connected");
  assert.ok(link.nextCheckAt instanceof Date);
  await assert.rejects(TenantLink.create({ userId: b._id, tenantId: TENANT }), /E11000/);
  await assert.rejects(
    TenantLink.create({ userId: a._id, tenantId: "11111111-1111-1111-1111-111111111111" }),
    /E11000/
  );
  await assert.rejects(TenantLink.create({ userId: b._id, tenantId: "contoso.com" }), /tenantId/);

  const f = {
    userId: a._id,
    tenantId: TENANT,
    key: "ca:device_code",
    kind: "ca_device_code",
    severity: "high",
    title: "t",
  };
  const made = await TenantFinding.create(f);
  assert.equal(made.resolvedAt, null);
  assert.equal(made.baseline, false);
  await assert.rejects(TenantFinding.create(f), /E11000/);
  await TenantFinding.create({ ...f, userId: b._id });
});

test("account deletion removes the tenant link and findings", async (t) => {
  const m = await withDb(t);
  const account = require("../src/services/account");
  const { hashPassword } = require("../src/services/password");
  const u = await m.User.create({
    email: "c@example.com",
    passwordHash: await hashPassword("pw-123456789"),
  });
  await m.TenantLink.create({ userId: u._id, tenantId: TENANT });
  await m.TenantFinding.create({
    userId: u._id,
    tenantId: TENANT,
    key: "k",
    kind: "risky_grant",
    severity: "low",
    title: "t",
  });
  assert.equal(
    await account.deleteAccount(u, { typedEmail: "c@example.com", password: "pw-123456789" }),
    "deleted"
  );
  assert.equal(await m.TenantLink.countDocuments({}), 0);
  assert.equal(await m.TenantFinding.countDocuments({}), 0);
});
