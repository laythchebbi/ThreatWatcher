require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const msp = require("../src/services/msp");
const { verifyPassword } = require("../src/services/password");

async function person(m, email, verified = true) {
  return m.User.create({
    email,
    passwordHash: "x",
    emailVerifiedAt: verified ? new Date() : null,
  });
}

/** An MSP with an owner and one client. */
async function setup(t) {
  const m = await withDb(t);
  const owner = await person(m, "owner@msp.example");
  const { org } = await msp.createOrg(owner, { name: "Northside IT" });
  const client = await msp.createClient(org, { clientName: "Acme Dental", clientRef: "CW-42" });
  return { m, owner, org, client };
}

test("user defaults to a person and memberships are unique per org", async (t) => {
  const m = await withDb(t);
  const u = await person(m, "p@example.com");
  assert.equal(u.kind, "person");
  const org = await m.Organization.create({ name: "X", createdBy: u._id });
  await m.Membership.create({ orgId: org._id, userId: u._id, role: "owner" });
  await assert.rejects(
    m.Membership.create({ orgId: org._id, userId: u._id, role: "admin" }),
    /E11000/
  );
  await assert.rejects(
    m.Membership.create({ orgId: org._id, userId: u._id, role: "root" }),
    /not a valid enum/
  );
});

test("can() follows the role table", () => {
  assert.equal(msp.can("viewer", "client.open"), true);
  assert.equal(msp.can("viewer", "client.write"), false);
  assert.equal(msp.can("analyst", "client.write"), true);
  assert.equal(msp.can("analyst", "client.domains"), false);
  assert.equal(msp.can("admin", "client.domains"), true);
  assert.equal(msp.can("admin", "client.create"), true);
  assert.equal(msp.can("admin", "branding.edit"), false);
  assert.equal(msp.can("owner", "branding.edit"), true);
  assert.equal(msp.can("bogus", "client.open"), false);
  assert.throws(() => msp.can("owner", "no.such.action"), /unknown action/);
});

test("createOrg makes the person its owner, once, and only when verified", async (t) => {
  const { m, owner, org } = await setup(t);
  const mem = await m.Membership.findOne({ orgId: org._id, userId: owner._id });
  assert.equal(mem.role, "owner");
  assert.equal(org.branding.productName, "Threat Watcher");
  await assert.rejects(msp.createOrg(owner, { name: "Second" }), { code: "already_member" });
  const unverified = await person(m, "u@example.com", false);
  await assert.rejects(msp.createOrg(unverified, { name: "Y" }), { code: "email_unverified" });
});

test("a client is a workspace nobody can sign in to or mail", async (t) => {
  const { org, client } = await setup(t);
  assert.equal(client.kind, "workspace");
  assert.equal(String(client.mspId), String(org._id));
  assert.equal(client.clientName, "Acme Dental");
  assert.equal(client.clientRef, "CW-42");
  assert.match(client.email, /^ws-[a-z0-9]+@workspace\.invalid$/);
  assert.ok(client.emailVerifiedAt, "can add domains");
  assert.equal(await verifyPassword("", client.passwordHash), false);
  assert.equal(await verifyPassword("!workspace", client.passwordHash), false);
});

test("clientsFor honours clientIds and never lists another MSP's clients", async (t) => {
  const { m, org, client } = await setup(t);
  const other = await msp.createClient(org, { clientName: "Beta Law" });
  const o2 = await person(m, "o2@example.com");
  const { org: org2 } = await msp.createOrg(o2, { name: "Other MSP" });
  await msp.createClient(org2, { clientName: "Not yours" });

  const all = await msp.clientsFor({ orgId: org._id, role: "analyst", allClients: true });
  assert.deepEqual(all.map((c) => c.clientName).sort(), ["Acme Dental", "Beta Law"]);
  const some = await msp.clientsFor({
    orgId: org._id,
    role: "viewer",
    allClients: false,
    clientIds: [other._id],
  });
  assert.deepEqual(
    some.map((c) => c.clientName),
    ["Beta Law"]
  );
  assert.equal(
    await msp.canOpen(
      { orgId: org._id, role: "viewer", allClients: false, clientIds: [other._id] },
      client
    ),
    false
  );
  assert.equal(
    await msp.canOpen({ orgId: org2._id, role: "owner", allClients: true }, client),
    false
  );
  assert.equal(
    await msp.canOpen({ orgId: org._id, role: "viewer", allClients: true }, client),
    true
  );
});

test("removeClient deletes its rows, logs its domains for billing, and spares others", async (t) => {
  const { m, org, client } = await setup(t);
  const keep = await msp.createClient(org, { clientName: "Keep" });
  for (const ws of [client, keep]) {
    const d = await m.Domain.create({ userId: ws._id, name: `${ws._id}.com` });
    await m.Sighting.create({ userId: ws._id, domainId: d._id, lookalike: `x${ws._id}.com` });
  }
  const analyst = await person(m, "a@example.com");
  await m.Membership.create({
    orgId: org._id,
    userId: analyst._id,
    role: "analyst",
    allClients: false,
    clientIds: [client._id, keep._id],
  });
  const narrow = await person(m, "n@example.com");
  await m.Membership.create({
    orgId: org._id,
    userId: narrow._id,
    role: "viewer",
    allClients: false,
    clientIds: [client._id],
  });
  await msp.removeClient(org, client);
  assert.equal(await m.User.findById(client._id), null);
  assert.equal(await m.Domain.countDocuments({ userId: client._id }), 0);
  assert.equal(await m.Sighting.countDocuments({ userId: client._id }), 0);
  assert.equal(await m.Domain.countDocuments({ userId: keep._id }), 1);
  const log = await m.MspDomainLog.find({ orgId: org._id }).lean();
  assert.equal(log.length, 1);
  assert.equal(String(log[0].workspaceId), String(client._id));
  const mem = await m.Membership.findOne({ userId: analyst._id }).lean();
  assert.deepEqual(mem.clientIds.map(String), [String(keep._id)]);
  const narrowMem = await m.Membership.findOne({ userId: narrow._id }).lean();
  assert.equal(narrowMem.allClients, false, "losing its only client never widens a member");
  assert.deepEqual(await msp.clientsFor(narrowMem), []);
});

test("removeClient refuses a client of another MSP", async (t) => {
  const { m, client } = await setup(t);
  const o2 = await person(m, "o2@example.com");
  const { org: org2 } = await msp.createOrg(o2, { name: "Other" });
  await assert.rejects(msp.removeClient(org2, client), { code: "not_found" });
  assert.ok(await m.User.findById(client._id));
});

test("an invite link is single use, expires, and joins with its role and clients", async (t) => {
  const { m, owner, org, client } = await setup(t);
  const ownerMem = await m.Membership.findOne({ userId: owner._id });
  const { token } = await msp.createInvite(ownerMem, {
    role: "viewer",
    clientIds: [String(client._id)],
  });
  assert.match(token, /^[A-Za-z0-9_-]{40,}$/);
  const stored = await m.MspInvite.findOne({ orgId: org._id }).lean();
  assert.notEqual(stored.tokenHash, token, "only the hash is stored");

  const joiner = await person(m, "j@example.com");
  const mem = await msp.acceptInvite(token, joiner);
  assert.equal(mem.role, "viewer");
  assert.equal(mem.allClients, false);
  assert.deepEqual(mem.clientIds.map(String), [String(client._id)]);
  const again = await person(m, "k@example.com");
  await assert.rejects(msp.acceptInvite(token, again), { code: "invite_invalid" });

  const { token: old } = await msp.createInvite(ownerMem, { role: "analyst", clientIds: [] });
  await m.MspInvite.updateMany({}, { expiresAt: new Date(Date.now() - 1000) });
  await assert.rejects(msp.acceptInvite(old, again), { code: "invite_invalid" });
});

test("invites refuse members of another MSP, unverified people, and foreign clients", async (t) => {
  const { m, owner, org } = await setup(t);
  const ownerMem = await m.Membership.findOne({ userId: owner._id });
  const o2 = await person(m, "o2@example.com");
  const { org: org2 } = await msp.createOrg(o2, { name: "Other" });
  const foreign = await msp.createClient(org2, { clientName: "Theirs" });
  await assert.rejects(
    msp.createInvite(ownerMem, { role: "viewer", clientIds: [String(foreign._id)] }),
    { code: "client_unknown" }
  );
  const { token } = await msp.createInvite(ownerMem, { role: "analyst", clientIds: [] });
  await assert.rejects(msp.acceptInvite(token, o2), { code: "already_member" });
  const unverified = await person(m, "u@example.com", false);
  await assert.rejects(msp.acceptInvite(token, unverified), { code: "email_unverified" });
  assert.equal(await m.Membership.countDocuments({ orgId: org._id }), 1);
});

test("admins cannot mint owners; the last owner stays", async (t) => {
  const { m, owner, org } = await setup(t);
  const ownerMem = await m.Membership.findOne({ userId: owner._id });
  const adminUser = await person(m, "admin@example.com");
  const adminMem = await m.Membership.create({
    orgId: org._id,
    userId: adminUser._id,
    role: "admin",
  });
  await assert.rejects(msp.createInvite(adminMem, { role: "owner", clientIds: [] }), {
    code: "forbidden",
  });
  await assert.rejects(msp.setRole(adminMem, ownerMem._id, "viewer"), { code: "forbidden" });
  await assert.rejects(msp.removeMember(adminMem, ownerMem._id), { code: "forbidden" });
  await assert.rejects(msp.setRole(ownerMem, ownerMem._id, "admin"), { code: "last_owner" });
  await assert.rejects(msp.removeMember(ownerMem, ownerMem._id), { code: "last_owner" });

  await msp.setRole(ownerMem, adminMem._id, "owner");
  await msp.setRole(ownerMem, ownerMem._id, "admin");
  assert.equal((await m.Membership.findById(ownerMem._id)).role, "admin");
  await msp.removeMember(adminMem, ownerMem._id);
  assert.equal(await m.Membership.findById(ownerMem._id), null);
});

test("soleOwnerWithClients flags the only owner of an MSP that has clients", async (t) => {
  const { m, owner, org, client } = await setup(t);
  assert.equal(await msp.soleOwnerWithClients(owner._id), true);
  const other = await person(m, "o2@example.com");
  await m.Membership.create({ orgId: org._id, userId: other._id, role: "owner" });
  assert.equal(await msp.soleOwnerWithClients(owner._id), false);
  await m.Membership.deleteOne({ userId: other._id });
  await msp.removeClient(org, client);
  assert.equal(await msp.soleOwnerWithClients(owner._id), false);
});
