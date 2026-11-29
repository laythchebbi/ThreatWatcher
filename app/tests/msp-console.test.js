require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const auth = require("../src/services/auth");

const PW = "correct horse battery";
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

/** Sign up, verify through the DB, and stay signed in. */
async function signIn(m, app, email) {
  await app.post("/signup", { email, password: PW });
  const u = await m.User.findOneAndUpdate(
    { email },
    { emailVerifiedAt: new Date() },
    { new: true }
  );
  await app.post("/logout", {});
  await app.post("/login", { email, password: PW });
  return u;
}

/** An MSP owner signed in, with one client that has one domain. */
async function setup(t) {
  const m = await withDb(t);
  const app = await startApp(t);
  const owner = await signIn(m, app, "owner@msp.example");
  assert.equal((await app.post("/msp", { name: "Northside IT" })).status, 302);
  const org = await m.Organization.findOne({ name: "Northside IT" });
  assert.equal(
    (await app.post("/msp/clients", { clientName: "Acme Dental", clientRef: "CW-42" })).status,
    302
  );
  const client = await m.User.findOne({ clientName: "Acme Dental" });
  await m.Domain.create({ userId: client._id, name: "acmedental.com" });
  await m.Domain.create({ userId: owner._id, name: "my-own.com" });
  return { m, app, owner, org, client };
}

async function joinAs(m, t, org, role, extra = {}) {
  const app = await startApp(t);
  const u = await signIn(m, app, `${role}@msp.example`);
  await m.Membership.create({ orgId: org._id, userId: u._id, role, ...extra });
  return { app, u };
}

test("a person with no MSP sees the start page and their own data stays theirs", async (t) => {
  const m = await withDb(t);
  const app = await startApp(t);
  await signIn(m, app, "solo@example.com");
  const page = await app.fetchWithCookies("/msp");
  assert.equal(page.status, 200);
  assert.match(await page.text(), /Set up an MSP account/);
  const dash = await (await app.fetchWithCookies("/")).text();
  assert.match(dash, /<title>Dashboard · Threat Watcher<\/title>/);
});

test("the console lists clients with counts; opening one shows its data, not the owner's", async (t) => {
  const { app, client } = await setup(t);
  const consoleHtml = await (await app.fetchWithCookies("/msp")).text();
  assert.match(consoleHtml, /Acme Dental/);
  assert.match(consoleHtml, /CW-42/);

  const open = await app.post(`/msp/clients/${client._id}/open`, {});
  assert.equal(open.status, 302);
  assert.equal(open.headers.get("location"), "/");
  const domains = await (await app.fetchWithCookies("/domains")).text();
  assert.match(domains, /acmedental\.com/);
  assert.doesNotMatch(domains, /my-own\.com/);
  assert.match(domains, /Back to console/);
  assert.doesNotMatch(domains, /workspace\.invalid/, "the synthetic address never shows");

  // The console is home: visiting it leaves the client.
  await app.fetchWithCookies("/msp");
  const mine = await (await app.fetchWithCookies("/domains")).text();
  assert.match(mine, /my-own\.com/);
  assert.doesNotMatch(mine, /acmedental\.com/);

  // Every console page leaves the client, not only the first one.
  await app.post(`/msp/clients/${client._id}/open`, {});
  const members = await (await app.fetchWithCookies("/msp/members")).text();
  assert.doesNotMatch(members, /Back to console/);
  assert.match(await (await app.fetchWithCookies("/domains")).text(), /my-own\.com/);
});

test("domains added inside a client belong to the client", async (t) => {
  const { m, app, client } = await setup(t);
  await app.post(`/msp/clients/${client._id}/open`, {});
  const res = await app.post("/domains", { name: "acme-dental.ca" });
  assert.equal(res.status, 302);
  const d = await m.Domain.findOne({ name: "acme-dental.ca" });
  assert.equal(String(d.userId), String(client._id));
});

test("settings are closed while inside a client", async (t) => {
  const { app, client } = await setup(t);
  await app.post(`/msp/clients/${client._id}/open`, {});
  assert.equal((await app.fetchWithCookies("/settings/profile")).status, 403);
  const del = await app.post("/settings/account/delete", { typedEmail: "x", password: PW });
  assert.equal(del.status, 403);
});

test("a viewer can look but not change anything", async (t) => {
  const { m, org, client } = await setup(t);
  const { app } = await joinAs(m, t, org, "viewer");
  await app.post(`/msp/clients/${client._id}/open`, {});
  assert.match(await (await app.fetchWithCookies("/domains")).text(), /acmedental\.com/);
  const d = await m.Domain.findOne({ userId: client._id });
  const scan = await app.post(`/domains/${d._id}/scan`, {});
  assert.equal(scan.status, 403);
  const add = await app.post("/domains", { name: "new-one.com" });
  assert.equal(add.status, 403);
  assert.equal(await m.Domain.countDocuments({ userId: client._id }), 1);
});

test("an analyst triages but cannot add or remove domains, whatever the path casing", async (t) => {
  const { m, org, client } = await setup(t);
  const { app } = await joinAs(m, t, org, "analyst");
  await app.post(`/msp/clients/${client._id}/open`, {});
  const d = await m.Domain.findOne({ userId: client._id });
  assert.equal((await app.post("/domains", { name: "new-one.com" })).status, 403);
  assert.equal((await app.post("/Domains/", { name: "new-one.com" })).status, 403);
  assert.equal((await app.post(`/domains/${d._id}/delete`, {})).status, 403);
  assert.equal((await app.post(`/DOMAINS/${d._id}/Delete/`, {})).status, 403);
  assert.ok(await m.Domain.findById(d._id));
  const terms = await app.post(`/domains/${d._id}/terms`, { term: "acmedental" });
  assert.notEqual(terms.status, 403, "terms are triage work");
});

test("a member limited to some clients cannot open the others", async (t) => {
  const { m, app: ownerApp, org, client } = await setup(t);
  await ownerApp.post("/msp/clients", { clientName: "Beta Law" });
  const beta = await m.User.findOne({ clientName: "Beta Law" });
  const { app } = await joinAs(m, t, org, "viewer", { allClients: false, clientIds: [beta._id] });
  const list = await (await app.fetchWithCookies("/msp")).text();
  assert.match(list, /Beta Law/);
  assert.doesNotMatch(list, /Acme Dental/);
  assert.equal((await app.post(`/msp/clients/${client._id}/open`, {})).status, 404);
  assert.doesNotMatch(await (await app.fetchWithCookies("/domains")).text(), /acmedental/);
});

test("removing a member takes effect on their next request", async (t) => {
  const { m, org, client } = await setup(t);
  const { app, u } = await joinAs(m, t, org, "analyst");
  await app.post(`/msp/clients/${client._id}/open`, {});
  assert.match(await (await app.fetchWithCookies("/domains")).text(), /acmedental/);
  await m.Membership.deleteOne({ userId: u._id });
  assert.doesNotMatch(await (await app.fetchWithCookies("/domains")).text(), /acmedental/);
});

test("another MSP's client cannot be opened", async (t) => {
  const { m, client } = await setup(t);
  const app = await startApp(t);
  await signIn(m, app, "rival@example.com");
  await app.post("/msp", { name: "Rival" });
  assert.equal((await app.post(`/msp/clients/${client._id}/open`, {})).status, 404);
  assert.equal(
    (await app.post(`/msp/clients/${client._id}/delete`, { typedName: "Acme Dental" })).status,
    404
  );
  assert.ok(await m.User.findById(client._id));
});

test("nobody signs in to a workspace or resets its password", async (t) => {
  const { client } = await setup(t);
  assert.equal(await auth.login({ email: client.email, password: "!workspace" }), null);
  mailer._reset();
  await auth.startReset(client.email);
  assert.equal(mailer.outbox.length, 0);
});

test("the mailer never sends to a .invalid address", async () => {
  mailer._reset();
  await mailer.send({ to: "ws-1@workspace.invalid", subject: "x", text: "y" });
  assert.equal(mailer.outbox.length, 0);
});

test("removing a client needs its name typed and logs its domains", async (t) => {
  const { m, app, client } = await setup(t);
  const wrong = await app.post(`/msp/clients/${client._id}/delete`, { typedName: "Acme" });
  assert.equal(wrong.status, 302);
  assert.match(wrong.headers.get("location"), /error=name_mismatch/);
  assert.ok(await m.User.findById(client._id));
  const ok = await app.post(`/msp/clients/${client._id}/delete`, { typedName: "Acme Dental" });
  assert.equal(ok.status, 302);
  assert.equal(await m.User.findById(client._id), null);
  assert.equal(await m.Domain.countDocuments({ userId: client._id }), 0);
  assert.equal(await m.MspDomainLog.countDocuments({ workspaceId: client._id }), 1);
});

test("deleting a client domain from inside the client is logged for billing", async (t) => {
  const { m, app, client } = await setup(t);
  await app.post(`/msp/clients/${client._id}/open`, {});
  const d = await m.Domain.findOne({ userId: client._id });
  const res = await app.post(`/domains/${d._id}/delete`, {});
  assert.equal(res.status, 302);
  let log = null;
  for (let i = 0; i < 50 && !log; i++) {
    log = await m.MspDomainLog.findOne({ domainId: d._id });
    if (!log) await new Promise((r) => setTimeout(r, 20));
  }
  assert.ok(log, "removal logged");
  assert.equal(log.name, "acmedental.com");
});

test("the only owner of an MSP with clients cannot delete their account", async (t) => {
  const { m, app, owner } = await setup(t);
  const res = await app.post("/settings/account/delete", {
    typedEmail: "owner@msp.example",
    password: PW,
  });
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /\/msp\?error=owner_delete/);
  assert.ok(await m.User.findById(owner._id));
});

test("invite links: owner mints one, a verified person joins with its role", async (t) => {
  const { m, app, org, client } = await setup(t);
  mailer._reset();
  const page = await app.post("/msp/invites", { role: "viewer", clientIds: String(client._id) });
  assert.equal(page.status, 200);
  assert.equal(page.headers.get("cache-control"), "no-store");
  const html = await page.text();
  const link = html.match(/http:\/\/localhost:3000\/msp\/join\/([A-Za-z0-9_-]+)/);
  assert.ok(link, "the link is shown once");
  assert.equal(mailer.outbox.length, 0, "no email is sent");

  const joiner = await startApp(t);
  await signIn(m, joiner, "joiner@example.com");
  const view = await joiner.fetchWithCookies(`/msp/join/${link[1]}`);
  assert.match(await view.text(), /Northside IT/);
  const accept = await joiner.post(`/msp/join/${link[1]}`, {});
  assert.equal(accept.status, 302);
  const mem = await m.Membership.findOne({ orgId: org._id, role: "viewer" }).lean();
  assert.ok(mem);
  assert.equal(mem.allClients, false);
  assert.deepEqual(mem.clientIds.map(String), [String(client._id)]);
  const again = await joiner.post(`/msp/join/${link[1]}`, {});
  assert.match(again.headers.get("location") || "", /error=/);
});

test("an analyst cannot reach members, billing or branding", async (t) => {
  const { m, org } = await setup(t);
  const { app } = await joinAs(m, t, org, "analyst");
  assert.equal((await app.fetchWithCookies("/msp/members")).status, 403);
  assert.equal((await app.fetchWithCookies("/msp/billing.csv")).status, 403);
  assert.equal((await app.fetchWithCookies("/msp/branding")).status, 403);
  assert.equal((await app.post("/msp/invites", { role: "viewer" })).status, 403);
  assert.equal((await app.post("/msp/clients", { clientName: "Nope" })).status, 403);
});

test("an admin cannot edit branding; the owner can, and the brand shows inside clients", async (t) => {
  const { m, app, org, client } = await setup(t);
  const { app: adminApp } = await joinAs(m, t, org, "admin");
  assert.equal(
    (await adminApp.post("/msp/branding", { productName: "Hack", accent: "#4fc3e8" })).status,
    403
  );
  const bad = await app.post("/msp/branding", {
    productName: "Northside Watch",
    accent: "#222222",
  });
  assert.equal(bad.status, 400);
  assert.match(await bad.text(), /contrast/i);
  const ok = await app.post("/msp/branding", {
    productName: "Northside Watch",
    accent: "#e8b04f",
    supportEmail: "help@northside.example",
  });
  assert.equal(ok.status, 302);
  await app.post(`/msp/clients/${client._id}/open`, {});
  const html = await (await app.fetchWithCookies("/domains")).text();
  assert.match(html, /<title>Domains · Northside Watch<\/title>/);
  assert.match(html, /--tw-accent: #e8b04f/);
  assert.match(html, /help@northside\.example/);
});

test("billing CSV lists each client's domains now and the month's peak", async (t) => {
  const { app } = await setup(t);
  const month = new Date().toISOString().slice(0, 7);
  const res = await app.fetchWithCookies(`/msp/billing.csv?month=${month}`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /text\/csv/);
  const csv = await res.text();
  assert.equal(csv.split("\n")[0], "client,client_ref,domains_now,peak_domains_in_month");
  assert.match(csv, /^Acme Dental,CW-42,1,1$/m);
  assert.equal((await app.fetchWithCookies("/msp/billing.csv?month=2026-13")).status, 400);
});
