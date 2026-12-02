require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const { MAX_SUPPLIERS } = require("../src/services/suppliers");

const PW = "correct horse battery";
const asBrowser = { headers: { accept: "text/html" } };
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function signedIn(t, { verified = true } = {}) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "p@example.com", password: PW });
  if (verified)
    await models.User.updateOne({ email: "p@example.com" }, { emailVerifiedAt: new Date() });
  mailer._reset();
  const user = await models.User.findOne({ email: "p@example.com" });
  return { ...models, ...app, user };
}

test("the suppliers page needs a signed-in user", async (t) => {
  const { base } = await signedIn(t);
  const res = await fetch(`${base}/suppliers`, { redirect: "manual" });
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /^\/login\?next=/);
});

test("adding a supplier stores a supplier domain with no case number", async (t) => {
  const { post, fetchWithCookies, Domain } = await signedIn(t);
  const res = await post("/suppliers", {
    name: " Northwind-Paper.com. ",
    supplierName: "Northwind",
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/suppliers");
  const d = await Domain.findOne({ name: "northwind-paper.com" });
  assert.equal(d.kind, "supplier");
  assert.equal(d.supplierName, "Northwind");
  assert.equal(d.target, undefined);
  assert.ok(d.nextWatchAt <= new Date(), "first watch is due now");
  const html = await (await fetchWithCookies("/suppliers")).text();
  assert.match(html, /northwind-paper\.com/);
  assert.match(html, /Northwind/);
  assert.match(html, /href="\/suppliers"[^>]*aria-current="page"/, "sidebar entry is active");
  const own = await (await fetchWithCookies("/domains")).text();
  assert.doesNotMatch(own, /northwind-paper\.com/);
});

test("a bad domain, a long name or a duplicate is refused with a notice", async (t) => {
  const { post, fetchWithCookies, Domain, user } = await signedIn(t);
  await Domain.create({ userId: user._id, name: "acme-corp.com" });
  for (const [body, code] of [
    [{ name: "not a domain" }, "supplier_invalid"],
    [{ name: "ok-name.com", supplierName: "x".repeat(81) }, "supplier_invalid"],
    [{ name: "acme-corp.com" }, "supplier_is_own"],
  ]) {
    const res = await post("/suppliers", body, asBrowser);
    assert.equal(res.status, 302);
    assert.equal(res.headers.get("location"), `/suppliers?error=${code}`);
  }
  await post("/suppliers", { name: "northwind-paper.com" });
  const dup = await post("/suppliers", { name: "northwind-paper.com" }, asBrowser);
  assert.equal(dup.headers.get("location"), "/suppliers?error=supplier_exists");
  assert.equal(await Domain.countDocuments({ kind: "supplier" }), 1);
  const html = await (await fetchWithCookies("/suppliers?error=supplier_is_own")).text();
  assert.match(html, /already one of your own domains/);
  const api = await post(
    "/suppliers",
    { name: "nope" },
    { headers: { accept: "application/json" } }
  );
  assert.equal(api.status, 400);
  assert.deepEqual(await api.json(), { error: "supplier_invalid" });
});

test(`at most ${MAX_SUPPLIERS} suppliers, counted apart from own domains`, async (t) => {
  const { post, Domain, user } = await signedIn(t);
  for (let i = 0; i < MAX_SUPPLIERS; i++)
    await Domain.create({ userId: user._id, name: `s${i}.com`, kind: "supplier" });
  const res = await post("/suppliers", { name: "one-more.com" }, asBrowser);
  assert.equal(res.headers.get("location"), "/suppliers?error=supplier_limit");
  const own = await post("/domains", { name: "acme-corp.com" });
  assert.equal(own.headers.get("location"), "/domains");
});

test("an unverified account cannot add suppliers", async (t) => {
  const { post, Domain } = await signedIn(t, { verified: false });
  const res = await post("/suppliers", { name: "northwind-paper.com" });
  assert.equal(res.status, 302);
  assert.equal(await Domain.countDocuments({}), 0);
});

test("removing a supplier goes back to the suppliers page", async (t) => {
  const { post, Domain } = await signedIn(t);
  await post("/suppliers", { name: "northwind-paper.com" });
  const d = await Domain.findOne({ name: "northwind-paper.com" });
  const res = await post(`/domains/${d._id}/delete`, {});
  assert.equal(res.headers.get("location"), "/suppliers");
  assert.equal(await Domain.countDocuments({}), 0);
});

test("without a finance contact the page says alerts are held", async (t) => {
  const { fetchWithCookies, User, user } = await signedIn(t);
  let html = await (await fetchWithCookies("/suppliers")).text();
  assert.match(html, /held until you set a finance contact/);
  assert.match(html, /href="\/settings\/finance"/);
  await User.updateOne({ _id: user._id }, { financeContact: { email: "ap@example.com" } });
  html = await (await fetchWithCookies("/suppliers")).text();
  assert.doesNotMatch(html, /held until/);
  assert.match(html, /ap@example\.com/);
});

test("the finance contact page saves the address and tells the new contact", async (t) => {
  const { post, fetchWithCookies, User, user } = await signedIn(t);
  const page = await (await fetchWithCookies("/settings/finance")).text();
  assert.match(page, /name="email"/);
  assert.match(page, /href="\/settings\/finance"[^>]*aria-current="page"/, "settings tab active");
  const res = await post("/settings/finance", {
    email: " AP@Example.com ",
    name: "Accounts payable",
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/settings/finance?saved=1");
  const u = await User.findById(user._id);
  assert.equal(u.financeContact.email, "ap@example.com");
  assert.equal(u.financeContact.name, "Accounts payable");
  assert.ok(u.financeContact.setAt);
  assert.equal(mailer.outbox.length, 1);
  assert.equal(mailer.outbox[0].to, "ap@example.com");
  assert.match(mailer.outbox[0].text, /p@example\.com/);
  // Saving the same address again sends nothing new.
  await post("/settings/finance", { email: "ap@example.com", name: "AP team" });
  assert.equal(mailer.outbox.length, 1);
  assert.equal((await User.findById(user._id)).financeContact.name, "AP team");
});

test("a bad finance address is refused and an empty one clears the contact", async (t) => {
  const { post, User, user } = await signedIn(t);
  for (const email of ["not-an-email", 'a"b@example.com', "a@b.com; x@evil.example", "<a@b.com>"]) {
    const res = await post("/settings/finance", { email });
    assert.equal(res.status, 400, email);
    assert.match(await res.text(), /valid email address/);
  }
  assert.equal((await User.findById(user._id)).financeContact?.email, undefined);
  await post("/settings/finance", { email: "ap@example.com" });
  const res = await post("/settings/finance", { email: "" });
  assert.equal(res.headers.get("location"), "/settings/finance?saved=1");
  assert.equal((await User.findById(user._id)).financeContact?.email, undefined);
});
