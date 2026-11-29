require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withBlockingDb, seed } = require("./helpers/blocking");
const mailer = require("../src/lib/mailer");
const svc = require("../src/services/blocking/service");

const NOW = new Date("2026-11-29T12:00:00Z");
const HOUR = 3600_000;
const DAY = 24 * HOUR;

beforeEach(() => mailer._reset());

test("a confirmed open sighting becomes a pending entry with a warning email and an audit row", async (t) => {
  const m = await withBlockingDb(t);
  const { user, sighting } = await seed(m);
  const r = await svc.confirmBlock(
    user,
    { sightingId: String(sighting._id), days: 30, confirmed: true },
    { now: NOW }
  );
  assert.equal(r.ok, true);
  const e = await m.BlockEntry.findById(r.entry._id);
  assert.equal(e.status, "pending");
  assert.equal(e.host, "acme-c0rp.com");
  assert.equal(e.activateAt.getTime(), NOW.getTime() + 24 * HOUR);
  assert.equal(e.expiresAt.getTime(), e.activateAt.getTime() + 30 * DAY);
  const audit = await m.BlockAudit.find({ userId: user._id });
  assert.deepEqual(
    audit.map((a) => a.action),
    ["confirm"]
  );
  assert.equal(audit[0].actor, "user");
  assert.equal(mailer.outbox.length, 1);
  assert.match(mailer.outbox[0].subject, /acme-c0rp\.com/);
  assert.match(mailer.outbox[0].text, /2026-11-30 12:00 UTC/);
});

test("without the confirmation box nothing is created", async (t) => {
  const m = await withBlockingDb(t);
  const { user, sighting } = await seed(m);
  const r = await svc.confirmBlock(
    user,
    { sightingId: String(sighting._id), days: 30, confirmed: false },
    { now: NOW }
  );
  assert.deepEqual(r, { ok: false, reason: "not_confirmed" });
  assert.equal(await m.BlockEntry.countDocuments(), 0);
});

test("dismissed or ignored sightings and other users' sightings are refused", async (t) => {
  const m = await withBlockingDb(t);
  const { user, sighting } = await seed(m);
  const other = await seed(m, { email: "o@example.com", lookalike: "acme-corp.co" });
  for (const state of ["dismissed", "ignored"]) {
    await m.Sighting.updateOne({ _id: sighting._id }, { state });
    const r = await svc.confirmBlock(
      user,
      { sightingId: String(sighting._id), days: 30, confirmed: true },
      { now: NOW }
    );
    assert.deepEqual(r, { ok: false, reason: "sighting_closed" }, state);
  }
  const r = await svc.confirmBlock(
    user,
    { sightingId: String(other.sighting._id), days: 30, confirmed: true },
    { now: NOW }
  );
  assert.deepEqual(r, { ok: false, reason: "not_found" });
  const bad = await svc.confirmBlock(
    user,
    { sightingId: "nope", days: 30, confirmed: true },
    { now: NOW }
  );
  assert.deepEqual(bad, { ok: false, reason: "not_found" });
  assert.equal(await m.BlockEntry.countDocuments(), 0);
});

test("own and partner domains are refused even when a sighting names them", async (t) => {
  const m = await withBlockingDb(t);
  const { user, domain } = await seed(m);
  const ownish = await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "vpn.acme-corp.com",
  });
  let r = await svc.confirmBlock(
    user,
    { sightingId: String(ownish._id), days: 30, confirmed: true },
    { now: NOW }
  );
  assert.deepEqual(r, { ok: false, reason: "own_domain" });
  const partner = await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-corp-partner.com",
  });
  await svc.setPartners(user, "acme-corp-partner.com", { now: NOW });
  r = await svc.confirmBlock(
    user,
    { sightingId: String(partner._id), days: 30, confirmed: true },
    { now: NOW }
  );
  assert.deepEqual(r, { ok: false, reason: "partner_domain" });
});

test("expiry outside 1 to 90 days, a foreign URL and a duplicate are refused", async (t) => {
  const m = await withBlockingDb(t);
  const { user, sighting } = await seed(m);
  const id = String(sighting._id);
  assert.equal(
    (await svc.confirmBlock(user, { sightingId: id, days: 91, confirmed: true }, { now: NOW }))
      .reason,
    "invalid_days"
  );
  assert.equal(
    (
      await svc.confirmBlock(
        user,
        { sightingId: id, days: 30, url: "https://acme-corp.com/x", confirmed: true },
        { now: NOW }
      )
    ).reason,
    "invalid_url"
  );
  const ok = await svc.confirmBlock(
    user,
    { sightingId: id, days: 30, url: "https://acme-c0rp.com/login", confirmed: true },
    { now: NOW }
  );
  assert.equal(ok.entry.url, "https://acme-c0rp.com/login");
  assert.equal(
    (await svc.confirmBlock(user, { sightingId: id, days: 30, confirmed: true }, { now: NOW }))
      .reason,
    "duplicate"
  );
  // the unique index holds even if the check above is raced
  await assert.rejects(
    m.BlockEntry.create({ ...ok.entry.toObject(), _id: undefined }),
    (err) => err.code === 11000
  );
});

test("the warning period is at least an hour and a failed warning email is recorded, not thrown", async (t) => {
  const m = await withBlockingDb(t);
  const { user, sighting } = await seed(m);
  assert.equal(await svc.setWarnHours(user, 0, { now: NOW }), "invalid_hours");
  assert.equal(await svc.setWarnHours(user, 1, { now: NOW }), "ok");
  mailer.setTransport({ sendMail: async () => Promise.reject(new Error("smtp down")) });
  t.after(() => mailer.setTransport(null));
  const r = await svc.confirmBlock(
    user,
    { sightingId: String(sighting._id), days: 7, confirmed: true },
    { now: NOW }
  );
  assert.equal(r.ok, true);
  assert.equal(r.mailFailed, true);
  assert.equal(r.entry.activateAt.getTime(), NOW.getTime() + HOUR);
  const actions = (await m.BlockAudit.find({ userId: user._id }).sort({ at: 1, _id: 1 })).map(
    (a) => a.action
  );
  assert.deepEqual(actions, ["warn_hours", "confirm", "warn_mail_failed"]);
});

test("a stale document cannot reopen or re-close an entry another request already closed", async (t) => {
  const m = await withBlockingDb(t);
  const { user, sighting } = await seed(m);
  const { entry } = await svc.confirmBlock(
    user,
    { sightingId: String(sighting._id), days: 30, confirmed: true },
    { now: NOW }
  );
  const stale = await m.BlockEntry.findById(entry._id);
  assert.equal(await svc.cancelBlock(user, String(entry._id), { now: NOW }), "ok");
  assert.equal(await svc.close(stale, "expired", "system", "expire", NOW), false);
  assert.equal(await svc.renewBlock(user, String(entry._id), 30, { now: NOW }), "not_live");
  const e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.removedReason, "cancelled");
  assert.equal(await m.BlockAudit.countDocuments({ action: "expire" }), 0);
});

test("cancel, remove and renew change only the caller's entries and are audited", async (t) => {
  const m = await withBlockingDb(t);
  const { user, sighting } = await seed(m);
  const other = await seed(m, { email: "o@example.com" });
  const { entry } = await svc.confirmBlock(
    user,
    { sightingId: String(sighting._id), days: 30, confirmed: true },
    { now: NOW }
  );

  assert.equal(await svc.cancelBlock(other.user, String(entry._id), { now: NOW }), "not_found");
  assert.equal(await svc.renewBlock(user, String(entry._id), 60, { now: NOW }), "ok");
  let e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.expiresAt.getTime(), e.activateAt.getTime() + 60 * DAY);
  assert.equal(await svc.renewBlock(user, String(entry._id), 120, { now: NOW }), "invalid_days");

  assert.equal(await svc.removeBlock(user, String(entry._id), { now: NOW }), "not_active");
  assert.equal(await svc.cancelBlock(user, String(entry._id), { now: NOW }), "ok");
  e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.status, "removed");
  assert.equal(e.removedReason, "cancelled");
  assert.equal(await svc.cancelBlock(user, String(entry._id), { now: NOW }), "not_pending");

  await m.BlockEntry.updateOne(
    { _id: entry._id },
    { status: "active", liveHost: entry.host, $unset: { removedReason: 1, removedAt: 1 } }
  );
  assert.equal(await svc.removeBlock(user, String(entry._id), { now: NOW }), "ok");
  e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.removedReason, "removed");
  const actions = (await m.BlockAudit.find({ userId: user._id }).sort({ at: 1, _id: 1 })).map(
    (a) => a.action
  );
  assert.deepEqual(actions, ["confirm", "renew", "cancel", "remove"]);
});

test("adding a partner removes pending and active blocks it now covers", async (t) => {
  const m = await withBlockingDb(t);
  const { user, sighting } = await seed(m);
  const { entry } = await svc.confirmBlock(
    user,
    { sightingId: String(sighting._id), days: 30, confirmed: true },
    { now: NOW }
  );
  const r = await svc.setPartners(user, "fabrikam.com\nACME-C0RP.com, not a domain", { now: NOW });
  assert.deepEqual(r.invalid, ["not a domain"]);
  assert.deepEqual(r.partners, ["fabrikam.com", "acme-c0rp.com"]);
  assert.equal(r.overflow, 0);
  const e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.status, "removed");
  assert.equal(e.removedReason, "guard:partner_domain");
  const actions = (await m.BlockAudit.find({ userId: user._id }).sort({ at: 1, _id: 1 })).map(
    (a) => a.action
  );
  assert.deepEqual(actions, ["confirm", "partners", "guard_remove"]);
});

test("a tenant binds to one account only; the feed token is stored hashed", async (t) => {
  const m = await withBlockingDb(t);
  const { user } = await seed(m);
  const other = await seed(m, { email: "o@example.com" });
  assert.equal(await svc.setDefenderEnabled(user, true, { now: NOW }), "no_tenant");
  assert.equal(await svc.bindTenant(user, "contoso", { now: NOW }), "invalid_tenant");
  const tid = "8f2b1c6e-1a2b-4c3d-9e8f-0a1b2c3d4e5f";
  assert.equal(await svc.bindTenant(user, tid.toUpperCase(), { now: NOW }), "ok");
  assert.equal(await svc.bindTenant(other.user, tid, { now: NOW }), "tenant_taken");
  // the unique index holds even if the check is raced
  await assert.rejects(
    m.BlockConfig.updateOne(
      { userId: other.user._id },
      { $set: { "defender.tenantId": tid } },
      { upsert: true }
    ),
    (err) => err.code === 11000
  );
  let cfg = await m.BlockConfig.findOne({ userId: user._id });
  assert.equal(cfg.defender.tenantId, tid);
  assert.equal(cfg.defender.enabled, false, "binding never turns pushing on");
  assert.equal(await svc.setDefenderEnabled(user, true, { now: NOW }), "ok");
  assert.equal((await m.BlockConfig.findOne({ userId: user._id })).defender.enabled, true);
  await svc.unbindTenant(user, { now: NOW });
  cfg = await m.BlockConfig.findOne({ userId: user._id });
  assert.equal(cfg.defender.tenantId, undefined);
  assert.equal(cfg.defender.enabled, false);
  assert.equal(await svc.bindTenant(other.user, tid, { now: NOW }), "ok", "free again");

  const token = await svc.rotateFeedToken(user, { now: NOW });
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  const stored = await m.BlockConfig.findOne({ userId: user._id });
  assert.notEqual(stored.feed.tokenHash, token);
  assert.equal(String((await svc.findByFeedToken(token)).userId), String(user._id));
  assert.equal(await svc.findByFeedToken("x".repeat(43)), null);
  const token2 = await svc.rotateFeedToken(user, { now: NOW });
  assert.equal(await svc.findByFeedToken(token), null, "old token stops working");
  assert.ok(await svc.findByFeedToken(token2));
});

test("more than 50 partners reports the overflow", async (t) => {
  const m = await withBlockingDb(t);
  const { user } = await seed(m);
  const list = Array.from({ length: 53 }, (_, i) => `partner${i}.example`).join("\n");
  const r = await svc.setPartners(user, list, { now: NOW });
  assert.equal(r.partners.length, 50);
  assert.equal(r.overflow, 3);
});

test("account deletion keeps only tombstones of entries whose indicators are still live", async (t) => {
  const m = await withBlockingDb(t);
  const { user, sighting, domain } = await seed(m);
  const s2 = await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-corp.net",
  });
  const a = (
    await svc.confirmBlock(
      user,
      { sightingId: String(sighting._id), days: 30, confirmed: true },
      { now: NOW }
    )
  ).entry;
  await svc.confirmBlock(
    user,
    { sightingId: String(s2._id), days: 30, confirmed: true },
    { now: NOW }
  );
  await m.BlockEntry.updateOne(
    { _id: a._id },
    {
      $set: {
        status: "active",
        "defender.live": true,
        "defender.tenantId": "t",
        "defender.domainIndicatorId": "7",
      },
    }
  );
  await svc.releaseAccount(user._id, { now: NOW });
  const left = await m.BlockEntry.find({});
  assert.equal(left.length, 1);
  assert.equal(left[0].status, "removed");
  assert.equal(left[0].removedReason, "account_deleted");
  assert.equal(await m.BlockAudit.countDocuments(), 0);
  assert.equal(await m.BlockConfig.countDocuments(), 0);
});
