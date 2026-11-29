const { env } = require("../../config");
const logger = require("../../logger");
const mailer = require("../../lib/mailer");
const { Event, Domain, User } = require("../../models");
const { sevRank } = require("../../lib/view-helpers");
const { supplierAlert } = require("./mail");

const DAY_MS = 24 * 3600_000;
const MAX_AGE_MS = 7 * DAY_MS; // older events are history, not alerts
const BATCH_LISTED = 20; // events listed in one mail; the rest are counted
const MAX_ATTEMPTS = 5;
const LOAD_LIMIT = 500;

/**
 * Mails supplier-domain events (`audience: "finance"`) to each account's finance contact.
 * Every tick: mark baseline, low and week-old events handled without mail; then one mail per
 * account for the rest. No contact: held. Failure: retried next tick, given up after
 * MAX_ATTEMPTS. Sends, then marks, so a crash in between resends once (at-least-once).
 * @param {{ intervalMs?: number, now?: () => Date, send?: (m: { to: string, subject: string, text: string, html?: string }) => Promise<unknown>, baseUrl?: string }} [opts]
 */
function createSupplierAlertJob({
  intervalMs = 60_000,
  now = () => new Date(),
  send = mailer.send,
  baseUrl = env.BASE_URL,
} = {}) {
  let timer = null;
  let running = null;

  async function skipQuiet(at) {
    await Event.updateMany(
      {
        audience: "finance",
        alertedAt: null,
        $or: [
          { at: { $lt: new Date(at.getTime() - MAX_AGE_MS) } },
          { severity: "low" },
          { "payload.baseline": true },
        ],
      },
      { $set: { alertedAt: at, "financeAlert.status": "skipped", "financeAlert.at": at } }
    );
  }

  async function deliver(user, events, domains, at) {
    const to = user.financeContact.email;
    const sorted = [...events].sort(
      (a, b) => sevRank(b.severity) - sevRank(a.severity) || +a.at - +b.at
    );
    const items = sorted.slice(0, BATCH_LISTED).map((e) => {
      const d = domains.get(String(e.domainId)) || {};
      return {
        supplier: d.name,
        supplierName: d.supplierName,
        lookalike: e.payload?.lookalike,
        kind: e.kind,
        severity: e.severity,
      };
    });
    const ids = events.map((e) => e._id);
    try {
      await send({
        to,
        ...supplierAlert({
          items,
          more: sorted.length - items.length,
          link: `${baseUrl}/suppliers`,
        }),
      });
    } catch (err) {
      const error = String(err?.message || err).slice(0, 200);
      logger.warn({ err: { message: error }, userId: String(user._id) }, "supplier alert failed");
      await Event.updateMany(
        { _id: { $in: ids } },
        { $inc: { "financeAlert.attempts": 1 }, $set: { "financeAlert.error": error } }
      );
      await Event.updateMany(
        { _id: { $in: ids }, "financeAlert.attempts": { $gte: MAX_ATTEMPTS } },
        { $set: { alertedAt: at, "financeAlert.status": "failed", "financeAlert.at": at } }
      );
      await User.updateOne(
        { _id: user._id },
        { $set: { "financeContact.lastError": error, "financeContact.lastErrorAt": at } }
      );
      return;
    }
    await Event.updateMany(
      { _id: { $in: ids } },
      {
        $set: {
          alertedAt: at,
          "financeAlert.status": "sent",
          "financeAlert.to": to,
          "financeAlert.at": at,
        },
        $inc: { "financeAlert.attempts": 1 },
        $unset: { "financeAlert.error": 1 },
      }
    );
    await User.updateOne(
      { _id: user._id },
      {
        $set: { "financeContact.lastSentAt": at },
        $unset: { "financeContact.lastError": 1, "financeContact.lastErrorAt": 1 },
      }
    );
  }

  async function run() {
    const at = now();
    await skipQuiet(at);
    // Only accounts with a contact, so held events never crowd out deliverable ones.
    const users = await User.find({ "financeContact.email": { $exists: true, $ne: null } })
      .select("financeContact")
      .lean();
    if (!users.length) return;
    const events = await Event.find({
      audience: "finance",
      alertedAt: null,
      userId: { $in: users.map((u) => u._id) },
    })
      .sort({ at: 1 })
      .limit(LOAD_LIMIT)
      .lean();
    if (!events.length) return;
    const domains = new Map(
      (
        await Domain.find({ _id: { $in: [...new Set(events.map((e) => e.domainId))] } })
          .select("name supplierName")
          .lean()
      ).map((d) => [String(d._id), d])
    );
    const byUser = new Map();
    for (const e of events) {
      const k = String(e.userId);
      if (!byUser.has(k)) byUser.set(k, []);
      byUser.get(k).push(e);
    }
    for (const user of users) {
      const list = byUser.get(String(user._id));
      if (list) await deliver(user, list, domains, at);
    }
  }

  /** One pass. A tick while another runs waits for that one instead of starting a second. */
  function tick() {
    running ||= run()
      .catch((err) => logger.error({ err }, "supplier alert tick failed"))
      .finally(() => {
        running = null;
      });
    return running;
  }

  return {
    tick,
    start() {
      if (timer) return;
      timer = setInterval(tick, intervalMs);
      timer.unref();
    },
    async stop() {
      if (timer) clearInterval(timer);
      timer = null;
      if (running) await running;
    },
  };
}

module.exports = { createSupplierAlertJob, BATCH_LISTED, MAX_ATTEMPTS, MAX_AGE_MS };
