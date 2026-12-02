/**
 * Where triage rules and the owned/partner lists take effect: in the watch cycle right after
 * the diff, at once when a rule or list is saved, and in reverse when one is deleted.
 */
const { Sighting, Event, Rating, TriageRule, ListedDomain, Domain } = require("../../models");
const { firstMatch, listIndex, matchRule } = require("./rules");
const { sevRank } = require("../../lib/view-helpers");

const PREVIEW_ROWS = 100;
const key = (domainId, lookalike) => `${domainId}|${lookalike}`;

/** The customer's rules, list and confirmed sightings, loaded once per use. */
async function loadTriage(userId) {
  const [rules, listed, confirmed] = await Promise.all([
    TriageRule.find({ userId }).lean(),
    ListedDomain.find({ userId }, { name: 1, kind: 1 }).lean(),
    Rating.find({ userId, label: "confirmed" }, { domainId: 1, lookalike: 1 }).lean(),
  ]);
  return {
    rules,
    list: listIndex(listed),
    confirmed: new Set(confirmed.map((r) => key(r.domainId, r.lookalike))),
  };
}

/**
 * Only open sightings are hidden. Never one the customer confirmed, and never one they
 * reopened after a rule hid it (`suppressed` still set, state back to open).
 */
function hideable(s, domainId, triage) {
  return (
    s.state === "open" && !s.suppressed?.by && !triage.confirmed.has(key(domainId, s.lookalike))
  );
}

/**
 * Run after diffDomain: mark the upserts a rule or list covers as ignored and drop their
 * events. Mutates and returns the upserts.
 * @param {any} domain
 * @param {{ upserts: any[], events: any[] }} diffed
 * @param {{ now?: Date }} [opts]
 */
async function applyTriage(domain, { upserts, events }, { now = new Date() } = {}) {
  const triage = await loadTriage(domain.userId);
  if (!triage.rules.length && !triage.list.size) return { upserts, events, hidden: 0 };
  const hidden = new Set();
  for (const u of upserts) {
    if (!hideable(u, domain._id, triage)) continue;
    const why = firstMatch(triage, u, domain._id);
    if (!why) continue;
    u.state = "ignored";
    u.suppressed = { ...why, at: now };
    hidden.add(u.lookalike);
  }
  return {
    upserts,
    events: events.filter((e) => !e.lookalike || !hidden.has(e.lookalike)),
    hidden: hidden.size,
  };
}

/** Apply the current rules and list to the customer's open sightings. @returns count hidden */
async function hideOpen(userId, now = new Date()) {
  const triage = await loadTriage(userId);
  if (!triage.rules.length && !triage.list.size) return 0;
  const open = await Sighting.find({ userId, state: "open" }).lean();
  /** @type {any[]} */
  const ops = [];
  for (const s of open) {
    if (!hideable(s, s.domainId, triage)) continue;
    const why = firstMatch(triage, s, s.domainId);
    if (!why) continue;
    ops.push({
      updateOne: {
        filter: { _id: s._id, state: "open" },
        update: { $set: { state: "ignored", suppressed: { ...why, at: now } } },
      },
    });
  }
  if (ops.length) await Sighting.bulkWrite(ops, { ordered: false });
  return ops.length;
}

/** Reopen what a filter hid, forget the link on ones already reopened, re-run the rest. */
async function release(userId, filter) {
  const back = await Sighting.updateMany(
    { userId, state: "ignored", ...filter },
    { $set: { state: "open" }, $unset: { suppressed: 1 } }
  );
  await Sighting.updateMany({ userId, ...filter }, { $unset: { suppressed: 1 } });
  await hideOpen(userId);
  return back.modifiedCount;
}

/** After a rule is deleted. @returns count reopened */
function releaseRule(userId, ruleId) {
  return release(userId, { "suppressed.by": "rule", "suppressed.ruleId": ruleId });
}

/** After a list entry is deleted. @returns count reopened */
function releaseListed(userId, name) {
  return release(userId, {
    "suppressed.by": { $in: ["owned", "partner"] },
    "suppressed.value": name,
  });
}

/**
 * Replay a rule over every past sighting (any state) of the customer.
 * @param {any} userId
 * @param {{ field: string, value: string, domainId?: string|null }} rule
 */
async function previewRule(userId, rule) {
  const filter = { userId, ...(rule.domainId ? { domainId: rule.domainId } : {}) };
  const all = await Sighting.find(filter, {
    lookalike: 1,
    domainId: 1,
    severity: 1,
    state: 1,
    firstSeenAt: 1,
    dns: 1,
    rdap: 1,
  }).lean();
  const matches = all.filter((s) => matchRule(rule, s));
  const ids = matches.map((s) => s._id);
  const [counts, ratings, domains] = await Promise.all([
    ids.length
      ? Event.aggregate([
          { $match: { userId, sightingId: { $in: ids } } },
          { $group: { _id: "$sightingId", n: { $sum: 1 } } },
        ])
      : [],
    ids.length ? Rating.find({ sightingId: { $in: ids } }, { sightingId: 1, label: 1 }).lean() : [],
    Domain.find({ userId }, { name: 1 }).lean(),
  ]);
  const eventsBy = new Map(
    counts.map((c) => /** @type {[string, number]} */ ([String(c._id), c.n]))
  );
  const ratingBy = new Map(
    ratings.map((r) => /** @type {[string, string]} */ ([String(r.sightingId), r.label]))
  );
  const nameBy = new Map(domains.map((d) => [String(d._id), d.name]));
  const rows = matches
    .map((s) => ({
      ...s,
      domainName: nameBy.get(String(s.domainId)) || "",
      events: eventsBy.get(String(s._id)) || 0,
      rating: ratingBy.get(String(s._id)) || null,
    }))
    .sort(
      (a, b) =>
        Number(b.rating === "confirmed") - Number(a.rating === "confirmed") ||
        sevRank(b.severity) - sevRank(a.severity) ||
        b.events - a.events ||
        a.lookalike.localeCompare(b.lookalike)
    );
  return {
    total: matches.length,
    events: rows.reduce((n, r) => n + r.events, 0),
    openNow: rows.filter((r) => r.state === "open" && r.rating !== "confirmed").length,
    confirmed: rows.filter((r) => r.rating === "confirmed").length,
    rows: rows.slice(0, PREVIEW_ROWS),
  };
}

module.exports = { applyTriage, hideOpen, releaseRule, releaseListed, previewRule, loadTriage };
