const TakedownCase = require("../../models/takedownCase");
const TakedownSettings = require("../../models/takedownSettings");
const User = require("../../models/user");
const Sighting = require("../../models/sighting");
const channels = require("./channels");

const H = 3600_000;
const RECURRENCE_DAYS = 90;
const ACTIVE = new Set(["draft", "sent", "acknowledged"]);
/** A report still waiting on someone: not answered, and its round not closed by a removal. */
const inFlight = (r) => ACTIVE.has(r.status) && !r.resolvedAt;
const REGISTRAR_CHANNELS = new Set(["netbeacon"]);
const ICANN_WAIT_MS = 24 * H;

/** ICANN Compliance handles gTLDs only; every two-letter ASCII TLD is a country code. */
const isCcTld = (name) => /\.[a-z]{2}\.?$/i.test(name);

/** Throw a coded error the routes turn into a notice. */
function fail(code) {
  const err = new Error(code);
  // @ts-ignore - a plain tag the routes read
  err.code = code;
  throw err;
}

const isCloudflare = (sighting) =>
  (sighting?.dns?.ns || []).some((n) => /\.ns\.cloudflare\.com\.?$/i.test(n));

/**
 * Contacts in escalation order. Netcraft first (it notifies hosts and registrars itself and
 * feeds browser blocklists), the registrar through NetBeacon next, APWG last. A site whose
 * name servers are Cloudflare's gets Cloudflare's abuse desk ahead of everything.
 */
function defaultLadder(sighting) {
  return [...(isCloudflare(sighting) ? ["cloudflare"] : []), "netcraft", "netbeacon", "apwg"];
}

function urlOf(sighting) {
  const host = sighting.http?.finalHost || sighting.lookalike;
  return `http://${host}/`;
}

function evidenceOf(sighting) {
  const dns = sighting.dns || {};
  const http = sighting.http || {};
  return {
    registrar: sighting.rdap?.registrar,
    registeredAt: sighting.rdap?.registeredAt,
    a: dns.a || [],
    ns: dns.ns || [],
    mx: dns.mx || [],
    certIssuer: sighting.cert?.issuer,
    certNotBefore: sighting.cert?.notBefore,
    pageStatus: http.status,
    pageTitle: http.title,
    finalHost: http.finalHost,
    hasPasswordForm: Boolean(http.hasPasswordForm),
    brandTermFound: Boolean(http.brandTermFound),
    similarity: sighting.similarity,
    firstSeenAt: sighting.firstSeenAt,
  };
}

function log(c, kind, note, now) {
  c.timeline.push({ at: now, kind, note });
}

/** Load the user and their takedown settings: what report text and adapters need. */
async function contextFor(userId) {
  const [user, settings] = await Promise.all([
    User.findById(userId).lean(),
    TakedownSettings.findOne({ userId }).lean(),
  ]);
  return { user, settings };
}

/**
 * Add a draft for one channel. A channel with a draft, sent or acknowledged report already has
 * one in flight, so it gets no second. Nothing is sent here.
 */
/** @param {any} c @param {string} channelId @param {{ ctx: any, now?: Date, reason?: string }} opts */
async function prepareReport(c, channelId, { ctx, now = new Date(), reason = "manual" }) {
  const channel = channels.get(channelId);
  if (!channel) fail("unknown_channel");
  if (c.reports.some((r) => r.channel === channelId && inFlight(r))) fail("already_prepared");
  const prepared = channel.prepare(c, ctx);
  c.reports.push({
    channel: channelId,
    mode: channel.canSubmit(ctx.settings) ? "api" : "manual",
    status: "draft",
    reason,
    preparedAt: now,
    ...prepared,
  });
  log(c, "prepared", `${channel.label} report prepared (${reason.replace("_", " ")})`, now);
  await c.save();
  return c.reports[c.reports.length - 1];
}

/**
 * Open a case for a sighting and prepare the first rung's draft. One open or watched case per
 * sighting; a closed one can be followed by a new case.
 */
async function openCase({ user, domain, sighting, ctx, ladder, followUpHours, now = new Date() }) {
  if (await TakedownCase.exists({ sightingId: sighting._id, state: { $in: ["open", "removed"] } }))
    fail("case_exists");
  const rungs = (ladder && ladder.length ? ladder : defaultLadder(sighting)).filter(
    (id) => channels.get(id) && id !== "icann"
  );
  if (!rungs.length) fail("no_channels");
  const c = new TakedownCase({
    userId: user._id,
    domainId: domain._id,
    sightingId: sighting._id,
    lookalike: sighting.lookalike,
    protectedDomain: domain.name,
    url: urlOf(sighting),
    ladder: rungs,
    rung: 0,
    followUpHours: followUpHours || ctx.settings?.followUpHours || 48,
    detectedAt: sighting.firstSeenAt,
    openedAt: now,
    evidence: evidenceOf(sighting),
  });
  log(c, "opened", `Case opened for ${sighting.lookalike}`, now);
  await prepareReport(c, rungs[0], { ctx, now, reason: "first" });
  return c;
}

function findReport(c, reportId) {
  const r = c.reports.id(reportId);
  if (!r) fail("not_found");
  return r;
}

/**
 * A person confirmed the (possibly edited) text. An API channel with its key set submits it
 * through its adapter; any other channel is recorded as sent by hand.
 */
/** @param {any} c @param {any} reportId @param {{ ctx: any, now?: Date, subject?: string, body?: string, fetchImpl?: any, manual?: boolean }} opts */
async function confirmReport(
  c,
  reportId,
  { ctx, now = new Date(), subject, body, fetchImpl, manual = false }
) {
  const r = findReport(c, reportId);
  if (r.status !== "draft") fail("not_draft");
  if (r.channel === "icann") {
    // ICANN asks for reasonable time after the registrar report, and never the same day.
    const reg = c.reports.find((x) => REGISTRAR_CHANNELS.has(x.channel) && x.sentAt);
    if (!reg || now.getTime() - new Date(reg.sentAt).getTime() < ICANN_WAIT_MS) fail("too_soon");
  }
  if (typeof subject === "string" && subject.trim()) r.subject = subject.trim();
  if (typeof body === "string" && body.trim()) r.body = body.trim();
  const channel = channels.get(r.channel);
  if (!manual && channel.canSubmit(ctx.settings)) {
    try {
      const out = await channel.submit(c, r, { ...ctx, fetchImpl });
      r.externalId = out.externalId;
      if (out.note) r.note = out.note;
      r.mode = "api";
      r.error = undefined;
    } catch (err) {
      r.error = String(err.message || err).slice(0, 300);
      log(c, "submit_failed", `${channel.label}: ${r.error}`, now);
      await c.save();
      fail("submit_failed");
    }
  } else {
    r.mode = "manual";
  }
  r.status = "sent";
  r.sentAt = now;
  if (!c.firstReportAt) c.firstReportAt = now;
  const idx = c.ladder.indexOf(r.channel);
  if (idx > c.rung) c.rung = idx;
  log(c, "sent", `${channel.label} report ${r.mode === "api" ? "submitted" : "sent by hand"}`, now);
  await c.save();
  return r;
}

/** Hours from the first report of this round to the removal; null while not removed. */
function timeToTakedownHours(c) {
  if (!c.removedAt || !c.firstReportAt) return null;
  return Math.round(((c.removedAt - c.firstReportAt) / H) * 10) / 10;
}

/** The site is down: record the takedown time and watch for 90 days. */
/** @param {any} c @param {{ now?: Date, sighting?: any, note?: string }} [opts] */
async function markRemoved(c, { now = new Date(), sighting = null, note } = {}) {
  if (c.state !== "open") fail("not_open");
  c.state = "removed";
  c.removedAt = now;
  // The round is over: unsent drafts are dropped, reports in flight stop their timers.
  for (const r of c.reports) {
    if (r.status === "draft") r.status = "discarded";
    else if (inFlight(r)) {
      r.resolvedAt = now;
      r.followedUpAt ||= now;
    }
  }
  c.recurrenceUntil = new Date(now.getTime() + RECURRENCE_DAYS * 24 * H);
  c.removals.push({
    at: now,
    hours: timeToTakedownHours(c),
    resolves: Boolean(sighting?.dns?.resolves),
    status: sighting?.http?.status,
  });
  log(c, "removed", note || "Site confirmed down; 90-day recurrence watch started", now);
  await c.save();
}

/** ICANN complaint against a registrar that did not act. Needs a registrar report first. */
/** @param {any} c @param {{ ctx: any, now?: Date, reason?: string }} opts */
async function escalate(c, { ctx, now = new Date(), reason = "escalation" }) {
  const reported = c.reports.some(
    (r) => REGISTRAR_CHANNELS.has(r.channel) && r.sentAt && r.status !== "discarded"
  );
  if (isCcTld(c.lookalike)) fail("cctld");
  if (!reported) fail("registrar_not_reported");
  if (c.reports.some((r) => r.channel === "icann" && r.status !== "discarded"))
    fail("already_prepared");
  return prepareReport(c, "icann", { ctx, now, reason });
}

/** Move to the next contact, or escalate when the ladder is done. */
async function advanceLadder(c, { ctx, now, reason }) {
  for (let next = c.rung + 1; next < c.ladder.length; next += 1) {
    const id = c.ladder[next];
    if (c.reports.some((r) => r.channel === id && inFlight(r))) continue;
    c.rung = next;
    return prepareReport(c, id, { ctx, now, reason });
  }
  c.rung = c.ladder.length;
  try {
    return await escalate(c, { ctx, now });
  } catch (err) {
    if (!["registrar_not_reported", "already_prepared", "cctld"].includes(err.code)) throw err;
    log(c, "ladder_done", "Every contact on the list has had the report", now);
    await c.save();
    return null;
  }
}

/** acknowledged / removed / refused, set by a person reading the reply. */
/** @param {any} c @param {any} reportId @param {string} status @param {{ ctx?: any, now?: Date, note?: string }} [opts] */
async function setReportStatus(c, reportId, status, { ctx, now = new Date(), note } = {}) {
  const r = findReport(c, reportId);
  const label = channels.get(r.channel)?.label || r.channel;
  if (status === "discarded") {
    if (r.status !== "draft") fail("not_draft");
    r.status = "discarded";
    log(c, "discarded", `${label} draft discarded`, now);
    await c.save();
    return;
  }
  if (!["sent", "acknowledged"].includes(r.status)) fail("not_sent");
  if (!["acknowledged", "removed", "refused"].includes(status)) fail("bad_status");
  if (status === "acknowledged" && r.status === "acknowledged") fail("bad_status");
  r.status = status;
  if (note) r.note = String(note).slice(0, 500);
  if (status === "acknowledged") r.acknowledgedAt = now;
  else r.resolvedAt = now;
  log(c, status, `${label}: ${status}${note ? ` (${r.note})` : ""}`, now);
  if (status === "removed" && c.state === "open") {
    const sighting = await Sighting.findById(c.sightingId).lean();
    await markRemoved(c, { now, sighting, note: `${label} removed the site` });
    return;
  }
  if (status === "refused" && c.state === "open" && !r.followedUpAt) {
    r.followedUpAt = now;
    if (r.channel === "icann") await c.save();
    else await advanceLadder(c, { ctx, now, reason: "refused" });
    return;
  }
  await c.save();
}

/** Ask an API channel how its report is doing and apply what it says. Reads, never sends. */
/** @param {any} c @param {any} reportId @param {{ ctx?: any, now?: Date, fetchImpl?: any }} [opts] */
async function refreshStatus(c, reportId, { ctx, now = new Date(), fetchImpl } = {}) {
  const r = findReport(c, reportId);
  const channel = channels.get(r.channel);
  if (!channel.checkStatus || r.mode !== "api" || !r.externalId) fail("no_status");
  if (!["sent", "acknowledged"].includes(r.status)) fail("not_sent");
  const out = await channel.checkStatus(c, r, { ...ctx, fetchImpl });
  const next = out.status === "acknowledged" && r.status === "acknowledged" ? null : out.status;
  if (next) return setReportStatus(c, reportId, next, { ctx, now, note: out.note });
  r.note = out.note;
  log(c, "status_checked", out.note, now);
  await c.save();
}

/** @param {any} c @param {{ now?: Date, reason?: string }} [opts] */
async function closeCase(c, { now = new Date(), reason = "closed_by_user" } = {}) {
  if (c.state === "closed") fail("already_closed");
  c.state = "closed";
  c.closedAt = now;
  c.closedReason = reason;
  log(c, "closed", reason === "watch_ended" ? "90 days without recurrence" : "Closed", now);
  await c.save();
}

/** A reply is overdue when N hours pass after sending (or after the acknowledgement). */
function overdue(c, r, now) {
  if (!["sent", "acknowledged"].includes(r.status) || r.followedUpAt) return false;
  const from = r.status === "acknowledged" ? r.acknowledgedAt : r.sentAt;
  return Boolean(from) && now.getTime() - new Date(from).getTime() >= c.followUpHours * H;
}

/**
 * For every open case whose current contact has not answered in time, prepare the next
 * contact's draft. Returns the number of follow-ups prepared. Sends nothing.
 */
async function tickFollowUps({ now = new Date() } = {}) {
  let n = 0;
  const open = await TakedownCase.find({ state: "open" });
  for (const c of open) {
    const current = c.ladder[c.rung];
    const r = [...c.reports].reverse().find((x) => x.channel === current);
    if (!r || !overdue(c, r, now)) continue;
    r.followedUpAt = now;
    const label = channels.get(r.channel)?.label || r.channel;
    log(c, "follow_up", `No removal from ${label} after ${c.followUpHours} h`, now);
    await advanceLadder(c, { ctx: await contextFor(c.userId), now, reason: "follow_up" });
    n += 1;
  }
  return n;
}

/**
 * Has the site come back since `removal`? A page answering 2xx/3xx fetched after the removal,
 * or, when the name had stopped resolving, the name resolving again.
 */
function siteBack(sighting, removal) {
  if (!sighting || sighting.inactive || !sighting.dns?.resolves) return false;
  const after = (d) => Boolean(d) && new Date(d).getTime() > new Date(removal.at).getTime();
  const status = sighting.http?.status;
  if (status >= 200 && status < 400 && after(sighting.http?.fetchedAt)) return true;
  return removal.resolves === false && after(sighting.lastSeenAt);
}

/** @param {any} c @param {{ ctx: any, now?: Date, note?: string }} opts */
async function reopenCase(c, { now = new Date(), ctx, note }) {
  c.state = "open";
  c.recurrences += 1;
  const last = c.removals[c.removals.length - 1];
  if (last) last.reopenedAt = now;
  c.removedAt = undefined;
  c.recurrenceUntil = undefined;
  c.firstReportAt = undefined;
  c.closedAt = undefined;
  c.closedReason = undefined;
  c.rung = 0;
  log(c, "reopened", note || "The site came back; case reopened", now);
  try {
    await prepareReport(c, c.ladder[0], { ctx, now, reason: "reopened" });
  } catch (err) {
    if (err.code !== "already_prepared") throw err;
    await c.save(); // that contact still has a report in flight
  }
}

/** Close quiet cases after 90 days; reopen those whose site came back. */
async function tickRecurrence({ now = new Date() } = {}) {
  let n = 0;
  const watched = await TakedownCase.find({ state: "removed" });
  for (const c of watched) {
    if (c.recurrenceUntil && c.recurrenceUntil.getTime() <= now.getTime()) {
      await closeCase(c, { now, reason: "watch_ended" });
      n += 1;
      continue;
    }
    const sighting = await Sighting.findById(c.sightingId).lean();
    const removal = c.removals[c.removals.length - 1] || { at: c.removedAt, resolves: true };
    if (siteBack(sighting, removal)) {
      await reopenCase(c, { now, ctx: await contextFor(c.userId) });
      n += 1;
    }
  }
  return n;
}

function median(xs) {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

/** Board numbers. Every removal counts, so a site taken down twice counts twice. */
function metrics(list) {
  const hours = list.flatMap((c) =>
    (c.removals || []).map((r) => r.hours).filter((h) => typeof h === "number")
  );
  return {
    open: list.filter((c) => c.state === "open").length,
    watching: list.filter((c) => c.state === "removed").length,
    closed: list.filter((c) => c.state === "closed").length,
    awaiting: list.reduce(
      (n, c) => n + (c.reports || []).filter((r) => r.status === "draft").length,
      0
    ),
    removals: hours.length,
    medianHours: median(hours),
    reopened: list.filter((c) => (c.removals || []).some((r) => r.reopenedAt)).length,
  };
}

module.exports = {
  RECURRENCE_DAYS,
  defaultLadder,
  contextFor,
  openCase,
  prepareReport,
  confirmReport,
  setReportStatus,
  markRemoved,
  escalate,
  closeCase,
  reopenCase,
  refreshStatus,
  isCcTld,
  tickFollowUps,
  tickRecurrence,
  siteBack,
  timeToTakedownHours,
  metrics,
};
