/**
 * Runs queued "did it reach us?" checks in the background, one account at a time, one
 * message-trace sweep for all of that account's queued lookalikes. Results are counts only.
 * When a check finds more recipients, replies or clicks than the last one, it writes a
 * `mail_reached` event (alerts are sent for events).
 */
const ReachCheck = require("../../models/reachCheck");
const M365Connection = require("../../models/m365Connection");
const Event = require("../../models/event");
const { open } = require("../../lib/secret-box");
const { isHostname } = require("./clicks");
const { createGraphReach } = require("./index");
const logger = require("../../logger");

const SECRET_PURPOSE = "m365-client-secret";
const STALE_MS = 30 * 60_000;
const KNOWN_ERRORS = new Set([
  "unauthorized",
  "forbidden",
  "throttled",
  "bad_link",
  "too_much_mail",
  "failed",
]);

/** @type {(conn: { tenantId: string, clientId: string, clientSecret: string, clicks: boolean }) => any} */
let sourceFactory = (conn) => createGraphReach(conn);
const setSourceFactory = (fn) => {
  sourceFactory = fn;
};
const resetSourceFactory = () => {
  sourceFactory = (conn) => createGraphReach(conn);
};

/** The short code of a source error; anything unknown is "failed". */
const codeOf = (err) => {
  const c = /** @type {any} */ (err)?.code;
  return KNOWN_ERRORS.has(c) ? c : "failed";
};

/** The source for one set of credentials (tests swap the factory). */
const sourceFor = (creds) => sourceFactory(creds);

/** A check left running this long belongs to a process that died. */
const isStale = (check, now = Date.now()) =>
  check.status === "running" &&
  (!check.startedAt || now - new Date(check.startedAt).getTime() > STALE_MS);

const busy = (check) =>
  check && (check.status === "queued" || (check.status === "running" && !isStale(check)));

/** Queue a check for one sighting; a check already waiting or running is left alone. */
async function requestCheck({ userId, sighting }) {
  const existing = await ReachCheck.findOne({ sightingId: sighting._id });
  if (busy(existing)) return existing;
  return ReachCheck.findOneAndUpdate(
    { sightingId: sighting._id },
    {
      $set: {
        userId,
        domainId: sighting.domainId,
        lookalike: sighting.lookalike,
        status: "queued",
        requestedAt: new Date(),
      },
      $unset: { error: 1, startedAt: 1, finishedAt: 1 },
    },
    { upsert: true, new: true }
  );
}

/** Load the connection and open its secret, or return an error code. */
async function connectionFor(userId) {
  const conn = await M365Connection.findOne({ userId });
  if (!conn) return { error: "no_connection" };
  try {
    const clientSecret = open(conn.secretBox, SECRET_PURPOSE);
    return {
      conn,
      creds: {
        tenantId: conn.tenantId,
        clientId: conn.clientId,
        clientSecret,
        clicks: Boolean(conn.clicks),
      },
    };
  } catch {
    return { conn, error: "secret_unreadable" };
  }
}

const fail = (ids, error) =>
  ReachCheck.updateMany(
    { _id: { $in: ids } },
    { $set: { status: "failed", error, finishedAt: new Date() } }
  );

/** Claim and run every queued check of one account once. */
async function runOnce(userId) {
  const queued = await ReachCheck.find({ userId, status: "queued" }).lean();
  if (!queued.length) return 0;
  const ids = queued.map((c) => c._id);
  await ReachCheck.updateMany(
    { _id: { $in: ids }, status: "queued" },
    { $set: { status: "running", startedAt: new Date() } }
  );

  const bad = queued.filter((c) => !isHostname(c.lookalike));
  if (bad.length)
    await fail(
      bad.map((c) => c._id),
      "invalid_domain"
    );
  const checks = queued.filter((c) => isHostname(c.lookalike));
  if (!checks.length) return queued.length;

  const { conn, creds, error } = await connectionFor(userId);
  if (error) {
    await fail(
      checks.map((c) => c._id),
      error
    );
    return queued.length;
  }

  const domains = [...new Set(checks.map((c) => c.lookalike))];
  let result;
  try {
    result = await sourceFor(creds).check(domains);
  } catch (err) {
    const code = codeOf(err);
    logger.warn({ userId: String(userId), code }, "reach check failed");
    await fail(
      checks.map((c) => c._id),
      code
    );
    await M365Connection.updateOne(
      { _id: conn._id },
      { $set: { lastError: code, lastErrorAt: new Date() } }
    );
    return queued.length;
  }
  await M365Connection.updateOne({ _id: conn._id }, { $unset: { lastError: 1, lastErrorAt: 1 } });

  for (const c of checks) {
    const mail = result.mail.get(c.lookalike);
    const clicks = !result.clicks
      ? undefined
      : result.clicks.available
        ? { available: true, ...result.clicks.byDomain.get(c.lookalike) }
        : { available: false, error: result.clicks.error };
    await ReachCheck.updateOne(
      { _id: c._id },
      {
        $set: { status: "done", finishedAt: new Date(), mail, ...(clicks ? { clicks } : {}) },
        $unset: { error: 1, ...(clicks ? {} : { clicks: 1 }) },
      }
    );
    await maybeEvent(c, mail, clicks);
  }
  return queued.length;
}

/** One event when this check shows more reach than the previous one. */
async function maybeEvent(prev, mail, clicks) {
  const was = {
    recipients: prev.mail?.recipients || 0,
    outbound: prev.mail?.outbound || 0,
    clicks: prev.clicks?.available ? prev.clicks.clicks || 0 : 0,
  };
  const now = {
    recipients: mail?.recipients || 0,
    outbound: mail?.outbound || 0,
    clicks: clicks?.available ? clicks.clicks || 0 : 0,
  };
  const grew =
    now.recipients > was.recipients || now.outbound > was.outbound || now.clicks > was.clicks;
  if (!grew) return;
  await Event.create({
    userId: prev.userId,
    domainId: prev.domainId,
    sightingId: prev.sightingId,
    kind: "mail_reached",
    severity: now.clicks > 0 || now.outbound > 0 ? "critical" : "high",
    payload: {
      lookalike: prev.lookalike,
      recipients: now.recipients,
      messages: mail?.messages || 0,
      outbound: now.outbound,
      clicks: now.clicks,
    },
  });
}

/** @type {Map<string, Promise<void>>} */
const draining = new Map();
const again = new Set();

/**
 * Run an account's queue until it is empty. A call while one is running asks it for one
 * more pass and returns the same promise, so awaiting it waits for this caller's check too.
 */
function drain(userId) {
  const key = String(userId);
  const running = draining.get(key);
  if (running) {
    again.add(key);
    return running;
  }
  const p = (async () => {
    try {
      do {
        again.delete(key);
        while ((await runOnce(userId)) > 0);
      } while (again.has(key));
    } finally {
      draining.delete(key);
    }
  })();
  draining.set(key, p);
  return p;
}

/** Start draining without waiting (routes call this after queueing). */
function kick(userId) {
  drain(userId).catch((err) =>
    logger.error({ err, userId: String(userId) }, "reach drain crashed")
  );
}

module.exports = {
  requestCheck,
  drain,
  kick,
  isStale,
  codeOf,
  sourceFor,
  setSourceFactory,
  resetSourceFactory,
  SECRET_PURPOSE,
  STALE_MS,
};
