const { Router } = require("express");
const { env } = require("../config");
const logger = require("../logger");
const { rateLimit } = require("../middleware/rate-limit");
const { StixObject, IntelFeed } = require("../models");
const feeds = require("../services/intel/feeds");
const { syncFeed } = require("../services/intel/feed-sync");

/**
 * Read-only TAXII 2.1 server (OASIS TAXII 2.1 OS). One API root; a token sees
 * exactly one collection, its owner's. Auth: Bearer token, or HTTP Basic with
 * the token as the password (Sentinel's TAXII connector sends username and password).
 */

const TAXII = "application/taxii+json;version=2.1";
const STIX = "application/stix+json;version=2.1";
const REALM = 'Basic realm="Threat Watcher TAXII", charset="UTF-8"';
const SYNC_MAX_AGE_MS = 5 * 60 * 1000;
const POLL_MARK_MS = 60 * 1000;
const LIMIT_DEFAULT = 100;
const LIMIT_MAX = 1000;
const ACCEPTABLE = new Set(["application/taxii+json", "application/json", "*/*", "application/*"]);

const apiRootUrl = () => `${env.BASE_URL.replace(/\/$/, "")}/taxii2/feed/`;

function send(res, status, body) {
  // res.end, not res.send: send would append "; charset=utf-8" to the TAXII media type.
  res.status(status);
  res.setHeader("Content-Type", TAXII);
  res.end(JSON.stringify(body));
}

function fail(res, status, title, description) {
  send(res, status, {
    title,
    ...(description ? { description } : {}),
    http_status: String(status),
  });
}

/** 406 unless Accept names TAXII 2.1 (or a version-less or wildcard form). */
function acceptCheck(req, res, next) {
  const header = req.headers.accept;
  if (!header) return next();
  const ok = String(header)
    .split(",")
    .some((part) => {
      const [type, ...params] = part.split(";").map((p) => p.trim().toLowerCase());
      if (!ACCEPTABLE.has(type)) return false;
      const version = params.find((p) => p.startsWith("version="));
      return type !== "application/taxii+json" || !version || version === "version=2.1";
    });
  if (ok) return next();
  return fail(res, 406, "Not acceptable", `This server answers with ${TAXII}.`);
}

/** Token from "Bearer <t>" or "Basic base64(user:<t>)". */
function presentedToken(header) {
  if (typeof header !== "string") return null;
  const [scheme, value] = header.trim().split(/\s+/, 2);
  if (!value) return null;
  if (/^bearer$/i.test(scheme)) return value;
  if (/^basic$/i.test(scheme)) {
    const decoded = Buffer.from(value, "base64").toString("utf8");
    const i = decoded.indexOf(":");
    if (i < 0) return null;
    return decoded.slice(i + 1) || decoded.slice(0, i);
  }
  return null;
}

async function authenticate(req, res, next) {
  try {
    const feed = await feeds.findByToken(presentedToken(req.headers.authorization));
    if (!feed) {
      res.set("WWW-Authenticate", REALM);
      return fail(
        res,
        401,
        "Authentication required",
        "Send the feed token as a Bearer token or as the Basic password."
      );
    }
    /** @type {any} */ (req).taxiiFeed = feed;
    return next();
  } catch (err) {
    return next(err);
  }
}

function readOnly(req, res, next) {
  if (req.method === "GET" || req.method === "HEAD") return next();
  res.set("Allow", "GET, HEAD");
  return fail(res, 405, "Method not allowed", "This collection is read-only.");
}

/** Re-sync the collection when the last sync is stale, so a poll is current without a push job. */
async function fresh(feed) {
  const now = new Date();
  if (!feed.syncedAt || now.getTime() - feed.syncedAt.getTime() > SYNC_MAX_AGE_MS) {
    await syncFeed(feed, { now });
  }
  if (
    !feed.taxii.lastPolledAt ||
    now.getTime() - feed.taxii.lastPolledAt.getTime() > POLL_MARK_MS
  ) {
    IntelFeed.updateOne({ _id: feed._id }, { $set: { "taxii.lastPolledAt": now } }).catch((err) =>
      logger.warn({ err: { message: err.message } }, "taxii poll mark failed")
    );
  }
}

function collectionOf(feed) {
  return {
    id: feed.taxii.collectionId,
    title: "Threat Watcher lookalike domains",
    description: "Lookalike domains of your protected domains, as STIX 2.1 indicators. TLP:AMBER.",
    can_read: true,
    can_write: false,
    media_types: [STIX],
  };
}

class BadRequest extends Error {}

/** @returns {any} the authenticated feed */
const feedOf = (req) => /** @type {any} */ (req).taxiiFeed;

/**
 * Raw URL parameters, repeated keys joined with commas. Express's default
 * parser would turn match[type] into a nested object.
 * @returns {Record<string, string>}
 */
function params(req) {
  const sp = new URL(req.originalUrl, "http://taxii.invalid").searchParams;
  /** @type {Record<string, string>} */
  const out = {};
  for (const key of new Set(sp.keys())) out[key] = sp.getAll(key).join(",");
  return out;
}

const list = (v) =>
  String(v)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

function parseTime(v, name) {
  const t = Date.parse(String(v));
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(String(v)) || isNaN(t)) {
    throw new BadRequest(`${name} must be a timestamp like 2026-01-01T00:00:00.000Z`);
  }
  return new Date(t);
}

function encodeNext(row) {
  return Buffer.from(JSON.stringify({ a: row.dateAdded.getTime(), i: row.stixId })).toString(
    "base64url"
  );
}

function decodeNext(v) {
  try {
    const { a, i } = JSON.parse(Buffer.from(String(v), "base64url").toString("utf8"));
    if (!Number.isFinite(a) || typeof i !== "string") throw new Error("shape");
    return { at: new Date(a), id: i };
  } catch {
    throw new BadRequest("next is not a cursor this server issued");
  }
}

/**
 * Mongo filter and limit from the TAXII URL parameters. We keep only the
 * latest version of each object, so first/last/all all mean that version.
 */
function filterFrom(feed, q, extra = {}) {
  /** @type {Record<string, any>} */
  const filter = { userId: feed.userId, ...extra };
  const and = [];
  if (q.added_after !== undefined)
    and.push({ dateAdded: { $gt: parseTime(q.added_after, "added_after") } });
  if (q["match[id]"] !== undefined) and.push({ stixId: { $in: list(q["match[id]"]) } });
  if (q["match[type]"] !== undefined) and.push({ type: { $in: list(q["match[type]"]) } });
  if (q["match[spec_version]"] !== undefined && !list(q["match[spec_version]"]).includes("2.1")) {
    and.push({ _id: null });
  }
  if (q["match[version]"] !== undefined) {
    const stamps = list(q["match[version]"]).filter((v) => !["first", "last", "all"].includes(v));
    if (stamps.length) {
      and.push({
        version: { $in: stamps.map((s) => parseTime(s, "match[version]").toISOString()) },
      });
    }
  }
  if (q.next !== undefined) {
    const c = decodeNext(q.next);
    and.push({ $or: [{ dateAdded: { $gt: c.at } }, { dateAdded: c.at, stixId: { $gt: c.id } }] });
  }
  if (and.length) filter.$and = and;
  let limit = LIMIT_DEFAULT;
  if (q.limit !== undefined) {
    limit = Number(q.limit);
    if (!Number.isInteger(limit) || limit < 1)
      throw new BadRequest("limit must be a positive integer");
    limit = Math.min(limit, LIMIT_MAX);
  }
  return { filter, limit };
}

async function page(feed, q, extra) {
  const { filter, limit } = filterFrom(feed, q, extra);
  const rows = await StixObject.find(filter)
    .sort({ dateAdded: 1, stixId: 1 })
    .limit(limit + 1)
    .lean();
  const more = rows.length > limit;
  const items = rows.slice(0, limit);
  return { items, more, next: more ? encodeNext(items[items.length - 1]) : undefined };
}

function dateHeaders(res, items) {
  if (!items.length) return;
  const times = items.map((r) => r.dateAdded.getTime());
  res.set("X-TAXII-Date-Added-First", new Date(Math.min(...times)).toISOString());
  res.set("X-TAXII-Date-Added-Last", new Date(Math.max(...times)).toISOString());
}

/** Wrap a handler: BadRequest → 400, anything else → 500 in TAXII form. */
const handle = (fn) => async (req, res) => {
  try {
    await fn(req, res);
  } catch (err) {
    if (err instanceof BadRequest) return fail(res, 400, "Bad request", err.message);
    logger.error({ err, reqId: req.id }, "taxii request failed");
    return fail(res, 500, "Server error");
  }
};

/** The caller's collection or a 404 (also for another customer's id: no existence leak). */
function ownCollection(req, res, next) {
  if (req.params.cid === feedOf(req).taxii.collectionId) return next();
  return fail(res, 404, "Collection not found");
}

const router = Router();
router.use(rateLimit({ max: 300, windowMs: 60_000, key: (req) => `taxii-ip:${req.ip}` }));
router.use(acceptCheck);
router.use(authenticate);
router.use(
  rateLimit({ max: 120, windowMs: 60_000, key: (req) => `taxii-feed:${feedOf(req)._id}` })
);
router.use(readOnly);

router.get("/", (req, res) =>
  send(res, 200, {
    title: "Threat Watcher TAXII",
    description: "Lookalike domain indicators for your protected domains.",
    default: apiRootUrl(),
    api_roots: [apiRootUrl()],
  })
);

router.get("/feed/", (req, res) =>
  send(res, 200, {
    title: "Threat Watcher",
    description: "One read-only collection per customer.",
    versions: [TAXII],
    max_content_length: 1048576,
  })
);

router.get("/feed/collections/", (req, res) =>
  send(res, 200, { collections: [collectionOf(feedOf(req))] })
);

router.get("/feed/collections/:cid/", ownCollection, (req, res) =>
  send(res, 200, collectionOf(feedOf(req)))
);

router.get(
  "/feed/collections/:cid/objects/",
  ownCollection,
  handle(async (req, res) => {
    await fresh(feedOf(req));
    const { items, more, next } = await page(feedOf(req), params(req));
    dateHeaders(res, items);
    send(res, 200, {
      more,
      ...(next ? { next } : {}),
      ...(items.length ? { objects: items.map((r) => r.object) } : {}),
    });
  })
);

router.get(
  "/feed/collections/:cid/objects/:oid/",
  ownCollection,
  handle(async (req, res) => {
    await fresh(feedOf(req));
    const { items, more, next } = await page(feedOf(req), params(req), { stixId: req.params.oid });
    if (
      !items.length &&
      !(await StixObject.exists({ userId: feedOf(req).userId, stixId: req.params.oid }))
    ) {
      return fail(res, 404, "Object not found");
    }
    dateHeaders(res, items);
    return send(res, 200, {
      more,
      ...(next ? { next } : {}),
      ...(items.length ? { objects: items.map((r) => r.object) } : {}),
    });
  })
);

router.get(
  "/feed/collections/:cid/objects/:oid/versions/",
  ownCollection,
  handle(async (req, res) => {
    await fresh(feedOf(req));
    const { items, more, next } = await page(feedOf(req), params(req), { stixId: req.params.oid });
    if (
      !items.length &&
      !(await StixObject.exists({ userId: feedOf(req).userId, stixId: req.params.oid }))
    ) {
      return fail(res, 404, "Object not found");
    }
    dateHeaders(res, items);
    return send(res, 200, {
      more,
      ...(next ? { next } : {}),
      ...(items.length ? { versions: items.map((r) => r.version) } : {}),
    });
  })
);

router.get(
  "/feed/collections/:cid/manifest/",
  ownCollection,
  handle(async (req, res) => {
    await fresh(feedOf(req));
    const { items, more, next } = await page(feedOf(req), params(req));
    dateHeaders(res, items);
    send(res, 200, {
      more,
      ...(next ? { next } : {}),
      ...(items.length
        ? {
            objects: items.map((r) => ({
              id: r.stixId,
              date_added: r.dateAdded.toISOString(),
              version: r.version,
              media_type: STIX,
            })),
          }
        : {}),
    });
  })
);

router.use((req, res) => fail(res, 404, "Not found"));

module.exports = router;
module.exports.presentedToken = presentedToken;
