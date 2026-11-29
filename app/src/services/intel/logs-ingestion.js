const logger = require("../../logger");
const { Event, Domain, Sighting, IntelFeed } = require("../../models");
const { getToken: defaultGetToken, SCOPES } = require("./entra-token");
const { postJson } = require("./ms-http");
const { credsOf, setStatus, ingestOrigin } = require("./sentinel-config");
const { meetsMin } = require("./stix");

/**
 * Threat Watcher events to a Log Analytics custom table through the Azure
 * Monitor Logs Ingestion API (Microsoft Learn, 2026-11-29): POST
 * {endpoint}/dataCollectionRules/{dcr}/streams/{stream}?api-version=2023-01-01,
 * 1 MB per call, 64 KB per field. Columns: data/sentinel/dcr-stream.json.
 */

const API_VERSION = "2023-01-01";
const FIRST_PUSH_LOOKBACK_MS = 7 * 24 * 60 * 60 * 1000;
const PAGE = 2000;
const DETAILS_MAX = 32 * 1024;

/** Cap the payload so one field never nears the 64 KB limit. */
function details(payload) {
  if (payload === undefined || payload === null) return {};
  const text = JSON.stringify(payload);
  if (text.length <= DETAILS_MAX) return payload;
  return { truncated: true, preview: text.slice(0, DETAILS_MAX - 100) };
}

/**
 * @param {any} event Event row
 * @param {{ domain?: { name: string, target?: number }, lookalike?: string }} ctx
 */
function eventRow(event, { domain, lookalike } = {}) {
  return {
    TimeGenerated: new Date(event.at).toISOString(),
    EventId: String(event._id),
    Kind: event.kind,
    Severity: event.severity,
    ProtectedDomain: domain?.name ?? null,
    CaseNumber: domain?.target ?? null,
    Lookalike: lookalike ?? event.payload?.lookalike ?? null,
    Details: details(event.payload),
    Tlp: "TLP:AMBER",
    Producer: "Threat Watcher",
  };
}

/**
 * Split rows into JSON arrays under maxBytes and maxRows.
 * @template T @param {T[]} rows @returns {T[][]}
 */
function batches(rows, { maxBytes = 900_000, maxRows = 500 } = {}) {
  const out = [];
  let cur = [];
  let size = 2;
  for (const row of rows) {
    const n = Buffer.byteLength(JSON.stringify(row)) + 1;
    if (cur.length && (cur.length >= maxRows || size + n > maxBytes)) {
      out.push(cur);
      cur = [];
      size = 2;
    }
    cur.push(row);
    size += n;
  }
  if (cur.length) out.push(cur);
  return out;
}

/**
 * Push events newer than the feed's cursor. The cursor (at, _id) moves past
 * each batch only after a 2xx, and past events below the minimum severity.
 * @param {any} feed
 * @param {{ fetch?: typeof fetch, now?: () => Date|number, getToken?: Function }} [deps]
 * @returns {Promise<{ sent: number, skipped?: string, error?: string }>}
 */
async function pushEvents(feed, deps = {}) {
  const { fetch: doFetch = fetch, now = () => new Date(), getToken = defaultGetToken } = deps;
  const s = feed.sentinel || {};
  if (!s.eventsEnabled) return { sent: 0, skipped: "disabled" };
  const origin = ingestOrigin(s.ingestEndpoint);
  const creds = credsOf(feed);
  if (!creds || !origin || !s.dcrImmutableId || !s.streamName) {
    await setStatus(feed, "events", "Connection incomplete: check the client secret and endpoint.");
    return { sent: 0, skipped: "no_credentials" };
  }

  const nowMs = new Date(now()).getTime();
  const cur = s.eventCursor?.at
    ? { at: new Date(s.eventCursor.at), id: s.eventCursor.id }
    : { at: new Date(nowMs - FIRST_PUSH_LOOKBACK_MS), id: null };
  const after = cur.id
    ? { $or: [{ at: { $gt: cur.at } }, { at: cur.at, _id: { $gt: cur.id } }] }
    : { at: { $gt: cur.at } };
  const events = await Event.find({ userId: feed.userId, ...after })
    .sort({ at: 1, _id: 1 })
    .limit(PAGE)
    .lean();
  if (!events.length) return { sent: 0 };

  const domainIds = [...new Set(events.map((e) => String(e.domainId)))];
  const domains = new Map(
    (await Domain.find({ _id: { $in: domainIds } }, { name: 1, target: 1 }).lean()).map((d) => [
      String(d._id),
      d,
    ])
  );
  const sightingIds = events.map((e) => e.sightingId).filter(Boolean);
  const lookalikes = new Map(
    (await Sighting.find({ _id: { $in: sightingIds } }, { lookalike: 1 }).lean()).map((x) => [
      String(x._id),
      x.lookalike,
    ])
  );

  const min = feed.minSeverity || "medium";
  const items = events
    .filter((e) => meetsMin(e.severity, min))
    .map((e) => ({
      event: e,
      row: eventRow(e, {
        domain: domains.get(String(e.domainId)),
        lookalike: e.sightingId ? lookalikes.get(String(e.sightingId)) : undefined,
      }),
    }));

  const url =
    `${origin}/dataCollectionRules/${encodeURIComponent(s.dcrImmutableId)}` +
    `/streams/${encodeURIComponent(s.streamName)}?api-version=${API_VERSION}`;
  let sent = 0;
  let cursor = null;
  try {
    const token = await getToken({ ...creds, scope: SCOPES.monitor }, { fetch: doFetch });
    for (const batch of batches(items, {})) {
      await postJson(
        url,
        token,
        batch.map((i) => i.row),
        doFetch
      );
      sent += batch.length;
      cursor = batch[batch.length - 1].event;
    }
    cursor = events[events.length - 1];
  } catch (err) {
    logger.warn({ feedId: String(feed._id), status: err.status }, "sentinel events push failed");
    if (cursor) await saveCursor(feed, cursor);
    await setStatus(feed, "events", `Events push failed: ${err.message}`);
    return { sent, error: err.message };
  }
  await saveCursor(feed, cursor);
  if (sent) await setStatus(feed, "events", null);
  return { sent };
}

function saveCursor(feed, event) {
  return IntelFeed.updateOne(
    { _id: feed._id },
    { $set: { "sentinel.eventCursor": { at: event.at, id: event._id } } }
  );
}

module.exports = { API_VERSION, eventRow, batches, pushEvents, details };
