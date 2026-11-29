const logger = require("../../logger");
const { StixObject, IntelFeed } = require("../../models");
const { getToken: defaultGetToken, SCOPES, GUID } = require("./entra-token");
const { postJson } = require("./ms-http");
const { credsOf, setStatus } = require("./sentinel-config");
const { validate } = require("./stix-validate");

/**
 * Indicators to Microsoft Sentinel through the STIX objects upload API
 * (preview; Microsoft Learn /azure/sentinel/stix-objects-api, 2026-11-29):
 * POST https://api.ti.sentinel.azure.com/workspaces/{id}/threat-intelligence-stix-objects:upload
 * ?api-version=2024-02-01-preview, body { sourcesystem, stixobjects }, at most
 * 100 objects per request. Not the legacy upload indicators API, not Graph tiIndicators.
 */

const API_VERSION = "2024-02-01-preview";
const SOURCE_SYSTEM = "Threat Watcher";
const BATCH = 100;
const PAGE = 1000;
// The upload API's supported types that we produce. The TLP marking is the
// standard id Sentinel already knows, so it is referenced, not uploaded.
const UPLOAD_TYPES = ["identity", "indicator"];

function uploadUrl(workspaceId) {
  return (
    `https://api.ti.sentinel.azure.com/workspaces/${workspaceId}` +
    `/threat-intelligence-stix-objects:upload?api-version=${API_VERSION}`
  );
}

/**
 * Upload objects whose current version was stored after the cursor
 * (dateAdded, stixId). Identity sorts before indicator at equal dateAdded.
 * @param {any} feed
 * @param {{ fetch?: typeof fetch, getToken?: Function }} [deps]
 * @returns {Promise<{ sent: number, accepted?: number, rejected?: number, invalid?: number, skipped?: string, error?: string }>}
 */
async function pushIndicators(feed, deps = {}) {
  const { fetch: doFetch = fetch, getToken = defaultGetToken } = deps;
  const s = feed.sentinel || {};
  if (!s.indicatorsEnabled) return { sent: 0, skipped: "disabled" };
  const creds = credsOf(feed);
  if (!creds || !GUID.test(s.workspaceId || "")) {
    await setStatus(
      feed,
      "indicators",
      "Connection incomplete: check the client secret and workspace ID."
    );
    return { sent: 0, skipped: "no_credentials" };
  }

  const cur = s.indicatorCursor?.at ? s.indicatorCursor : null;
  const after = cur
    ? {
        $or: [
          { dateAdded: { $gt: new Date(cur.at) } },
          { dateAdded: new Date(cur.at), stixId: { $gt: cur.id } },
        ],
      }
    : {};
  const rows = await StixObject.find({ userId: feed.userId, type: { $in: UPLOAD_TYPES }, ...after })
    .sort({ dateAdded: 1, stixId: 1 })
    .limit(PAGE)
    .lean();
  if (!rows.length) return { sent: 0 };

  let invalid = 0;
  const ready = rows.filter((r) => {
    const errors = validate(r.object);
    if (errors.length) {
      invalid += 1;
      logger.error({ stixId: r.stixId, errors }, "stix object failed validation; not uploaded");
    }
    return errors.length === 0;
  });

  let sent = 0;
  let rejected = 0;
  let firstReject = "";
  let cursor = null;
  try {
    const token = await getToken({ ...creds, scope: SCOPES.sentinel }, { fetch: doFetch });
    for (let i = 0; i < ready.length; i += BATCH) {
      const batch = ready.slice(i, i + BATCH);
      const res = await postJson(
        uploadUrl(s.workspaceId),
        token,
        { sourcesystem: SOURCE_SYSTEM, stixobjects: batch.map((r) => r.object) },
        doFetch
      );
      for (const e of Array.isArray(res?.errors) ? res.errors : []) {
        rejected += 1;
        const id = batch[e.recordIndex]?.stixId;
        const msg = (e.errorMessages || []).join(" ").slice(0, 200);
        firstReject ||= msg;
        logger.warn(
          { stixId: id, recordIndex: e.recordIndex, msg },
          "sentinel rejected a stix object"
        );
      }
      sent += batch.length;
      cursor = batch[batch.length - 1];
    }
    cursor = rows[rows.length - 1];
  } catch (err) {
    logger.warn(
      { feedId: String(feed._id), status: err.status },
      "sentinel indicator upload failed"
    );
    if (cursor) await saveCursor(feed, cursor);
    await setStatus(feed, "indicators", `Indicator upload failed: ${err.message}`);
    return { sent, rejected, invalid, error: err.message };
  }
  await saveCursor(feed, cursor);
  const accepted = sent - rejected;
  await setStatus(
    feed,
    "indicators",
    rejected ? `${rejected} of ${sent} objects rejected by Sentinel: ${firstReject}` : null
  );
  return { sent, accepted, rejected, invalid };
}

function saveCursor(feed, row) {
  return IntelFeed.updateOne(
    { _id: feed._id },
    { $set: { "sentinel.indicatorCursor": { at: row.dateAdded, id: row.stixId } } }
  );
}

module.exports = { API_VERSION, SOURCE_SYSTEM, BATCH, uploadUrl, pushIndicators };
