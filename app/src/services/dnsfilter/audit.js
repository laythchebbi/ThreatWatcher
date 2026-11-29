const DnsFilterAudit = require("../../models/dnsFilterAudit");

/**
 * Append one audit row. The only writer of dnsfilteraudits; rows are never updated.
 * @param {any} userId
 * @param {{ entryId?: any, actor: "user"|"system", action: string, host?: string, detail?: object, at?: Date }} row
 */
function audit(userId, { entryId, actor, action, host, detail, at = new Date() }) {
  return DnsFilterAudit.create({ userId, entryId, actor, action, host, detail, at });
}

/** The newest rows for the page. */
function recent(userId, limit = 100) {
  return DnsFilterAudit.find({ userId }).sort({ at: -1, _id: -1 }).limit(limit).lean();
}

module.exports = { audit, recent };
