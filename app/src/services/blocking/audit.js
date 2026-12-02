const BlockAudit = require("../../models/blockAudit");

/**
 * Append one audit row. The only writer of blockaudits; rows are never updated.
 * @param {any} userId
 * @param {{ entryId?: any, actor: "user"|"system"|"feed", action: string, host?: string, detail?: object, at?: Date }} row
 */
function audit(userId, { entryId, actor, action, host, detail, at = new Date() }) {
  return BlockAudit.create({ userId, entryId, actor, action, host, detail, at });
}

module.exports = { audit };
