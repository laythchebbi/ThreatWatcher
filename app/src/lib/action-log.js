const logger = require("../logger");
const { ActionLog } = require("../models");

/**
 * Record a triage action for the reports. A failure is logged, never thrown: the action
 * itself already happened and the user should not see an error for the log.
 * @param {{ userId: any, domainId: any, subject: "sighting"|"mention", subjectId: any, label?: string, action: string, reason?: string }} entry
 */
async function logAction(entry) {
  try {
    await ActionLog.create({ ...entry, at: new Date() });
  } catch (err) {
    logger.error({ err, action: entry.action }, "action log write failed");
  }
}

module.exports = { logAction };
