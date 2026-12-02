const { AdvisorCandidate } = require("../../models");
const { registerAiNameSource } = require("../advisor");

/**
 * Names an AI assistant gave for this domain that were not registered when last checked
 * (written by services/advisor/intake.js during the AI watch run).
 * @param {{ name: string, _id?: any }} domain
 * @returns {Promise<string[]>}
 */
async function unregisteredAiNames(domain) {
  const rows = await AdvisorCandidate.find(
    { domainId: domain._id, registeredSeenAt: null },
    { name: 1 }
  ).lean();
  return rows.map((r) => r.name);
}

/** Feature 13 feeds feature 14: register once, however often the app is created. */
function registerAdvisorSource() {
  registerAiNameSource(unregisteredAiNames);
}

module.exports = { registerAdvisorSource, unregisteredAiNames };
