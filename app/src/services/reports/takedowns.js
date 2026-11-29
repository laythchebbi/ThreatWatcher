// Takedown figures for the report. Takedown requests are not tracked on this base yet
// (feature #5 adds them), so this returns null and the report prints an empty section.
// When they are, return { reported, removed, refused, open, medianHoursToRemoval }.

/**
 * @param {{ userId: any, domainIds: any[], start: Date, end: Date }} _query
 * @returns {Promise<null | { reported: number, removed: number, refused: number, open: number, medianHoursToRemoval: number|null }>}
 */
async function takedownStats(_query) {
  return null;
}

module.exports = { takedownStats };
