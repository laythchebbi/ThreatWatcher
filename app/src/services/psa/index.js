// PSA ticket builders (MSP console phase 1). Pure: they build requests and read responses.
// Sending waits for Plan 2 Task 5's SSRF-guarded safePost (spec §6, phase 2).
const VENDORS = {
  connectwise: require("./connectwise"),
  autotask: require("./autotask"),
  halopsa: require("./halopsa"),
};

/** @param {string} name */
function vendor(name) {
  if (!Object.hasOwn(VENDORS, name)) throw new Error(`unknown PSA ${name}`);
  return VENDORS[name];
}

module.exports = { VENDORS, vendor };
