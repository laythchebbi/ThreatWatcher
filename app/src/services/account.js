const User = require("../models/user");

/** Every IANA zone this runtime knows, plus UTC (some runtimes leave it out of the list). */
const TIMEZONES = [...new Set(["UTC", ...Intl.supportedValuesOf("timeZone")])].sort();
const TIMEZONE_SET = new Set(TIMEZONES);

/** "UTC+05:30" for a zone, now. */
function utcOffset(timezone, now = new Date()) {
  const part = new Intl.DateTimeFormat("en-US", { timeZone: timezone, timeZoneName: "longOffset" })
    .formatToParts(now)
    .find((p) => p.type === "timeZoneName");
  const v = part ? part.value.replace("GMT", "UTC") : "UTC";
  return v === "UTC" ? "UTC+00:00" : v;
}

/** @param {any} user @param {{ name?: string, company?: string, jobTitle?: string, timezone: string }} fields */
async function updateProfile(user, fields) {
  const set = { timezone: fields.timezone };
  const unset = {};
  for (const k of ["name", "company", "jobTitle"]) {
    if (fields[k]) set[k] = fields[k];
    else unset[k] = 1;
  }
  await User.updateOne(
    { _id: user._id },
    { $set: set, ...(Object.keys(unset).length ? { $unset: unset } : {}) }
  );
}

module.exports = { TIMEZONES, TIMEZONE_SET, utcOffset, updateProfile };
