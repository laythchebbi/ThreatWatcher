const { env } = require("../config");
const User = require("../models/user");
const mailer = require("../lib/mailer");
const templates = require("../lib/mail-templates");
const { hashPassword, verifyPassword } = require("./password");
const { normaliseEmail, createToken, hashToken } = require("./auth");

const EMAIL_CHANGE_TTL_MS = 24 * 60 * 60 * 1000;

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

/**
 * Start a sign-in email change. A taken address gets the same result as a free one, and
 * the old address gets the same notice either way, so nothing reveals other accounts.
 * @returns {Promise<"sent"|"bad_password">}
 */
async function startEmailChange(user, { newEmail, password }) {
  if (!(await verifyPassword(password, user.passwordHash))) return "bad_password";
  const target = normaliseEmail(newEmail);
  await mailer.send({ to: user.email, ...templates.emailChangeNotice({ newEmail: target }) });
  const owner = await User.findOne({ email: target });
  if (owner) {
    if (String(owner._id) !== String(user._id))
      await mailer.send({ to: owner.email, ...templates.emailTaken() });
    return "sent";
  }
  const { token, hash } = createToken();
  await User.updateOne(
    { _id: user._id },
    {
      pendingEmail: target,
      emailChangeTokenHash: hash,
      emailChangeExpiresAt: new Date(Date.now() + EMAIL_CHANGE_TTL_MS),
    }
  );
  await mailer.send({
    to: target,
    ...templates.emailChangeConfirm({
      link: `${env.BASE_URL}/settings/email/confirm/${token}`,
      newEmail: target,
    }),
  });
  return "sent";
}

/** Apply a confirmed change; single use; signs every session out. @returns {Promise<string|null>} the new email */
async function confirmEmailChange(token) {
  const user = await User.findOne({
    emailChangeTokenHash: hashToken(token),
    emailChangeExpiresAt: { $gt: new Date() },
  });
  if (!user || !user.pendingEmail) return null;
  if (await User.exists({ email: user.pendingEmail, _id: { $ne: user._id } })) return null; // taken meanwhile
  const email = user.pendingEmail;
  await User.updateOne(
    { _id: user._id },
    {
      $set: { email },
      $unset: { pendingEmail: 1, emailChangeTokenHash: 1, emailChangeExpiresAt: 1 },
      $inc: { sessionVersion: 1 },
    }
  );
  return email;
}

/** @returns {Promise<{ result: "ok"|"bad_password", sessionVersion?: number }>} */
async function changePassword(user, { current, next }) {
  if (!(await verifyPassword(current, user.passwordHash))) return { result: "bad_password" };
  const updated = await User.findOneAndUpdate(
    { _id: user._id },
    { $set: { passwordHash: await hashPassword(next) }, $inc: { sessionVersion: 1 } },
    { new: true }
  );
  await mailer.send({ to: user.email, ...templates.passwordChanged() });
  return { result: "ok", sessionVersion: updated.sessionVersion };
}

/**
 * Collections whose rows belong to one user (each has userId). Later tasks add theirs here.
 * @returns {any[]} mongoose models (a union of model types is not callable under checkJs)
 */
function ownedModels() {
  const m = require("../models");
  return [
    m.Domain,
    m.Sighting,
    m.Event,
    m.Mention,
    m.Rating,
    m.TriageRule,
    m.ListedDomain,
    m.TriageModel,
    m.Beacon,
    m.BeaconHit,
    require("../models/personMatch"),
    require("../models/watchedPerson"),
    require("../models/codeWatch"),
    require("../models/codeSighting"),
    m.AiWatchState,
    m.AiWatchRun,
    m.AdvisorCandidate,
    m.CheckPage,
    m.PhishReport,
    m.TakedownCase,
    m.TakedownSettings,
    require("../models/evidencePackage"),
    m.PostureSnapshot,
    m.ActionLog,
    require("../models/m365Connection"),
    require("../models/reachCheck"),
    m.TenantLink,
    m.TenantFinding,
    m.IntelFeed,
    m.StixObject,
    m.ApiToken,
  ];
}

/**
 * Delete the account and every row it owns, after the typed email and password match.
 * @returns {Promise<"deleted"|"mismatch"|"bad_password">}
 */
async function deleteAccount(user, { typedEmail, password }) {
  if (normaliseEmail(typedEmail) !== user.email) return "mismatch";
  if (!(await verifyPassword(password, user.passwordHash))) return "bad_password";
  // Blocking keeps tombstones until its Defender indicators are deleted from the tenant.
  await require("./blocking/service").releaseAccount(user._id);
  // DNS filters likewise remove their pushed blocks before the vendor secrets are dropped.
  await require("./dnsfilter/service").releaseAccount(user._id);
  for (const Model of ownedModels()) await Model.deleteMany({ userId: user._id });
  await User.deleteOne({ _id: user._id });
  await mailer.send({ to: user.email, ...templates.accountDeleted() });
  return "deleted";
}

module.exports = {
  _ownedModels: ownedModels,
  deleteAccount,
  ownedModels,
  TIMEZONES,
  TIMEZONE_SET,
  utcOffset,
  updateProfile,
  startEmailChange,
  confirmEmailChange,
  changePassword,
};
