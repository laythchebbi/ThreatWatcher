const crypto = require("node:crypto");
const { env } = require("../config");
const User = require("../models/user");
const mailer = require("../lib/mailer");
const templates = require("../lib/mail-templates");
const { hashPassword, verifyPassword, DUMMY_HASH } = require("./password");

const TOKEN_TTL_MS = 60 * 60 * 1000;

function normaliseEmail(email) {
  return String(email || "")
    .trim()
    .toLowerCase();
}

/** Random token for links; only its sha256 is stored. */
function createToken() {
  const token = crypto.randomBytes(32).toString("base64url");
  return { token, hash: hashToken(token) };
}

function hashToken(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex");
}

/**
 * Create the account, or, when the address already has one, warn its owner
 * and return null so the response cannot reveal which addresses exist.
 */
async function signup({ email, password }) {
  const normalised = normaliseEmail(email);
  const existing = await User.findOne({ email: normalised });
  if (existing) {
    await mailer.send({
      to: existing.email,
      ...templates.accountExists({ baseUrl: env.BASE_URL }),
    });
    return null;
  }
  const user = await User.create({ email: normalised, passwordHash: await hashPassword(password) });
  await startVerify(user);
  return user;
}

/**
 * May this address sign up? An entry is an exact address or "@domain" (that domain only, not
 * its subdomains). An empty list means open sign-up.
 * @param {string} email
 * @param {string[]} [list]
 */
function signupAllowed(email, list = env.SIGNUP_ALLOWED) {
  if (!list || !list.length) return true;
  const e = normaliseEmail(email);
  const domain = e.slice(e.lastIndexOf("@"));
  return list.includes(e) || list.includes(domain);
}

/**
 * Operator-created account (scripts/create-account.js): verified at once, no usable password,
 * and a one-time link (the reset flow) where the owner sets one. Works without SMTP.
 * @returns {Promise<{ user: any, link: string }>}
 */
async function createAccount(email) {
  const normalised = normaliseEmail(email);
  if (await User.findOne({ email: normalised })) throw new Error(`${normalised} already exists`);
  const { token, hash } = createToken();
  const user = await User.create({
    email: normalised,
    // Random secret nobody knows: sign-in is impossible until the link sets a password.
    passwordHash: await hashPassword(crypto.randomBytes(32).toString("base64url")),
    emailVerifiedAt: new Date(),
    resetTokenHash: hash,
    resetTokenExpiresAt: new Date(Date.now() + TOKEN_TTL_MS),
  });
  return { user, link: `${env.BASE_URL}/reset/${token}` };
}

/** Unknown email still pays one scrypt so timing does not reveal accounts. */
async function login({ email, password }) {
  const user = await User.findOne({ email: normaliseEmail(email) });
  // A client workspace of an MSP has no sign-in (spec 2026-11-29-msp-console-design.md §2).
  if (!user || user.kind === "workspace") {
    await verifyPassword(password, await DUMMY_HASH);
    return null;
  }
  return (await verifyPassword(password, user.passwordHash)) ? user : null;
}

async function startVerify(user) {
  const { token, hash } = createToken();
  user.verifyTokenHash = hash;
  user.verifyTokenExpiresAt = new Date(Date.now() + TOKEN_TTL_MS);
  await user.save();
  await mailer.send({
    to: user.email,
    ...templates.verifyEmail({ link: `${env.BASE_URL}/verify/${token}` }),
  });
}

async function completeVerify(token) {
  const user = await User.findOne({
    verifyTokenHash: hashToken(token),
    verifyTokenExpiresAt: { $gt: new Date() },
  });
  if (!user) return false;
  user.emailVerifiedAt = new Date();
  user.verifyTokenHash = undefined;
  user.verifyTokenExpiresAt = undefined;
  await user.save();
  return true;
}

/** Always resolves; mails only when the account exists. */
async function startReset(email) {
  const user = await User.findOne({ email: normaliseEmail(email) });
  if (!user || user.kind === "workspace") return;
  const { token, hash } = createToken();
  user.resetTokenHash = hash;
  user.resetTokenExpiresAt = new Date(Date.now() + TOKEN_TTL_MS);
  await user.save();
  await mailer.send({
    to: user.email,
    ...templates.resetPassword({ link: `${env.BASE_URL}/reset/${token}` }),
  });
}

/** Single use: clears the token and bumps sessionVersion so every cookie is revoked. */
async function completeReset({ token, password }) {
  const user = await User.findOne({
    resetTokenHash: hashToken(token),
    resetTokenExpiresAt: { $gt: new Date() },
  });
  if (!user) return false;
  user.passwordHash = await hashPassword(password);
  user.resetTokenHash = undefined;
  user.resetTokenExpiresAt = undefined;
  user.sessionVersion += 1;
  await user.save();
  return true;
}

module.exports = {
  signupAllowed,
  createAccount,
  normaliseEmail,
  createToken,
  hashToken,
  signup,
  login,
  startVerify,
  completeVerify,
  startReset,
  completeReset,
};
