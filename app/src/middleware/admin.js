const { env } = require("../config");
const { notFound } = require("./errors");

/**
 * True for a signed-in account whose email is verified and listed in ADMIN_EMAILS.
 * @param {{ email?: string, emailVerifiedAt?: Date | null } | null | undefined} user
 */
function isAdmin(user) {
  if (!user || !user.emailVerifiedAt || typeof user.email !== "string") return false;
  return env.ADMIN_EMAILS.includes(user.email.trim().toLowerCase());
}

/** Everyone else gets the app's ordinary 404, so the admin area is not advertised. Mount after requireAuth. */
function requireAdmin(req, res, next) {
  if (isAdmin(req.user)) return next();
  return notFound(req, res, next);
}

module.exports = { isAdmin, requireAdmin };
