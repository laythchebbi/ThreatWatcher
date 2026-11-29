const { z } = require("zod");
const { Domain, User } = require("../../models");
const { domainName } = require("../../schemas/domain");
const mailer = require("../../lib/mailer");
const { financeContactNotice } = require("./mail");

/** Suppliers per account, counted apart from MAX_DOMAINS_PER_ACCOUNT. Each costs a full watch. */
const MAX_SUPPLIERS = 10;

const supplierBody = z.object({
  name: domainName,
  supplierName: z
    .string()
    .trim()
    .max(80)
    .optional()
    .transform((v) => v || undefined),
});

// zod's email check refuses quotes, ";" and "<>", so the address cannot carry a second recipient.
const financeBody = z.object({
  email: z.union([
    z.literal("").transform(() => null),
    z.string().trim().toLowerCase().max(254).pipe(z.email()),
  ]),
  name: z.string().trim().max(80).optional(),
});

/** Every supplier domain of one account, by name. */
const listSuppliers = (userId) =>
  Domain.find({ userId, kind: "supplier" }).sort({ name: 1 }).lean();

/**
 * Add a supplier domain. Returns the refusal code or "added".
 * @param {import("mongoose").Types.ObjectId} userId
 * @param {z.infer<typeof supplierBody>} body
 * @returns {Promise<"added"|"supplier_limit"|"supplier_exists"|"supplier_is_own">}
 */
async function addSupplier(userId, { name, supplierName }) {
  const existing = await Domain.findOne({ userId, name }).select("kind").lean();
  if (existing) return existing.kind === "supplier" ? "supplier_exists" : "supplier_is_own";
  if ((await Domain.countDocuments({ userId, kind: "supplier" })) >= MAX_SUPPLIERS)
    return "supplier_limit";
  await Domain.create({ userId, name, supplierName, kind: "supplier", nextWatchAt: new Date() });
  return "added";
}

/**
 * Set or clear the finance contact. A new address gets one notice saying who set it.
 * @param {any} user the signed-in user document
 * @param {z.infer<typeof financeBody>} contact
 */
async function setFinanceContact(user, { email, name }) {
  if (!email) {
    await User.updateOne({ _id: user._id }, { $unset: { financeContact: 1 } });
    return;
  }
  const changed = user.financeContact?.email !== email;
  /** @type {Record<string, unknown>} */
  const set = { "financeContact.email": email };
  /** @type {Record<string, 1>} */
  const unset = {};
  if (name) set["financeContact.name"] = name;
  else unset["financeContact.name"] = 1;
  if (changed) {
    set["financeContact.setAt"] = new Date();
    unset["financeContact.lastError"] = 1;
    unset["financeContact.lastErrorAt"] = 1;
  }
  await User.updateOne({ _id: user._id }, { $set: set, $unset: unset });
  if (changed)
    await mailer.send({
      to: email,
      ...financeContactNotice({ accountEmail: user.email, company: user.company }),
    });
}

module.exports = {
  MAX_SUPPLIERS,
  supplierBody,
  financeBody,
  listSuppliers,
  addSupplier,
  setFinanceContact,
};
