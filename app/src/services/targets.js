const { User, Domain } = require("../models");

/** Hand out the user's next case number. Atomic, so two adds never share a number. */
async function nextTarget(userId) {
  const u = await User.findOneAndUpdate(
    { _id: userId },
    { $inc: { targetSeq: 1 } },
    { new: true, projection: { targetSeq: 1 } }
  ).lean();
  return u ? u.targetSeq : 1;
}

/** Number any domains created before case numbers existed, oldest first. Suppliers get none. */
async function ensureTargets(userId) {
  const missing = await Domain.find({
    userId,
    target: { $exists: false },
    kind: { $ne: "supplier" },
  })
    .sort({ createdAt: 1 })
    .select("_id")
    .lean();
  for (const d of missing) {
    await Domain.updateOne(
      { _id: d._id, target: { $exists: false } },
      { target: await nextTarget(userId) }
    );
  }
}

module.exports = { nextTarget, ensureTargets };
