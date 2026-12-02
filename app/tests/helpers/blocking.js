// Shared setup for the blocking tests: in-memory db, the three blocking models, a user,
// a watched domain and an open sighting.
const { withDb } = require("./db");

async function withBlockingDb(t) {
  const models = await withDb(t);
  const BlockEntry = require("../../src/models/blockEntry");
  const BlockAudit = require("../../src/models/blockAudit");
  const BlockConfig = require("../../src/models/blockConfig");
  await Promise.all([BlockEntry, BlockAudit, BlockConfig].map((m) => m.syncIndexes()));
  return { ...models, BlockEntry, BlockAudit, BlockConfig };
}

async function seed(models, { email = "b@example.com", lookalike = "acme-c0rp.com" } = {}) {
  const user = await models.User.create({
    email,
    passwordHash: "x",
    emailVerifiedAt: new Date(),
  });
  const domain = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  const sighting = await models.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike,
    severity: "high",
  });
  return { user, domain, sighting };
}

module.exports = { withBlockingDb, seed };
