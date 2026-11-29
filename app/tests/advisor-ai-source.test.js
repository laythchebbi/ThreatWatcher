require("./helpers/env");
const { test, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { createApp } = require("../src/app");
const { collectAiNames, _resetSources } = require("../src/services/advisor");

afterEach(() => _resetSources());

async function seed(models) {
  const user = await models.User.create({ email: "a@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  const row = (name, extra = {}) => ({
    userId: user._id,
    domainId: domain._id,
    name,
    sources: ["ai-answer"],
    firstSeenAt: new Date(),
    lastSeenAt: new Date(),
    ...extra,
  });
  await models.AdvisorCandidate.create([
    row("acme-corp-help.com"),
    row("acme-corp-login.com", { registeredSeenAt: new Date() }),
  ]);
  return domain;
}

test("the advisor sees unregistered names the AI watch recorded", async (t) => {
  const models = await withDb(t);
  const domain = await seed(models);
  createApp();
  assert.deepEqual(await collectAiNames(domain), ["acme-corp-help.com"]);
});

test("creating the app twice registers the AI watch source once", async (t) => {
  const models = await withDb(t);
  const domain = await seed(models);
  createApp();
  createApp();
  assert.deepEqual(await collectAiNames(domain), ["acme-corp-help.com"]);
});
