require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const { eventLabel } = require("../src/lib/view-helpers");

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

test("brand_subdomain has a plain-language label", () => {
  assert.equal(eventLabel("brand_subdomain"), "Brand under another domain");
});

test("the domain page shows which domain the brand sits under", async (t) => {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "p@example.com", password: "correct horse battery" });
  await models.User.updateOne({ email: "p@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "p@example.com" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acmecorp.com",
    nextWatchAt: new Date(Date.now() + 3600_000),
    baselineDoneAt: new Date(),
  });
  const s = await models.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acmecorp.sso.guide",
    severity: "high",
    substring: true,
    brandSubdomain: {
      registered: "sso.guide",
      label: "acmecorp",
      words: ["sso"],
      categories: ["identity"],
      score: 0.9,
    },
  });
  await models.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acmecorp-login.com",
    severity: "medium",
  });
  await models.Event.create({
    userId: user._id,
    domainId: domain._id,
    sightingId: s._id,
    kind: "brand_subdomain",
    severity: "high",
    at: new Date(),
    payload: { lookalike: "acmecorp.sso.guide", registered: "sso.guide", words: ["sso"] },
  });
  const html = await (await app.fetchWithCookies(`/domains/${domain._id}`)).text();
  assert.match(html, /under <span class="tw-mono">sso\.guide<\/span>/);
  assert.equal((html.match(/under <span class="tw-mono">/g) || []).length, 1, "only on that row");
  assert.match(html, /Brand under another domain/);
});
