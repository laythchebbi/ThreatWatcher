require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { eventSeverity, BASE } = require("../src/services/watch/severity");

const plain = { dns: { resolves: true, mx: [] } };
const ready = { ...plain, mail: { ready: true } };

test("mail_ready is high on its own", () => {
  assert.equal(BASE.mail_ready, "high");
  assert.equal(eventSeverity("mail_ready", ready), "high");
});

test("mail_ready never takes the can-mail bump, even with MX", () => {
  assert.equal(
    eventSeverity("mail_ready", { ...ready, dns: { resolves: true, mx: ["mx"] } }),
    "high"
  );
});

test("mail_ready goes up for a brand substring and again for a shared tenant", () => {
  assert.equal(eventSeverity("mail_ready", { ...ready, substring: true }), "critical");
  assert.equal(eventSeverity("mail_ready", ready, { campaignSize: 2 }), "critical");
  assert.equal(eventSeverity("mail_ready", ready, { campaignSize: 1 }), "high");
});

test("other events get one bump when the lookalike can do mail, MX or not", () => {
  assert.equal(eventSeverity("dns_live", plain), "medium");
  assert.equal(eventSeverity("dns_live", ready), "high");
  assert.equal(
    eventSeverity("dns_live", { ...ready, dns: { resolves: true, mx: ["mx"] } }),
    "high"
  );
  assert.equal(eventSeverity("mx_live", ready), "medium", "mx_live keeps its own rule");
});
