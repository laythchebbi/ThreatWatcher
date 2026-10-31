// With SMTP configured the mailer hands each message to the transport, from MAIL_FROM,
// with both a text and an html part. Without SMTP_URL it only keeps an outbox (other tests).
process.env.SMTP_URL = "smtp://user:pass@mail.example:587";
process.env.MAIL_FROM = "Threat Watcher <alerts@tw.example>";
require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const mailer = require("../src/lib/mailer");
const { schema } = require("../src/config");

test("with SMTP_URL set the transport receives the message from MAIL_FROM", async () => {
  const sent = [];
  mailer.setTransport({ sendMail: async (m) => sent.push(m) });
  await mailer.send({ to: "a@example.com", subject: "s", text: "body", html: "<p>body</p>" });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].from, "Threat Watcher <alerts@tw.example>");
  assert.equal(sent[0].to, "a@example.com");
  assert.equal(sent[0].text, "body");
  assert.equal(sent[0].html, "<p>body</p>");
});

test("SMTP_URL without MAIL_FROM is a configuration error", () => {
  const base = {
    MONGODB_URI: "mongodb://x/y",
    BASE_URL: "http://localhost:3000",
    SESSION_PASSWORD: "x".repeat(32),
  };
  const bad = schema.safeParse({ ...base, SMTP_URL: "smtp://u:p@h:587" });
  assert.equal(bad.success, false);
  assert.ok(bad.error.issues.some((i) => i.path.includes("MAIL_FROM")));
  assert.equal(
    schema.safeParse({ ...base, SMTP_URL: "smtp://u:p@h:587", MAIL_FROM: "a@b.c" }).success,
    true
  );
  assert.equal(schema.safeParse(base).success, true);
});
