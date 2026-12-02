const { test } = require("node:test");
const assert = require("node:assert/strict");
const t = require("../src/lib/mail-templates");

const AGENCY =
  /\b(FBI|CIA|NSA|Bureau|Agency|Federal|Department of|TOP SECRET|CLASSIFIED|NOFORN|seal of)\b|SECRET\/\//i;

const ALL = {
  verifyEmail: { link: "https://tw.example/verify/T0K" },
  resetPassword: { link: "https://tw.example/reset/T0K" },
  accountExists: { baseUrl: "https://tw.example" },
  emailChangeConfirm: { link: "https://tw.example/settings/email/confirm/T0K", newEmail: "n@x.io" },
  emailChangeNotice: { newEmail: "n@x.io" },
  emailTaken: {},
  passwordChanged: {},
  accountDeleted: {},
  connectorTest: { connectorName: "Ops Slack" },
};

test("every template has a subject, a text part and a branded html part", () => {
  for (const [name, args] of Object.entries(ALL)) {
    const m = t[name](args);
    assert.ok(m.subject && m.subject.length > 5, `${name} subject`);
    assert.ok(m.text && m.text.length > 10, `${name} text`);
    assert.match(m.html, /THREAT WATCHER/, `${name} html wordmark`);
    for (const part of [m.subject, m.text, m.html]) assert.doesNotMatch(part, AGENCY, name);
  }
});

test("links appear in the text part", () => {
  assert.match(t.verifyEmail(ALL.verifyEmail).text, /https:\/\/tw\.example\/verify\/T0K/);
  assert.match(
    t.emailChangeConfirm(ALL.emailChangeConfirm).text,
    /\/settings\/email\/confirm\/T0K/
  );
});

test("html escapes what it is given", () => {
  const m = t.emailChangeNotice({ newEmail: "<script>alert(1)</script>@x.io" });
  assert.doesNotMatch(m.html, /<script>/);
  assert.match(m.html, /&lt;script&gt;/);
});
