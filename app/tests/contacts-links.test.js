require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { linkKey, present, groupShared, contactsView } = require("../src/services/contacts/links");

const IBAN = "FR1420041010050500013M02606";

test("linkKey puts phone and WhatsApp numbers on one key", () => {
  assert.equal(linkKey({ kind: "phone", value: "+18005550199" }), "num:+18005550199");
  assert.equal(linkKey({ kind: "whatsapp", value: "+18005550199" }), "num:+18005550199");
  assert.equal(linkKey({ kind: "whatsapp", value: "group:AbC" }), "wa:group:AbC");
  assert.equal(linkKey({ kind: "iban", value: IBAN }), `iban:${IBAN}`);
  assert.equal(linkKey({ kind: "telegram", value: "@acme_help" }), "tg:@acme_help");
});

test("present masks IBANs to the last 4 characters", () => {
  const p = present({ kind: "iban", value: IBAN });
  assert.equal(p.kindLabel, "IBAN");
  assert.equal(p.label, "•••• 2606");
  assert.equal(p.aria, "IBAN ending 2606");
  assert.ok(!JSON.stringify(p).includes(IBAN.slice(0, 8)));
  assert.equal(present({ kind: "telegram", value: "invite:XyZ123" }).label, "invite XyZ123");
  assert.equal(
    present({ kind: "whatsapp", value: "group:AbCdEf123456" }).label,
    "group AbCdEf123456"
  );
});

test("groupShared keeps values on two or more distinct lookalikes", () => {
  const rows = [
    { _id: "a", domainId: "d1", lookalike: "a.com", contacts: [{ kind: "phone", value: "+1" }] },
    { _id: "b", domainId: "d2", lookalike: "b.com", contacts: [{ kind: "whatsapp", value: "+1" }] },
    { _id: "c", domainId: "d1", lookalike: "c.com", contacts: [{ kind: "iban", value: IBAN }] },
    {
      _id: "d",
      domainId: "d1",
      lookalike: "d.com",
      contacts: [
        { kind: "telegram", value: "@x" },
        { kind: "telegram", value: "@x" },
      ],
    },
  ];
  const groups = groupShared(rows);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].key, "num:+1");
  assert.deepEqual(
    groups[0].sightings.map((s) => s.lookalike),
    ["a.com", "b.com"]
  );
});

async function seed(t) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "l@example.com", passwordHash: "x" });
  const other = await models.User.create({ email: "o@example.com", passwordHash: "x" });
  const acme = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  const north = await models.Domain.create({ userId: user._id, name: "northwind-bank.com" });
  const theirs = await models.Domain.create({ userId: other._id, name: "acme-corp.com" });
  const mk = (owner, domain, lookalike, contacts, over = {}) =>
    models.Sighting.create({
      userId: owner._id,
      domainId: domain._id,
      lookalike,
      http: { status: 200, contacts },
      ...over,
    });
  const shared = [
    { kind: "iban", value: IBAN },
    { kind: "phone", value: "+18005550199" },
  ];
  const s1 = await mk(user, acme, "acme-corp-help.com", shared);
  const s2 = await mk(user, north, "northwind-bank-help.com", [
    { kind: "whatsapp", value: "+18005550199" },
  ]);
  const s3 = await mk(user, acme, "acme-c0rp.com", [{ kind: "iban", value: IBAN }]);
  const s4 = await mk(user, acme, "acme-corp.net", shared, { state: "ignored" });
  const s5 = await mk(other, theirs, "acme-corp-help.net", shared);
  const mention = await models.Mention.create({
    userId: user._id,
    domainId: acme._id,
    source: "darkweb",
    sourceRef: "r1",
    excerpt: "acme-corp refunds: call +1 800 555 0199 or Telegram @nobody_here",
    excerptHash: "h",
  });
  return { ...models, user, acme, north, s1, s2, s3, s4, s5, mention };
}

test("contactsView links across the user's domains, never another user's", async (t) => {
  const { Sighting, Domain, user, acme, north, s1, s2, s3, s4, s5, mention } = await seed(t);
  const view = await contactsView(
    { userId: user._id, domainId: acme._id, mentions: [mention.toObject()] },
    { Sighting, Domain }
  );
  const html = JSON.stringify(view);
  assert.ok(!html.includes(IBAN), "full IBAN never leaves the server");
  assert.ok(!html.includes(String(s5._id)), "other user's sighting is not linked");
  assert.ok(!html.includes(String(s4._id)), "ignored sightings are not linked");

  const mine = view.bySighting[String(s1._id)];
  assert.deepEqual(
    mine.map((c) => [c.kindLabel, c.label, c.shared]),
    [
      ["IBAN", "•••• 2606", 2],
      ["Phone", "+18005550199", 2],
    ]
  );
  assert.equal(view.shared.length, 2);
  const phone = view.shared.find((g) => g.kindLabel === "Phone / WhatsApp");
  assert.deepEqual(
    phone.lookalikes.map((l) => [l.name, l.href, l.domain]),
    [
      ["acme-corp-help.com", `#s-${s1._id}`, "acme-corp.com"],
      ["northwind-bank-help.com", `/domains/${north._id}#s-${s2._id}`, "northwind-bank.com"],
    ]
  );
  const iban = view.shared.find((g) => g.kindLabel === "IBAN");
  assert.deepEqual(
    iban.lookalikes.map((l) => l.name),
    ["acme-c0rp.com", "acme-corp-help.com"]
  );
  assert.equal(mine[0].group, iban.index);

  const fromMention = view.byMention[String(mention._id)];
  assert.deepEqual(
    fromMention.map((c) => [c.label, c.lookalikes.map((l) => l.name)]),
    [
      ["+18005550199", ["acme-corp-help.com", "northwind-bank-help.com"]],
      ["@nobody_here", []],
    ]
  );
  assert.ok(view.bySighting[String(s3._id)]);
});

test("contactsView on a domain with no contacts is empty", async (t) => {
  const models = await withDb(t);
  const user = await models.User.create({ email: "e@example.com", passwordHash: "x" });
  const d = await models.Domain.create({ userId: user._id, name: "empty.example" });
  const view = await contactsView({ userId: user._id, domainId: d._id, mentions: [] }, models);
  assert.deepEqual(view, { bySighting: {}, shared: [], byMention: {} });
});
