const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  isValidIban,
  extractIbans,
  extractPhones,
  extractChat,
  extractContacts,
  MAX_CONTACTS,
} = require("../src/services/contacts/extract");

// Example IBANs from the SWIFT IBAN registry and national bank documentation.
const VALID = [
  "GB82WEST12345698765432",
  "DE89370400440532013000",
  "FR1420041010050500013M02606",
  "NL91ABNA0417164300",
  "BE68539007547034",
  "CH9300762011623852957",
  "TN5910006035183598478831",
  "ES9121000418450200051332",
  "IT60X0542811101000000123456",
];

test("isValidIban accepts registry examples", () => {
  for (const iban of VALID) assert.equal(isValidIban(iban), true, iban);
});

test("isValidIban rejects a changed digit, a wrong length and an unknown country", () => {
  assert.equal(isValidIban("GB82WEST12345698765433"), false);
  assert.equal(isValidIban("DE8937040044053201300"), false); // DE is 22 long
  assert.equal(isValidIban("XX82WEST12345698765432"), false);
  assert.equal(isValidIban("GB82"), false);
  assert.equal(isValidIban(""), false);
});

test("extractIbans finds spaced and lowercase IBANs and normalizes them", () => {
  const text =
    "Pay the fee by transfer to IBAN: fr14 2004 1010 0505 0001 3M02 606 (BIC PSSTFRPPXXX). " +
    "Or DE89 3704 0044 0532 0130 00. Not this: GB82 WEST 1234 5698 7654 33.";
  assert.deepEqual(extractIbans(text), ["FR1420041010050500013M02606", "DE89370400440532013000"]);
});

test("extractIbans dedupes", () => {
  assert.deepEqual(extractIbans("NL91ABNA0417164300 and NL91 ABNA 0417 1643 00"), [
    "NL91ABNA0417164300",
  ]);
});

test("extractPhones takes international numbers anywhere", () => {
  const got = extractPhones("Reach us at +33 1 23 45 67 89 or 0044 20 7946 0958 today.");
  assert.deepEqual(got, ["+33123456789", "+442079460958"]);
});

test("extractPhones takes national numbers only after a contact word", () => {
  assert.deepEqual(extractPhones("Call our support line: (800) 555-0199, open 24/7."), [
    "+18005550199",
  ]);
  assert.deepEqual(extractPhones("Appelez le 01 23 45 67 89 pour débloquer."), ["0123456789"]);
  assert.deepEqual(extractPhones("Order 800 555 0199 shipped."), []);
  assert.deepEqual(extractPhones("Customer service 1-800-555-0199"), ["+18005550199"]);
});

test("extractPhones reads tel: links without a contact word", () => {
  assert.deepEqual(extractPhones("", ["tel:+1-800-555-0199", "tel:0123456789", "mailto:x@y.z"]), [
    "+18005550199",
    "0123456789",
  ]);
});

test("extractPhones drops dates, IPs, short and long runs, repeated digits", () => {
  const text =
    "Phone: 2026-11-29. Phone 192.168.100.200. Phone 555-0199. " +
    "Phone 4111 1111 1111 1111. Phone +00000000000. Call 11111111.";
  assert.deepEqual(extractPhones(text), []);
});

test("extractPhones does not read IBAN digits as a phone", () => {
  assert.deepEqual(extractPhones("Contact: IBAN DE89 3704 0044 0532 0130 00"), []);
});

test("extractChat reads WhatsApp links", () => {
  const got = extractChat("", [
    "https://wa.me/447700900123?text=hi",
    "https://api.whatsapp.com/send?phone=+1%20800%20555%200199",
    "whatsapp://send?phone=33612345678",
    "https://chat.whatsapp.com/AbCdEf123456",
    "https://wa.me/message/XYZ123ABC",
  ]);
  assert.deepEqual(got, [
    { kind: "whatsapp", value: "+447700900123" },
    { kind: "whatsapp", value: "+18005550199" },
    { kind: "whatsapp", value: "+33612345678" },
    { kind: "whatsapp", value: "group:AbCdEf123456" },
    { kind: "whatsapp", value: "message:XYZ123ABC" },
  ]);
});

test("extractChat reads Telegram links and @handles near the word Telegram", () => {
  const got = extractChat(
    "Write to our agent on Telegram @Acme_Support_Desk. Follow @someone on X. See t.me/AcmeHelp",
    [
      "https://t.me/s/AcmeNews",
      "https://t.me/+AbCdEf_123",
      "https://t.me/joinchat/QWERTY123",
      "https://telegram.me/acme_refunds",
      "tg://resolve?domain=acme_bot",
      "https://t.me/share/url?url=x",
      "https://t.me/abc",
    ]
  );
  assert.deepEqual(got, [
    { kind: "telegram", value: "@acmenews" },
    { kind: "telegram", value: "invite:AbCdEf_123" },
    { kind: "telegram", value: "invite:QWERTY123" },
    { kind: "telegram", value: "@acme_refunds" },
    { kind: "telegram", value: "@acme_bot" },
    { kind: "telegram", value: "@acmehelp" },
    { kind: "telegram", value: "@acme_support_desk" },
  ]);
});

test("extractContacts merges kinds, dedupes, tags WhatsApp numbers and caps", () => {
  const got = extractContacts({
    text: "WhatsApp: +44 7700 900123. Call +44 7700 900123. IBAN GB82WEST12345698765432",
    hrefs: ["https://wa.me/447700900123", "tel:+18005550199"],
  });
  assert.deepEqual(got, [
    { kind: "iban", value: "GB82WEST12345698765432" },
    { kind: "phone", value: "+18005550199" },
    { kind: "whatsapp", value: "+447700900123" },
  ]);
  const many = Array.from({ length: 40 }, (_, i) => `tel:+3361234${String(i).padStart(4, "0")}`);
  assert.equal(extractContacts({ text: "", hrefs: many }).length, MAX_CONTACTS);
});

test("extractContacts tolerates missing input", () => {
  assert.deepEqual(extractContacts({}), []);
  assert.deepEqual(extractContacts({ text: null, hrefs: [null, 3] }), []);
});

test("a contact word in an earlier sentence does not make a number a phone", () => {
  assert.deepEqual(extractPhones("Chat on WhatsApp. Ticket ref 4815162342"), []);
  assert.deepEqual(extractPhones("Call us 24/7: 0800 123 4567"), ["08001234567"]);
});
