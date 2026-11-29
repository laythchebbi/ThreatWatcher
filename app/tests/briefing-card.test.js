require("./helpers/env");
const { test, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const { domainToASCII } = require("node:url");
const {
  buildCard,
  loadScreenshot,
  setScreenshotProvider,
  changeLine,
} = require("../src/services/briefing/card");

const NOW = new Date("2026-11-29T12:00:00Z");
const domain = { name: "acme-corp.com" };
const user = { company: "Acme Corp" };
const bare = (lookalike, extra = {}) => ({ lookalike, dns: { mx: [] }, http: {}, ...extra });
const PNG = Buffer.from(
  "89504e470d0a1a0a0000000d4948445200000001000000010806000000" +
    "1f15c4890000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082",
  "hex"
);

afterEach(() => setScreenshotProvider(null));

test("each change kind reads as plain English and Quebec French", () => {
  const cases = [
    [
      { kind: "sub", from: "o", to: "0" },
      "The number 0 in place of the letter “o”.",
      "Le chiffre 0 à la place de la lettre « o ».",
    ],
    [
      { kind: "sub", from: "a", to: "а" },
      "The Cyrillic letter “а” in place of the letter “a”. They look alike.",
      "La lettre cyrillique « а » à la place de la lettre « a ». Elles se ressemblent.",
    ],
    [
      { kind: "sub", from: "m", to: "rn" },
      "“rn” in place of the letter “m”.",
      "« rn » à la place de la lettre « m ».",
    ],
    [
      { kind: "sub", from: "-", to: "." },
      "A dot in place of the hyphen.",
      "Un point à la place du trait d’union.",
    ],
    [{ kind: "added", text: "r" }, "An extra letter “r”.", "Une lettre « r » en trop."],
    [{ kind: "added", text: "-login" }, "Extra text: “-login”.", "Texte ajouté : « -login »."],
    [{ kind: "missing", text: "-" }, "The hyphen is missing.", "Il manque le trait d’union."],
    [{ kind: "swap", from: "rp", to: "pr" }, "“rp” written as “pr”.", "« rp » écrit « pr »."],
    [
      { kind: "ending", from: ".com", to: ".co" },
      "Ends in “.co” instead of “.com”.",
      "Se termine par « .co » au lieu de « .com ».",
    ],
    [
      { kind: "unlike" },
      "A different name made to look like ours.",
      "Un autre nom, fait pour ressembler au nôtre.",
    ],
  ];
  for (const [change, en, fr] of cases) {
    assert.equal(changeLine(change, "en"), en);
    assert.equal(changeLine(change, "fr"), fr);
  }
});

test("a card for a plain lookalike holds the marks, the change and the steps", () => {
  const card = buildCard({ sighting: bare("acme-c0rp.com"), domain, user, lang: "en", now: NOW });
  assert.equal(card.lang, "en");
  assert.equal(card.htmlLang, "en");
  assert.equal(card.lookalike, "acme-c0rp.com");
  assert.ok(card.fake.some((s) => s.mark === "changed" && s.text === "0"));
  assert.equal(card.tells[0], "The number 0 in place of the letter “o”.");
  assert.equal(card.tells.length, 1);
  assert.equal(card.actions.length, 5);
  assert.match(card.t.kicker, /^Acme Corp staff briefing$/);
  assert.match(card.actions[3], /your IT or security team/);
  assert.equal(card.preparedOn, "2026-11-29");
  assert.equal(card.screenshot, null);
  assert.equal(card.hasGap, false);
});

test("signal tells appear only when the watch holds the fact", () => {
  const sighting = bare("acme-c0rp.com", {
    dns: { mx: ["mx.evil.example"] },
    infra: { parked: true },
    rdap: { registeredAt: new Date("2026-11-20T00:00:00Z") },
    cert: { fingerprint256: "ab" },
    http: { hasPasswordForm: true, brandTermFound: true },
  });
  const en = buildCard({ sighting, domain, user, lang: "en", now: NOW }).tells.join("\n");
  assert.match(en, /Registered on 2026-11-20, 9 days ago\./);
  assert.match(en, /can receive email/);
  assert.match(en, /asks for a password/);
  assert.match(en, /uses our name or looks like our site/);
  assert.match(en, /padlock does not mean a site is safe/);
  assert.match(en, /parked page/);
  const fr = buildCard({ sighting, domain, user, lang: "fr", now: NOW }).tells.join("\n");
  assert.match(fr, /Enregistrée le 2026-11-20, il y a 9 jours\./);
  assert.match(fr, /recevoir des courriels/);
  assert.match(fr, /mot de passe/);
});

test("an old registration and a low page similarity add nothing", () => {
  const sighting = bare("acme-c0rp.com", {
    rdap: { registeredAt: new Date("2025-01-01T00:00:00Z") },
    http: { similarity: 0.2 },
  });
  const card = buildCard({ sighting, domain, user, lang: "en", now: NOW });
  assert.equal(card.tells.length, 1);
  const similar = bare("acme-c0rp.com", { http: { similarity: 0.8 } });
  assert.equal(
    buildCard({ sighting: similar, domain, user, lang: "en", now: NOW }).tells.length,
    2
  );
});

test("an IDN lookalike shows its Unicode form and tells the punycode", () => {
  const puny = domainToASCII("аcme-corp.com");
  const card = buildCard({ sighting: bare(puny), domain, user, lang: "en", now: NOW });
  assert.equal(card.lookalike, "аcme-corp.com");
  assert.ok(card.tells.some((t) => t.includes(puny)));
});

test("the report-to contact and company name fill the French card", () => {
  const card = buildCard({
    sighting: bare("acme-corp.co"),
    domain,
    user: { company: "Acme Corp", briefingReportTo: "securite@acme-corp.com" },
    lang: "fr",
    now: NOW,
  });
  assert.equal(card.htmlLang, "fr-CA");
  assert.equal(card.t.kicker, "Avis au personnel d\u2019Acme Corp");
  assert.match(card.actions[3], /securite@acme-corp\.com/);
  assert.match(card.actions[4], /avertissez securite@acme-corp\.com/);
  const anon = buildCard({
    sighting: bare("acme-corp.co"),
    domain,
    user: {},
    lang: "fr",
    now: NOW,
  });
  assert.equal(anon.t.kicker, "Avis au personnel");
  assert.match(anon.actions[3], /votre équipe TI ou sécurité/);
});

test("no card text uses an em or en dash", () => {
  const sighting = bare("acmecorp.com", {
    dns: { mx: ["mx"] },
    infra: { parked: true },
    cert: { fingerprint256: "ab" },
    http: { hasPasswordForm: true, brandTermFound: true },
    rdap: { registeredAt: NOW },
  });
  for (const lang of ["en", "fr"]) {
    const card = buildCard({ sighting, domain, user, lang, now: NOW });
    const text = JSON.stringify(card);
    assert.doesNotMatch(text, /[–—]/, lang);
    assert.equal(card.hasGap, true);
    assert.ok(card.t.legend.length > 0);
  }
});

test("a missing gap leaves the red-bar sentence out of the legend", () => {
  const card = buildCard({ sighting: bare("acme-c0rp.com"), domain, user, lang: "en", now: NOW });
  assert.doesNotMatch(card.t.legend, /red bar/i);
});

test("the screenshot provider is used only for PNG or JPEG under 2 MB", async () => {
  assert.equal(await loadScreenshot(bare("x.com")), null);
  setScreenshotProvider(async () => ({ bytes: PNG, takenAt: new Date("2026-11-28T00:00:00Z") }));
  const shot = await loadScreenshot(bare("x.com"));
  assert.equal(shot.type, "image/png");
  assert.match(shot.dataUri, /^data:image\/png;base64,/);
  const card = buildCard({
    sighting: bare("acme-c0rp.com"),
    domain,
    user,
    lang: "en",
    now: NOW,
    screenshot: shot,
  });
  assert.equal(card.t.caption, "Screenshot taken 2026-11-28");

  setScreenshotProvider(async () => ({ bytes: Buffer.from("<svg onload=alert(1)>") }));
  assert.equal(await loadScreenshot(bare("x.com")), null);
  setScreenshotProvider(async () => ({
    bytes: Buffer.concat([PNG, Buffer.alloc(2 * 1024 * 1024)]),
  }));
  assert.equal(await loadScreenshot(bare("x.com")), null);
  setScreenshotProvider(async () => {
    throw new Error("capture down");
  });
  assert.equal(await loadScreenshot(bare("x.com")), null);
});
