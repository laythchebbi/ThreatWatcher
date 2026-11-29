const { test } = require("node:test");
const assert = require("node:assert/strict");
const n = require("../src/services/people/names");

const nadia = n.buildMatcher({ firstName: "Nadia", lastName: "Haddad-Lévesque" });
const jean = n.buildMatcher({ firstName: "Jean", lastName: "Tremblay" });
const mike = n.buildMatcher({
  firstName: "Michael",
  lastName: "O'Sullivan",
  otherNames: ["Mick Sully"],
});
const brands = n.brandKeys(["acme-corp.com"], ["Acme"]);

test("fold strips accents, ligatures and apostrophes and lowercases", () => {
  assert.equal(n.fold("Hélène Côté"), "helene cote");
  assert.equal(n.fold("Straße Œuvre Ærø Łódź"), "strasse oeuvre aero lodz");
  assert.equal(n.fold("O’Brien L'Heureux"), "obrien lheureux");
});

test("fold keeps a map back to the original text", () => {
  const { text, map } = n.foldWithMap("Ça Straße");
  assert.equal(text, "ca strasse");
  assert.equal(map.length, text.length);
  assert.equal(map[text.indexOf("strasse") + 5], "Ça Stra".length); // second s of ß
});

test("spellKey meets common spellings", () => {
  assert.equal(n.spellKey("mohammed"), n.spellKey("mohamed"));
  assert.equal(n.spellKey("philippe"), n.spellKey("filipe"));
  assert.equal(n.spellKey("anne"), n.spellKey("ane"));
  assert.notEqual(n.spellKey("jean"), n.spellKey("joan"));
});

test("first-name equivalents match nicknames", () => {
  const bob = n.buildMatcher({ firstName: "Robert", lastName: "Gingras-Ouellet" });
  assert.ok(n.matchText("Contact Bob Gingras-Ouellet for wire approvals", bob, []));
  assert.ok(n.matchText("mike osullivan", mike, []));
  assert.ok(
    n.matchText(
      "Muhammad Al-Rashidi",
      n.buildMatcher({ firstName: "Mohamed", lastName: "Al Rashidi" }),
      []
    )
  );
});

test("matchText finds full, reversed, middle-initial, initial and alias forms", () => {
  assert.equal(n.matchText("Signed: NADIA HADDAD LEVESQUE, CEO", nadia, []).variant, "full");
  assert.equal(n.matchText("Haddad-Levesque, Nadia", nadia, []).variant, "reversed");
  assert.equal(n.matchText("Nadia K. Haddad-Lévesque", nadia, []).variant, "full");
  assert.equal(n.matchText("N. Haddad-Levesque", nadia, []).variant, "initial");
  assert.equal(n.matchText("ask Mick Sully", mike, []).variant, "alias");
  assert.equal(n.matchText("Nadia Haddadi", nadia, []), null);
  assert.equal(n.matchText("nothing here", nadia, []), null);
});

test("matchText reports the brand and the original offsets", () => {
  const text = "Liste: Hélène x, Nadia Haddad-Lévesque (acme) mot de passe";
  const m = n.matchText(text, nadia, brands);
  assert.equal(m.brand, true);
  assert.equal(text.slice(m.start, m.end), "Nadia Haddad-Lévesque");
  assert.equal(n.matchText("Nadia Haddad-Levesque", nadia, brands).brand, false);
});

test("matchDomain finds the name in labels and subdomains", () => {
  assert.equal(n.matchDomain("nadiahaddadlevesque.com", nadia, brands).variant, "full");
  assert.equal(n.matchDomain("nadia-haddad-levesque.ca", nadia, brands).variant, "full");
  assert.equal(n.matchDomain("haddadlevesque-nadia.net", nadia, brands).variant, "reversed");
  assert.equal(n.matchDomain("n-haddadlevesque.acme-corp.co", nadia, brands).variant, "initial");
  const m = n.matchDomain("login.nadiahaddadlevesque-acme.com", nadia, brands);
  assert.equal(m.brand, true);
  assert.equal(n.matchDomain("acme-corp.com", nadia, brands), null);
  assert.equal(n.matchDomain("nadiahaddadlevesque", nadia, brands).variant, "full"); // bare label
});

test("short full names need label token boundaries", () => {
  const li = n.buildMatcher({ firstName: "Li", lastName: "Wang" });
  assert.ok(n.matchDomain("li-wang.com", li, []));
  assert.ok(n.matchDomain("liwang.com", li, []));
  assert.equal(n.matchDomain("oliwangle.com", li, []), null);
});

test("isCommon flags frequent full names and short names", () => {
  assert.equal(n.isCommon({ firstName: "Jean", lastName: "Tremblay" }), true);
  assert.equal(n.isCommon({ firstName: "Marie", lastName: "Gagnon" }), true);
  assert.equal(n.isCommon({ firstName: "John", lastName: "Smith" }), true);
  assert.equal(n.isCommon({ firstName: "Li", lastName: "Wu" }), true);
  assert.equal(n.isCommon({ firstName: "Nadia", lastName: "Haddad-Lévesque" }), false);
  assert.equal(jean.common, true);
  assert.equal(
    n.buildMatcher({ firstName: "Zébulon", lastName: "Quintal", common: true }).common,
    true
  );
});

test("accepted: common names and initials need the brand", () => {
  const full = n.matchDomain("jeantremblay.com", jean, brands);
  assert.equal(n.accepted(full, jean), false);
  assert.equal(n.accepted(n.matchDomain("jeantremblay-acme.com", jean, brands), jean), true);
  assert.equal(n.accepted(n.matchText("N. Haddad-Levesque", nadia, brands), nadia), false);
  assert.equal(n.accepted(n.matchText("N. Haddad-Levesque at Acme", nadia, brands), nadia), true);
  assert.equal(n.accepted(n.matchText("Nadia Haddad-Levesque", nadia, brands), nadia), true);
  assert.equal(n.accepted(null, nadia), false);
});

test("registration candidates: name domains, brand combos, common names only with the brand", () => {
  const c = n.registrationCandidates(nadia, brands);
  for (const name of [
    "nadiahaddadlevesque.com",
    "nadia-haddadlevesque.ca",
    "haddadlevesquenadia.net",
    "nadiahaddadlevesque-acmecorp.com",
    "acme-nadiahaddadlevesque.ca",
  ])
    assert.ok(c.includes(name), name);
  assert.ok(c.length <= 60);
  assert.ok(
    c.every((d) => /^[a-z0-9-]{1,63}\.[a-z]+$/.test(d)),
    "valid names"
  );
  const common = n.registrationCandidates(jean, brands);
  assert.ok(common.length > 0);
  assert.ok(
    common.every((d) => /acme/.test(d)),
    "only brand combos for a common name"
  );
});

test("redactNames removes every name form from a log message", () => {
  const msg = "crt.sh 503 for https://crt.sh/?q=%25nadiahaddadlevesque%25 (Nadia Haddad-Lévesque)";
  const out = n.redactNames(msg, nadia);
  assert.doesNotMatch(out, /nadia|haddad|levesque|lévesque/i);
  assert.match(out, /crt\.sh 503/);
  assert.doesNotMatch(n.redactNames("Mick Sully osullivan", mike), /mick|sully|sullivan/i);
});
