require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  FRAMEWORKS,
  FRAMEWORK_IDS,
  REGISTER_ITEMS,
  CHECKED_ON,
  BANNED,
} = require("../src/services/compliance/frameworks");

const LANGS = ["en", "fr"];
const SUPPORTS = { en: /supports? evidence for/i, fr: /appuient? la preuve/i };

/** Every string inside a value, however deep. */
function strings(v) {
  if (typeof v === "string") return [v];
  if (Array.isArray(v)) return v.flatMap(strings);
  if (v && typeof v === "object") return Object.values(v).flatMap(strings);
  return [];
}

test("four frameworks, in a fixed order", () => {
  assert.deepEqual(FRAMEWORK_IDS, ["pci", "iso", "nis2", "law25"]);
  assert.deepEqual(Object.keys(FRAMEWORKS), FRAMEWORK_IDS);
});

test("each framework has both languages, a dated source and a file name", () => {
  assert.equal(CHECKED_ON, "2026-11-29");
  for (const id of FRAMEWORK_IDS) {
    const f = FRAMEWORKS[id];
    assert.equal(f.checkedOn, CHECKED_ON, id);
    assert.match(f.file, /^[a-z0-9.-]+$/, id);
    for (const lang of LANGS) {
      for (const key of [
        "name",
        "short",
        "requirement",
        "shows",
        "limits",
        "statement",
        "source",
      ]) {
        assert.ok(f[lang][key] && f[lang][key].length > 10, `${id}.${lang}.${key}`);
      }
      assert.match(f[lang].statement, SUPPORTS[lang], `${id}.${lang}.statement`);
      assert.match(f[lang].source, /2026-11-29/, `${id}.${lang}.source dated`);
    }
  }
});

test("the references carry the right numbers", () => {
  assert.match(FRAMEWORKS.pci.en.name, /PCI DSS v4\.0\.1.*5\.4\.1/);
  assert.match(FRAMEWORKS.iso.en.name, /ISO\/IEC 27001:2022.*5\.7/);
  assert.match(FRAMEWORKS.nis2.en.name, /2022\/2555.*Article 23/);
  assert.match(FRAMEWORKS.nis2.fr.name, /2022\/2555.*article 23/);
  assert.match(FRAMEWORKS.law25.en.requirement, /section 3\.8/);
  assert.match(FRAMEWORKS.law25.en.requirement, /section 7\b/i);
  assert.match(FRAMEWORKS.law25.fr.requirement, /article 3\.8/);
  assert.match(FRAMEWORKS.nis2.en.requirement, /24 hours/);
  assert.match(FRAMEWORKS.nis2.en.requirement, /72 hours/);
  assert.match(FRAMEWORKS.nis2.en.requirement, /one month/);
  assert.match(FRAMEWORKS.nis2.fr.requirement, /24 heures/);
  assert.match(FRAMEWORKS.nis2.fr.requirement, /72 heures/);
});

test("the Law 25 register has the eight items of section 7, in both languages", () => {
  assert.equal(REGISTER_ITEMS.length, 8);
  REGISTER_ITEMS.forEach((item, i) => {
    for (const lang of LANGS)
      assert.match(item[lang], new RegExp(`^${i + 1} `), `${i + 1}.${lang}`);
  });
  assert.match(REGISTER_ITEMS[3].fr, /prise de connaissance/);
  assert.match(REGISTER_ITEMS[5].en, /whether/);
});

test("no text claims the organisation is compliant, and none has dashes or arrows", () => {
  const all = strings({ FRAMEWORKS, REGISTER_ITEMS });
  assert.ok(all.length > 60);
  for (const s of all) {
    assert.doesNotMatch(s, BANNED, s);
    assert.doesNotMatch(s, /[\u2013\u2014\u2192]/, `dash or arrow in: ${s}`);
  }
  assert.match("Compliant", BANNED);
  assert.match("non conforme", BANNED);
  assert.match("conformes", BANNED);
  assert.doesNotMatch("compliance evidence", BANNED);
});
