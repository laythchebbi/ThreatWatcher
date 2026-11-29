require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { STRINGS, fill, money } = require("../src/services/dossier/i18n");
const { POLICIES } = require("../src/services/dossier/policies");

/** Every leaf string with its dotted path. */
function leaves(obj, prefix = "") {
  return Object.entries(obj).flatMap(([k, v]) => {
    const p = prefix ? `${prefix}.${k}` : k;
    if (typeof v === "string") return [[p, v]];
    if (Array.isArray(v)) return v.map((s, i) => [`${p}.${i}`, s]);
    return leaves(v, p);
  });
}

const placeholders = (s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

test("English and French have the same keys and the same placeholders", () => {
  const en = new Map(leaves(STRINGS.en));
  const fr = new Map(leaves(STRINGS.fr));
  assert.deepEqual([...fr.keys()].sort(), [...en.keys()].sort());
  for (const [k, v] of en) assert.deepEqual(placeholders(fr.get(k)), placeholders(v), k);
});

test("no em or en dashes, and the notice is in both languages", () => {
  for (const lang of ["en", "fr"]) {
    for (const [k, v] of leaves(STRINGS[lang])) {
      assert.doesNotMatch(v, /[–—]/, `${lang}.${k}`);
      assert.doesNotMatch(v, /\b(Federal|Bureau|Agency|Department of)\b/i, `${lang}.${k}`);
    }
  }
  assert.equal(STRINGS.en.noticeShort, "Not legal advice");
  assert.equal(STRINGS.fr.noticeShort, "Ceci n’est pas un avis juridique");
});

test("every policy, provider and fee the data names has words in both languages", () => {
  for (const lang of ["en", "fr"]) {
    const T = STRINGS[lang];
    for (const [id, p] of Object.entries(POLICIES)) {
      assert.ok(T.policies[id] && T.policies[id].name, `${lang} policy ${id}`);
      for (const pr of p.providers) {
        assert.ok(T.providers[pr.id], `${lang} provider ${pr.id}`);
        if (pr.note) assert.ok(T.providerNotes[pr.note], `${lang} note ${pr.note}`);
        for (const fee of pr.fees || []) assert.ok(T.fees[fee.what], `${lang} fee ${fee.what}`);
      }
    }
  }
});

test("fill and money", () => {
  assert.equal(fill("a {x} b {y}", { x: 1, y: "z" }), "a 1 b z");
  assert.equal(money("en", 1500, "USD"), "USD 1,500");
  const nb = "\u00a0";
  assert.equal(money("fr", 1500, "USD"), `1${nb}500${nb}$${nb}US`);
  assert.equal(money("fr", 375, "CAD"), `375${nb}$${nb}CA`);
  assert.equal(money("fr", 550, "EUR"), `550${nb}\u20ac`);
  assert.equal(money("en", 550, "EUR"), "EUR 550");
});
