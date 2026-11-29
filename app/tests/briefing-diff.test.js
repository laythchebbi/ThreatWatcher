const { test } = require("node:test");
const assert = require("node:assert/strict");
const { domainToASCII } = require("node:url");
const { compareDomains } = require("../src/services/briefing/diff");

/** "acme-c[0]rp.com" style string of the fake segments, gaps shown as "|". */
const show = (segs) =>
  segs.map((s) => (s.mark === "gap" ? "|" : s.mark === "same" ? s.text : `[${s.text}]`)).join("");

test("one swapped character is highlighted on both lines", () => {
  const r = compareDomains("acme-corp.com", "acme-c0rp.com");
  assert.equal(show(r.fake), "acme-c[0]rp.com");
  assert.equal(show(r.real), "acme-c[o]rp.com");
  assert.deepEqual(r.changes, [{ kind: "sub", from: "o", to: "0" }]);
  assert.equal(r.unicode, "acme-c0rp.com");
});

test("an extra character is marked as added", () => {
  const r = compareDomains("acme-corp.com", "acme-corrp.com");
  assert.equal(r.fake.filter((s) => s.mark === "added").length, 1);
  assert.deepEqual(r.changes, [{ kind: "added", text: "r" }]);
  assert.equal(show(r.real), "acme-corp.com");
});

test("a missing character leaves a gap in the fake and a mark on the real one", () => {
  const r = compareDomains("acme-corp.com", "acmecorp.com");
  assert.equal(show(r.fake), "acme|corp.com");
  assert.equal(show(r.real), "acme[-]corp.com");
  assert.deepEqual(r.changes, [{ kind: "missing", text: "-" }]);
});

test("two neighbours swapped is one change", () => {
  const r = compareDomains("acme-corp.com", "acme-copr.com");
  assert.equal(show(r.fake), "acme-co[pr].com");
  assert.deepEqual(r.changes, [{ kind: "swap", from: "rp", to: "pr" }]);
});

test("a different ending is compared whole", () => {
  const r = compareDomains("acme-corp.com", "acme-corp.co");
  assert.equal(show(r.fake), "acme-corp[.co]");
  assert.equal(show(r.real), "acme-corp[.com]");
  assert.deepEqual(r.changes, [{ kind: "ending", from: ".com", to: ".co" }]);
});

test("added words are one change", () => {
  const r = compareDomains("acme-corp.com", "acme-corp-login.com");
  assert.equal(show(r.fake), "acme-corp[-login].com");
  assert.deepEqual(r.changes, [{ kind: "added", text: "-login" }]);
});

test("rn in place of m reads as one replacement", () => {
  const r = compareDomains("acme.com", "acrne.com");
  assert.equal(show(r.fake), "ac[rn]e.com");
  assert.deepEqual(r.changes, [{ kind: "sub", from: "m", to: "rn" }]);
});

test("a Cyrillic homoglyph shows the Unicode form and keeps the punycode", () => {
  const puny = domainToASCII("аcme-corp.com");
  assert.match(puny, /^xn--/);
  const r = compareDomains("acme-corp.com", puny);
  assert.equal(r.unicode, "аcme-corp.com");
  assert.equal(r.punycode, puny);
  assert.equal(show(r.fake), "[а]cme-corp.com");
  assert.deepEqual(r.changes, [{ kind: "sub", from: "a", to: "а" }]);
});

test("changes in the name and the ending are both listed", () => {
  const r = compareDomains("acme-corp.com", "acme-c0rp.net");
  assert.deepEqual(r.changes, [
    { kind: "sub", from: "o", to: "0" },
    { kind: "ending", from: ".com", to: ".net" },
  ]);
});

test("a name that shares little with ours is called unlike, not a list of edits", () => {
  const r = compareDomains("acme-corp.com", "zyxwvu-pq.com");
  assert.deepEqual(r.changes, [{ kind: "unlike" }]);
  assert.equal(show(r.fake), "[zyxwvu-pq].com");
});

test("an identical name gives no changes and no marks", () => {
  const r = compareDomains("acme-corp.com", "ACME-corp.com");
  assert.deepEqual(r.changes, []);
  assert.equal(show(r.fake), "acme-corp.com");
});

test("segments join back to the full names", () => {
  for (const fake of ["acme-c0rp.com", "acmecorp.com", "acme-copr.co.uk", "xacme-corp.com"]) {
    const r = compareDomains("acme-corp.com", fake);
    assert.equal(r.fake.map((s) => s.text).join(""), fake);
    assert.equal(r.real.map((s) => s.text).join(""), "acme-corp.com");
  }
});
