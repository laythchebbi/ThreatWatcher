require("./helpers/env");
const { test, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const { domainToASCII } = require("node:url");
const TLDS = require("../data/phishing-tlds.json");
const advisor = require("../src/services/advisor");

const {
  fold,
  registrable,
  tldRisk,
  comboWord,
  registeredNames,
  rankCandidates,
  registerAiNameSource,
  collectAiNames,
  _resetSources,
} = advisor;

afterEach(() => _resetSources());

const DOMAIN = { name: "acme-corp.com" };

test("TLD data: two lists of 20 bare lower-case TLDs, com leads by count", () => {
  for (const list of [TLDS.byCount, TLDS.byScore]) {
    assert.equal(list.length, 20);
    assert.equal(new Set(list).size, 20);
    for (const t of list) assert.match(t, /^[a-z]+$/);
  }
  assert.equal(TLDS.byCount[0], "com");
  assert.ok(TLDS.source && TLDS.period);
});

test("fold maps digits, letter pairs and accents onto what they look like", () => {
  assert.equal(fold("acme-c0rp").skeleton, fold("acme-corp").skeleton);
  assert.equal(fold("acrne-corp").skeleton, fold("acme-corp").skeleton);
  assert.equal(fold("pay1ink").skeleton, fold("paylink").skeleton);
  assert.equal(fold("vvidget").skeleton, fold("widget").skeleton);
  assert.equal(fold("acmé-corp").skeleton, fold("acme-corp").skeleton);
  assert.deepEqual(fold("acme-c0rp").swaps, ["0 for o"]);
  assert.deepEqual(fold("acrne-corp").swaps, ["rn for m"]);
});

test("fold reads punycode labels and folds Cyrillic and Greek lookalikes", () => {
  const label = domainToASCII("аcme-corp.com").split(".")[0]; // Cyrillic а
  assert.match(label, /^xn--/);
  const f = fold(label);
  assert.equal(f.skeleton, fold("acme-corp").skeleton);
  assert.ok(f.swaps.some((s) => /Cyrillic/.test(s)));
  assert.equal(fold("αcme-corp").skeleton, fold("acme-corp").skeleton); // Greek alpha
});

test("registrable keeps the last two labels, or three under a two-part suffix", () => {
  assert.equal(registrable("login.acme-help.com"), "acme-help.com");
  assert.equal(registrable("www.acme.co.uk"), "acme.co.uk");
  assert.equal(registrable("ACME-help.com."), "acme-help.com");
  assert.equal(registrable("https://portal.acme-sso.io/path?q=1"), "acme-sso.io");
  assert.equal(registrable("not a domain"), null);
  assert.equal(registrable("localhost"), null);
});

test("tldRisk ranks own TLD and com first, then the phishing lists, then the rest", () => {
  assert.equal(tldRisk("com", "ca", TLDS).value, 1);
  assert.equal(tldRisk("ca", "ca", TLDS).value, 1);
  assert.match(tldRisk("ca", "ca", TLDS).reason, /same TLD as your domain/);
  assert.equal(tldRisk("top", "com", TLDS).value, 0.8);
  assert.match(tldRisk("top", "com", TLDS).reason, /most phishing domains/);
  assert.equal(tldRisk("help", "com", TLDS).value, 0.7);
  assert.match(tldRisk("help", "com", TLDS).reason, /phishing domain score/);
  assert.equal(tldRisk("museum", "com", TLDS).value, 0.3);
  assert.equal(tldRisk("museum", "com", TLDS).reason, null);
});

test("comboWord finds the brand joined to a lure word, either side", () => {
  assert.equal(comboWord("acme-corp-login", "acme-corp"), "login");
  assert.equal(comboWord("acme-corpsso", "acme-corp"), "sso");
  assert.equal(comboWord("payroll-acme-corp", "acme-corp"), "payroll");
  assert.equal(comboWord("myacme-corp", "acme-corp"), "my");
  assert.equal(comboWord("acme-corp-blog", "acme-corp"), null);
  assert.equal(comboWord("acme-c0rp", "acme-corp"), null);
});

test("registeredNames keeps every name the watch has seen exist or own", () => {
  const set = registeredNames([
    { lookalike: "a.com", dns: { resolves: true } },
    { lookalike: "b.com", inactive: true, dns: { resolves: false } },
    { lookalike: "c.com", rdap: { registeredAt: new Date() } },
    { lookalike: "d.com", cert: { firstIssuedAt: new Date() } },
    { lookalike: "e.com", http: { status: 200 } },
    { lookalike: "f.com", rdap: { defensive: true } },
    { lookalike: "g.com", state: "ignored" },
    { lookalike: "h.com", dns: { resolves: false }, rdap: {}, cert: {}, http: {} },
  ]);
  assert.deepEqual([...set].sort(), [
    "a.com",
    "b.com",
    "c.com",
    "d.com",
    "e.com",
    "f.com",
    "g.com",
  ]);
});

test("rankCandidates drops registered names and the domain itself, orders by score", () => {
  const out = rankCandidates({
    domain: DOMAIN,
    candidates: ["acme-c0rp.com", "acme-corp.com", "acme-corp.top", "acmecorp.museum", "taken.com"],
    registered: new Set(["taken.com"]),
    data: TLDS,
  });
  const names = out.picks.map((p) => p.name);
  assert.equal(names[0], "acme-c0rp.com");
  assert.ok(!names.includes("acme-corp.com"));
  assert.ok(!names.includes("taken.com"));
  assert.ok(!names.includes("acmecorp.museum"), "low score and no fold match: not high-risk");
  assert.equal(out.excluded, 1);
  for (let i = 1; i < out.picks.length; i++)
    assert.ok(out.picks[i - 1].score >= out.picks[i].score);
});

test("each pick says in words why it ranks high", () => {
  const { picks } = rankCandidates({
    domain: DOMAIN,
    candidates: ["acme-c0rp.com", "acme-corp-login.top"],
    registered: new Set(),
    data: TLDS,
  });
  const homoglyph = picks.find((p) => p.name === "acme-c0rp.com");
  assert.equal(homoglyph.score, 90);
  assert.ok(homoglyph.reasons.some((r) => /reads as acme-corp \(0 for o\)/.test(r)));
  assert.ok(homoglyph.reasons.some((r) => /\.com/.test(r)));
  const combo = picks.find((p) => p.name === "acme-corp-login.top");
  assert.ok(combo.reasons.some((r) => /lure word "login"/.test(r)));
  assert.ok(combo.reasons.some((r) => /most phishing domains/.test(r)));
  for (const p of picks) for (const r of p.reasons) assert.equal(typeof r, "string");
});

test("a name that reads as the brand outranks combosquats and typos, short words included", () => {
  const { picks } = rankCandidates({
    domain: DOMAIN,
    candidates: [
      "acme-corpid.com",
      "acme-corpmy.com",
      "acme-corp-login.com",
      "acme-cprp.com",
      "acme-c0rp.com",
    ],
    registered: new Set(),
    data: TLDS,
  });
  const names = picks.map((p) => p.name);
  assert.equal(names[0], "acme-c0rp.com");
  const login = picks.find((p) => p.name === "acme-corp-login.com");
  const id = picks.find((p) => p.name === "acme-corpid.com");
  assert.equal(login.score, id.score, "every lure word counts the same; length does not");
  assert.ok(!login.reasons.some((r) => /similarity/.test(r)), "a combosquat is not also a typo");
  const typo = picks.find((p) => p.name === "acme-cprp.com");
  assert.ok(!typo || typo.score < login.score);
});

test("a same-name TLD swap says so instead of 'reads as'", () => {
  const { picks } = rankCandidates({
    domain: DOMAIN,
    candidates: ["acme-corp.top"],
    registered: new Set(),
    data: TLDS,
  });
  assert.equal(picks.length, 1);
  assert.ok(picks[0].reasons.some((r) => /same name under \.top/.test(r)));
});

test("AI-invented names score extra, pass the cut and carry their reason", () => {
  const { picks } = rankCandidates({
    domain: DOMAIN,
    candidates: ["acme-corp.museum"],
    aiNames: ["support.acmecorp-help.museum"],
    registered: new Set(),
    data: TLDS,
  });
  const ai = picks.find((p) => p.name === "acmecorp-help.museum");
  assert.ok(ai, "registrable form of the AI name is listed");
  assert.equal(ai.ai, true);
  assert.equal(ai.checked, false, "not among the permutations: not checked by the watch");
  assert.ok(ai.reasons.some((r) => /AI assistant/.test(r)));
});

test("an AI name already in the permutations is marked checked, and registered AI names drop", () => {
  const { picks } = rankCandidates({
    domain: DOMAIN,
    candidates: ["acme-corp-sso.com"],
    aiNames: ["acme-corp-sso.com", "acme-taken.com"],
    registered: new Set(["acme-taken.com"]),
    data: TLDS,
  });
  assert.equal(picks.length, 1);
  assert.equal(picks[0].checked, true);
  assert.equal(picks[0].ai, true);
});

test("limit caps the short list and highRisk counts the rest", () => {
  const candidates = ["a", "b", "c", "d", "e"].map((x) => `acme-corp-${x}.com`);
  candidates.push(...["login", "sso", "vpn"].map((w) => `acme-corp-${w}.com`));
  const out = rankCandidates({
    domain: DOMAIN,
    candidates,
    registered: new Set(),
    data: TLDS,
    limit: 2,
  });
  assert.equal(out.picks.length, 2);
  assert.ok(out.highRisk >= 3);
  assert.equal(out.considered, candidates.length);
});

test("IDN picks carry their Unicode form and a registry caveat", () => {
  const name = domainToASCII("аcme-corp.com");
  const { picks } = rankCandidates({
    domain: DOMAIN,
    candidates: [name],
    registered: new Set(),
    data: TLDS,
  });
  assert.equal(picks[0].unicode, "аcme-corp.com");
  assert.equal(picks[0].idn, true);
});

test("collectAiNames merges registered sources and survives one that throws", async () => {
  registerAiNameSource(async () => ["acme-help.com"]);
  registerAiNameSource(async () => {
    throw new Error("down");
  });
  registerAiNameSource(() => ["acme-help.com", "acme-desk.com"]);
  assert.deepEqual(await collectAiNames(DOMAIN), ["acme-help.com", "acme-desk.com"]);
});
