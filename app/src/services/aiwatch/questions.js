const { splitDomain } = require("../watch/permute");

// What a member of the public types into an assistant. Login ones come first: they matter most.
const TEMPLATES = [
  "{brand} login",
  "{brand} login page URL",
  "{brand} support phone number",
  "{brand} customer service contact",
];
const MAX_QUESTIONS = 8;

/** The brand as people write it: the label with hyphens as spaces, then the first other term. */
function brandsFor(domain) {
  const label = splitDomain(domain.name).label.replace(/-/g, " ");
  const seen = new Set([label.toLowerCase()]);
  const brands = [label];
  for (const raw of domain.terms || []) {
    const term = String(raw).trim();
    if (!term || seen.has(term.toLowerCase())) continue;
    brands.push(term);
    break;
  }
  return brands;
}

/** @param {{ name: string, terms?: string[] }} domain @returns {string[]} */
function questionsFor(domain) {
  const out = [];
  for (const brand of brandsFor(domain)) {
    for (const t of TEMPLATES) out.push(t.replace("{brand}", brand));
  }
  return [...new Set(out)].slice(0, MAX_QUESTIONS);
}

function isLoginQuestion(question) {
  return /\b(login|log in|sign in|password)\b/i.test(question);
}

module.exports = { questionsFor, isLoginQuestion, TEMPLATES };
