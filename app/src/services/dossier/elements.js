const { domainToUnicode } = require("node:url");

/**
 * Map what the watch observed about one lookalike to the three elements that every
 * forum here asks for (UDRP 4(a), URS 1.2.6, CDRP 4.1). The output is codes and
 * values only; the view words them in English or French. Nothing here is a legal
 * conclusion: "supports" means the fact is the kind a complainant cites for that
 * element, "context" means it helps a reader but proves little on its own.
 */

const DAY_MS = 24 * 3600_000;
const CERT_SOON_DAYS = 30;
const PAGE_COPY_MIN = 0.5;

const day = (d) => (d ? new Date(d).toISOString().slice(0, 10) : null);

/** "acme-corp" from "acme-corp.com": the label a lookalike imitates. */
function brandLabel(name) {
  return String(name || "").split(".")[0];
}

function unicodeForm(name) {
  const u = domainToUnicode(name);
  return u && u !== name ? u : null;
}

/** @param {{ domain: any, sighting: any, events?: any[], mentions?: any[] }} input */
function mapEvidence({ domain, sighting: s, events = [], mentions = [] }) {
  const dns = s.dns || {};
  const http = s.http || {};
  const rdap = s.rdap || {};
  const cert = s.cert || {};
  const infra = s.infra || {};
  const label = brandLabel(domain.name);
  const unicode = unicodeForm(s.lookalike);
  const registeredAt = rdap.registeredAt ? new Date(rdap.registeredAt) : null;
  const pageCopy = typeof http.similarity === "number" && http.similarity >= PAGE_COPY_MIN;
  const loginClone = Boolean(http.hasPasswordForm && (http.brandTermFound || pageCopy));

  /** @type {{ code: string, strength: "supports"|"context", at?: string|null, vars?: object }[]} */
  const similar = [
    { code: "names", strength: "context", vars: { lookalike: s.lookalike, own: domain.name } },
  ];
  if (typeof s.similarity === "number")
    similar.push({
      code: "similarity_score",
      strength: s.similarity >= 0.8 ? "supports" : "context",
      vars: { score: s.similarity.toFixed(2) },
    });
  if (s.punycode && unicode)
    similar.push({ code: "idn_homograph", strength: "supports", vars: { unicode } });
  if (s.substring) similar.push({ code: "contains_brand", strength: "supports", vars: { label } });

  const noInterest = [];
  if (loginClone)
    noInterest.push({
      code: "login_clone",
      strength: "supports",
      at: day(http.fetchedAt),
      vars: { title: http.title || "" },
    });
  if (pageCopy)
    noInterest.push({
      code: "page_copy",
      strength: "supports",
      at: day(http.fetchedAt),
      vars: { pct: Math.round(http.similarity * 100) },
    });
  if (infra.parked)
    noInterest.push({ code: "parked", strength: "context", at: day(http.fetchedAt) });
  else if (dns.resolves && !http.status)
    noInterest.push({ code: "no_content", strength: "context" });
  if (!dns.resolves) noInterest.push({ code: "not_resolving", strength: "context" });

  const badFaith = [];
  if (registeredAt)
    badFaith.push({
      code: "registered_on",
      strength: "context",
      at: day(registeredAt),
      vars: { registrar: String(rdap.registrar || "").replace(/\.+$/, "") },
    });
  if (cert.firstIssuedAt) {
    const days = registeredAt
      ? Math.round((new Date(cert.firstIssuedAt).getTime() - registeredAt.getTime()) / DAY_MS)
      : null;
    if (days !== null && days >= 0 && days <= CERT_SOON_DAYS)
      badFaith.push({
        code: "cert_soon",
        strength: "supports",
        at: day(cert.firstIssuedAt),
        vars: { days },
      });
    else
      badFaith.push({
        code: "cert_issued",
        strength: "context",
        at: day(cert.firstIssuedAt),
        vars: { issuer: cert.issuer || "" },
      });
  }
  if ((dns.mx || []).length)
    badFaith.push({
      code: "mail_ready",
      strength: "supports",
      vars: { mx: dns.mx.slice(0, 3).join(", ") },
    });
  if (loginClone)
    badFaith.push({ code: "login_clone_use", strength: "supports", at: day(http.fetchedAt) });
  const needles = [s.lookalike, unicode].filter(Boolean).map((n) => n.toLowerCase());
  const named = mentions.filter((m) =>
    needles.some((n) =>
      String(m.excerpt || "")
        .toLowerCase()
        .includes(n)
    )
  );
  if (named.length)
    badFaith.push({
      code: "leak_mentions",
      strength: "supports",
      at: day(named.map((m) => new Date(m.firstSeenAt)).sort((a, b) => +a - +b)[0]),
      vars: { count: named.length },
    });
  if (s.ml && s.ml.label === 1 && typeof s.ml.score === "number")
    badFaith.push({
      code: "classifier",
      strength: "context",
      vars: { score: s.ml.score.toFixed(2) },
    });

  const badFaithGaps = [];
  if (registeredAt) badFaithGaps.push({ code: "prior_rights", vars: { date: day(registeredAt) } });
  else badFaithGaps.push({ code: "registration_date" });
  badFaithGaps.push({ code: "capture_evidence" });

  const warnings = [];
  if (rdap.defensive) warnings.push("defensive");
  if (s.inactive || !dns.resolves) warnings.push("inactive");

  return {
    elements: [
      { id: "similar", evidence: similar, gaps: [{ code: "mark_registration", vars: { label } }] },
      {
        id: "no_interest",
        evidence: noInterest,
        gaps: [{ code: "no_licence" }, { code: "not_known_by" }],
      },
      { id: "bad_faith", evidence: badFaith, gaps: badFaithGaps },
    ],
    facts: {
      lookalike: s.lookalike,
      unicode,
      own: domain.name,
      registrar: rdap.registrar || null,
      registeredAt: day(registeredAt),
      firstSeenAt: day(s.firstSeenAt),
      a: dns.a || [],
      mx: dns.mx || [],
      ns: dns.ns || [],
      certIssuer: cert.issuer || null,
      certFirstIssued: day(cert.firstIssuedAt),
      pageStatus: http.status || null,
      pageTitle: http.title || null,
      finalHost: http.finalHost || null,
      severity: s.severity || null,
    },
    log: [...events]
      .sort((a, b) => new Date(a.at).getTime() - new Date(b.at).getTime())
      .map((e) => ({ at: e.at, kind: e.kind, severity: e.severity })),
    warnings,
  };
}

module.exports = { mapEvidence, brandLabel, CERT_SOON_DAYS, PAGE_COPY_MIN };
