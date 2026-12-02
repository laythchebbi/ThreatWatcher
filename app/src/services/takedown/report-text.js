/** Plain-text pieces every channel's report shares. Facts only, from the case's evidence. */

const day = (d) => (d ? new Date(d).toISOString().slice(0, 10) : null);
const time = (d) => (d ? `${new Date(d).toISOString().slice(0, 16).replace("T", " ")} UTC` : null);

/** "Pat Doe, Acme Corp <p@example.com>" from the settings, falling back to the profile. */
function reporter(ctx) {
  const s = ctx.settings || {};
  const u = ctx.user || {};
  const name = s.reporterName || u.name || "";
  const email = s.reporterEmail || u.email || "";
  const org = u.company || "";
  return { name, email, org, line: [name, org].filter(Boolean).join(", ") + ` <${email}>` };
}

/** The evidence block, one fact per line, skipping what we do not know. */
function evidenceLines(c) {
  const e = c.evidence || {};
  const lines = [
    ["Lookalike domain", c.lookalike],
    ["URL", c.url],
    ["Imitates", c.protectedDomain],
    ["First seen by us", time(e.firstSeenAt)],
    ["Registrar", e.registrar],
    ["Registered", day(e.registeredAt)],
    ["IP addresses", (e.a || []).join(", ")],
    ["Name servers", (e.ns || []).join(", ")],
    ["Mail servers (MX)", (e.mx || []).join(", ")],
    [
      "TLS certificate",
      e.certIssuer ? `${e.certIssuer}, valid from ${day(e.certNotBefore)}` : null,
    ],
    [
      "Page",
      e.pageStatus ? `HTTP ${e.pageStatus}${e.pageTitle ? `, title "${e.pageTitle}"` : ""}` : null,
    ],
    ["Login form on the page", e.hasPasswordForm ? "yes, it asks for a password" : null],
    ["Brand name on the page", e.brandTermFound ? "yes" : null],
  ];
  return lines.filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`);
}

/** One sentence on what the site does, from the facts we hold. */
function summary(c) {
  const e = c.evidence || {};
  if (e.hasPasswordForm)
    return `${c.lookalike} imitates ${c.protectedDomain} and serves a login page that asks for a password. We believe it is a phishing site.`;
  if ((e.mx || []).length)
    return `${c.lookalike} imitates ${c.protectedDomain} and is set up to send and receive mail. We believe it is being used to impersonate us.`;
  return `${c.lookalike} imitates ${c.protectedDomain} and was registered without our authorisation. We believe it is being used to impersonate us.`;
}

/** The common body: summary, evidence, request, signature. */
/** @param {any} c @param {any} ctx @param {{ greeting?: string, ask?: string }} [opts] */
function body(c, ctx, { greeting = "Hello,", ask } = {}) {
  const r = reporter(ctx);
  return [
    greeting,
    "",
    summary(c),
    "",
    ...evidenceLines(c),
    "",
    ask ||
      "Please suspend the domain or remove the content, and tell us what you did or why you will not act.",
    "",
    "Regards,",
    r.line.trim(),
  ].join("\n");
}

module.exports = { reporter, evidenceLines, summary, body, day, time };
