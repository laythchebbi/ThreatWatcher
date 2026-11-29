// Plain-text ticket content shared by every PSA builder. No HTML: Autotask's description is
// plain text only, and the others accept plain text.

/** Cut to `max` characters, ending with an ellipsis when cut. */
function clip(s, max) {
  const v = String(s ?? "");
  return v.length <= max ? v : `${v.slice(0, max - 1)}…`;
}

const yes = (v) => (v ? "yes" : "no");

/**
 * @param {{ client: { name: string, ref?: string }, domain: string, link?: string,
 *   sighting: { lookalike: string, severity: string, firstSeenAt?: Date,
 *     dns?: { resolves?: boolean, mx?: string[] }, http?: { hasPasswordForm?: boolean } } }} input
 * @returns {{ summary: string, details: string }}
 */
function ticketText({ client, domain, sighting, link }) {
  const ref = client.ref ? ` (${client.ref})` : "";
  const lines = [
    `Client: ${client.name}${ref}`,
    `Protected domain: ${domain}`,
    `Lookalike: ${sighting.lookalike}`,
    `Severity: ${sighting.severity}`,
    sighting.firstSeenAt
      ? `First seen (UTC): ${new Date(sighting.firstSeenAt).toISOString()}`
      : null,
    `Resolves: ${yes(sighting.dns && sighting.dns.resolves)}`,
    `Mail server (MX): ${yes(sighting.dns && sighting.dns.mx && sighting.dns.mx.length)}`,
    `Sign-in form on the page: ${yes(sighting.http && sighting.http.hasPasswordForm)}`,
    link ? `Details: ${link}` : null,
  ].filter(Boolean);
  return {
    summary: `Lookalike of ${domain}: ${sighting.lookalike} (${sighting.severity})`,
    details: lines.join("\n"),
  };
}

module.exports = { ticketText, clip };
