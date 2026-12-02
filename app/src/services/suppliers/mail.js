// Supplier-watch emails as { subject, text, html }, in the same shell as lib/mail-templates.
const { html } = require("../../lib/mail-templates");
const { eventLabel } = require("../../lib/view-helpers");

/** Break a domain so mail clients do not turn it into a link: acme-paper[.]com. */
const defang = (name) => String(name || "").replace(/\.(?=[^.]*$)/, "[.]");

const ADVICE =
  "If an email from one of these names asks you to change bank details or pay a new account, call the supplier on a number you already have before paying.";

/**
 * One alert for a finance contact: every event of this tick for one account.
 * @param {{ items: { supplier: string, supplierName?: string, lookalike?: string, kind: string, severity: string }[], more: number, link: string }} args
 */
function supplierAlert({ items, more, link }) {
  const suppliers = [...new Set(items.map((i) => i.supplierName || i.supplier))];
  const subject =
    suppliers.length === 1
      ? `Supplier lookalike alert: ${suppliers[0]}`
      : `Supplier lookalike alert: ${suppliers.length} suppliers`;
  const lines = items.map(
    (i) =>
      `${i.severity.toUpperCase()}: ${defang(i.lookalike || "")} looks like ${defang(i.supplier)}${i.supplierName ? ` (${i.supplierName})` : ""}. ${eventLabel(i.kind)}.`
  );
  if (more > 0) lines.push(`And ${more} more.`);
  const paragraphs = [
    "Threat Watcher found new activity on domains that look like your suppliers' domains.",
    ...lines,
    ADVICE,
  ];
  return {
    subject,
    text: [...paragraphs, `Details: ${link}`].join("\n\n"),
    html: html(subject, paragraphs, { href: link, label: "Open suppliers" }),
  };
}

/** Sent once to a new finance contact, so they know who set them and what they will get. */
function financeContactNotice({ accountEmail, company }) {
  const subject = "You will get supplier lookalike alerts from Threat Watcher";
  const who = company ? `${accountEmail} (${company})` : accountEmail;
  const paragraphs = [
    `${who} set this address as the finance contact for supplier lookalike alerts.`,
    "When someone registers a domain that looks like one of their key suppliers' domains and sets it up for mail or a website, you will get an email listing it.",
    ADVICE,
    `If this address should not get these alerts, ask ${accountEmail} to change it.`,
  ];
  return { subject, text: paragraphs.join("\n\n"), html: html(subject, paragraphs) };
}

module.exports = { defang, supplierAlert, financeContactNotice };
