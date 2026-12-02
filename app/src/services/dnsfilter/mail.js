const { env } = require("../../config");
const mailer = require("../../lib/mailer");
const { html } = require("../../lib/mail-templates");
const { fmtTime } = require("../../lib/view-helpers");

/**
 * The warning email sent when a block is confirmed (spec "Warn before block"): what, where,
 * from when until when, and how to cancel. Kept here so lib/mail-templates.js stays untouched.
 * @param {{ email: string }} user
 * @param {{ host: string, activatesAt: Date, expiresAt: Date }} entry
 * @param {string[]} places
 */
function scheduled(user, entry, places) {
  const link = `${env.BASE_URL}/dns-filters`;
  const subject = `DNS block scheduled: ${entry.host}`;
  const where = places.length
    ? `It will apply in: ${places.join(", ")}.`
    : "No DNS filter is connected yet, so it will apply only once you connect one or set up a feed.";
  const paragraphs = [
    `${entry.host} and every name under it will be blocked from ${fmtTime(entry.activatesAt)} UTC until ${fmtTime(entry.expiresAt)} UTC.`,
    where,
    "People on your network will get a failed lookup (no such domain, or a refused query) instead of the page.",
    "Cancel before it starts, or remove it later, on the DNS filters page.",
  ];
  return mailer.send({
    to: user.email,
    subject,
    text: [...paragraphs, link].join("\n\n"),
    html: html(subject, paragraphs, { href: link, label: "Open DNS filters" }),
  });
}

module.exports = { scheduled };
