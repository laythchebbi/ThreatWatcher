const { html } = require("../../lib/mail-templates");
const { fmtTime } = require("../../lib/view-helpers");
const { env } = require("../../config");

/** "Block pending" warning: what is blocked, where, from when, and how to cancel. */
function blockPending({ host, activateAt, expiresAt }) {
  const subject = `Block pending: ${host}`;
  const paragraphs = [
    `${host} will be blocked in your Microsoft 365 at ${fmtTime(activateAt)} UTC, until ${fmtTime(expiresAt)} UTC.`,
    "Defender for Endpoint stops devices from opening it, and the Tenant Allow/Block List quarantines mail from it and links to it, once your scheduled script next runs.",
    "If this is a mistake, cancel it on the Blocking page before then.",
  ];
  const link = { href: `${env.BASE_URL}/blocking`, label: "Open Blocking" };
  return {
    subject,
    text: [...paragraphs, link.href].join("\n\n"),
    html: html(subject, paragraphs, link),
  };
}

module.exports = { blockPending };
