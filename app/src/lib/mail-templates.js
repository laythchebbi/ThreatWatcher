// Every customer email as { subject, text, html }. The html is one small inline-styled
// wrapper in the Ops Center colours, readable with images off (no SVG: Gmail strips it).

const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]
  );

/** Wrap paragraphs (plain strings) and an optional button link in the branded html shell. */
function html(title, paragraphs, link) {
  const body = paragraphs
    .map((p) => `<p style="margin:0 0 14px;line-height:1.5">${esc(p)}</p>`)
    .join("");
  const button = link
    ? `<p style="margin:18px 0"><a href="${esc(link.href)}" style="display:inline-block;padding:10px 16px;background:#4fc3e8;color:#04121a;text-decoration:none;font-weight:600;letter-spacing:.08em;text-transform:uppercase;font-size:13px">${esc(link.label)}</a></p><p style="margin:0 0 14px;font-size:12px;color:#8aa8b6;word-break:break-all">${esc(link.href)}</p>`
    : "";
  return `<!doctype html><html><body style="margin:0;background:#05080d;color:#e3f2f8;font-family:Helvetica,Arial,sans-serif;font-size:14px"><div style="max-width:560px;margin:0 auto;padding:24px 20px"><div style="font-weight:700;letter-spacing:.12em;font-size:15px">THREAT WATCHER</div><div style="font-family:Menlo,monospace;font-size:12px;letter-spacing:.16em;color:#4fc3e8;margin-bottom:22px">OPS // LIVE</div><h1 style="font-size:18px;margin:0 0 16px;letter-spacing:.04em">${esc(title)}</h1>${body}${button}</div></body></html>`;
}

const mail = (subject, paragraphs, link) => ({
  subject,
  text: [...paragraphs, ...(link ? [link.href] : [])].join("\n\n"),
  html: html(subject, paragraphs, link),
});

module.exports = {
  esc,
  html,
  verifyEmail: ({ link }) =>
    mail(
      "Verify your Threat Watcher email",
      ["Confirm this address to start watching domains. The link works for one hour."],
      { href: link, label: "Verify email" }
    ),
  resetPassword: ({ link }) =>
    mail(
      "Reset your Threat Watcher password",
      [
        "Choose a new password with the link below. It works once, for one hour. Ignore this if you did not ask for it.",
      ],
      { href: link, label: "Choose a new password" }
    ),
  accountExists: ({ baseUrl }) =>
    mail("Someone tried to sign up with your Threat Watcher email", [
      "This address already has an account.",
      `If that was you, sign in at ${baseUrl}/login or reset your password at ${baseUrl}/forgot. Otherwise you can ignore this.`,
    ]),
  emailChangeConfirm: ({ link, newEmail }) =>
    mail(
      "Confirm your new Threat Watcher sign-in email",
      [
        `Open the link to make ${newEmail} your sign-in email. It works for 24 hours.`,
        "Until you do, your current email stays in place.",
      ],
      { href: link, label: "Confirm new email" }
    ),
  emailChangeNotice: ({ newEmail }) =>
    mail("Your Threat Watcher sign-in email is changing", [
      `Someone asked to change this account's sign-in email to ${newEmail}.`,
      "If it was not you, change your password now: the change only happens when the new address confirms it.",
    ]),
  emailTaken: () =>
    mail("Someone tried to use your email on another Threat Watcher account", [
      "Another account asked to switch its sign-in email to this address. Nothing changed on your account.",
      "If you know nothing about this, you can ignore it.",
    ]),
  passwordChanged: () =>
    mail("Your Threat Watcher password was changed", [
      "Your password was changed and every other signed-in device was signed out.",
      "If you did not do this, reset your password straight away.",
    ]),
  accountDeleted: () =>
    mail("Your Threat Watcher account was deleted", [
      "Your account and everything it watched were deleted, as you asked. No further alerts will be sent.",
    ]),
  // Scheduled report (services/reports/deliver.js): the wording arrives already localised.
  scheduledReport: ({ subject, paragraphs, link }) => mail(subject, paragraphs, link),
  connectorTest: ({ connectorName }) =>
    mail("Threat Watcher test alert", [
      `This is a test from the connector "${connectorName}". Real alerts will arrive here the same way.`,
    ]),
};
