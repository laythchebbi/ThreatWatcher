const nodemailer = require("nodemailer");
const { env, isProd, isTest } = require("../config");
const logger = require("../logger");

/** Every message, kept in dev and test so a developer or a test can read links. */
const outbox = [];

/** @type {{ sendMail: (m: object) => Promise<unknown> } | null} */
let transport = null;

function getTransport() {
  if (!transport && env.SMTP_URL) transport = nodemailer.createTransport(env.SMTP_URL);
  return transport;
}

/**
 * Send one email. With SMTP_URL it goes through nodemailer from MAIL_FROM; without it the
 * message is only logged. Production logs never carry the body (it holds tokens and links).
 * @param {{ to: string, subject: string, text: string, html?: string, headers?: Record<string, string>, attachments?: { filename: string, content: Buffer, contentType: string }[] }} msg
 */
async function send(msg) {
  // `.invalid` never resolves (RFC 2606); MSP client workspaces use it as a placeholder.
  if (/\.invalid>?$/i.test(String(msg.to).trim())) {
    logger.info({ subject: msg.subject }, "mail dropped: .invalid recipient");
    return;
  }
  if (!isProd) outbox.push(msg);
  const t = getTransport();
  if (t) {
    await t.sendMail({ from: env.MAIL_FROM, ...msg });
    logger.info({ to: msg.to, subject: msg.subject }, "mail sent");
    return;
  }
  if (isProd) logger.info({ to: msg.to, subject: msg.subject }, "mail (not sent: SMTP_URL unset)");
  else if (!isTest)
    logger.info({ to: msg.to, subject: msg.subject, text: msg.text }, "mail (dev: not sent)");
}

/** Tests only: replace the SMTP transport. */
function setTransport(t) {
  transport = t;
}

function _reset() {
  outbox.length = 0;
}

module.exports = { send, setTransport, outbox, _reset };
