/** Plain words for reach-check results and error codes, shared by the settings and domain pages. */

const ERRORS = {
  no_connection: "Connect Microsoft 365 in Settings first.",
  secret_unreadable:
    "The stored client secret can no longer be read because the server key changed. Enter the secret again in Settings.",
  unauthorized:
    "Microsoft refused the sign-in. Check the tenant ID, client ID and secret. If the message trace service principal was created in the last few hours, wait for it to propagate and test again.",
  forbidden:
    "The app signed in but lacks a permission. Grant admin consent for ExchangeMessageTrace.Read.All (and ThreatHunting.Read.All for clicks).",
  throttled: "Microsoft is rate-limiting this tenant. Try again in a few minutes.",
  no_hunting_data: "No click data: advanced hunting needs Defender for Office 365 Plan 2.",
  invalid_domain: "This lookalike name cannot be checked.",
  too_much_mail:
    "This tenant has more mail in 90 days than one check reads (10 million traces). Use message trace in the Exchange admin center for this lookalike.",
  failed: "The check did not complete. Try again later.",
  bad_link: "The check did not complete. Try again later.",
};

const errorText = (code) => ERRORS[code] || ERRORS.failed;

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** "3 recipients · 1 click · 1 reply sent", or "no mail in 90 days". */
function summary(check) {
  const m = check?.mail || {};
  const parts = [];
  if (m.recipients) parts.push(plural(m.recipients, "recipient"));
  if (check?.clicks?.available) {
    if (check.clicks.clicks || m.recipients) parts.push(plural(check.clicks.clicks || 0, "click"));
  }
  if (m.outbound) parts.push(`${plural(m.outbound, "reply", "replies")} sent`);
  return parts.length ? parts.join(" · ") : `no mail in ${m.windowDays || 90} days`;
}

module.exports = { errorText, summary, ERRORS };
