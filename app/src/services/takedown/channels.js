/**
 * Where takedown reports go. Each channel prepares the text; the two with a documented public
 * API (Netcraft, Cloudflare) can also submit it, and only after a person confirms. The others
 * have no public API, so the person sends the prepared text through the form or address shown.
 * API facts were checked against the vendors' docs on 2026-11-29 (see the takedown spec).
 */
const text = require("./report-text");

const TIMEOUT_MS = 15_000;
let fetchImpl = (url, init) => globalThis.fetch(url, init);

/** Tests swap the transport; nothing in a test reaches a real API. */
function _setFetch(fn) {
  fetchImpl = fn || ((url, init) => globalThis.fetch(url, init));
}

async function readJson(res) {
  try {
    return await res.json();
  } catch {
    return null;
  }
}

/** @param {string} url @param {any} [opts] */
async function call(url, { method = "GET", headers = {}, body, fetch = fetchImpl } = {}) {
  const res = await fetch(url, {
    method,
    headers: {
      accept: "application/json",
      ...(body ? { "content-type": "application/json" } : {}),
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  return { status: res.status, ok: res.ok, json: await readJson(res) };
}

const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const subjectFor = (c) => `Phishing site imitating ${c.protectedDomain}: ${c.lookalike}`;

const NETCRAFT_API = "https://report.netcraft.com/api/v3";

const netcraft = {
  id: "netcraft",
  label: "Netcraft",
  role: "blocklist",
  blurb:
    "Netcraft checks the URL, feeds browser blocklists and contacts the host and registrar itself. Public report API, no key needed.",
  formUrl: "https://report.netcraft.com/report",
  canSubmit: () => true,
  prepare(c, ctx) {
    return {
      formUrl: this.formUrl,
      subject: subjectFor(c),
      body: text.body(c, ctx, {
        greeting: "Report for Netcraft:",
        ask: "Please confirm the site as phishing and start a takedown.",
      }),
    };
  },
  /** POST /report/urls → { uuid }. A duplicate within the hour returns 400 with the earlier uuid. */
  async submit(c, r, ctx) {
    const email = text.reporter(ctx).email;
    const { status, ok, json } = await call(`${NETCRAFT_API}/report/urls`, {
      method: "POST",
      fetch: ctx.fetchImpl || fetchImpl,
      body: {
        email,
        reason: clip(r.body || "", 10_000),
        urls: [{ url: c.url, reason: clip(text.summary(c), 1000) }],
      },
    });
    if (ok && json?.uuid) return { externalId: String(json.uuid) };
    if (status === 400 && json?.uuid)
      return { externalId: String(json.uuid), note: "duplicate of a submission in the last hour" };
    throw new Error(`Netcraft answered HTTP ${status}${json?.error ? `: ${json.error}` : ""}`);
  },
  /** GET /submission/{uuid}/urls: takedown state per URL. `resolved` means the site is down. */
  async checkStatus(c, r, ctx) {
    const { ok, status, json } = await call(
      `${NETCRAFT_API}/submission/${encodeURIComponent(r.externalId)}/urls`,
      { fetch: ctx.fetchImpl || fetchImpl }
    );
    if (!ok) throw new Error(`Netcraft answered HTTP ${status}`);
    const urls = json?.urls || [];
    const states = urls.map((u) => u.url_takedown_state).filter(Boolean);
    const classes = urls.map((u) => u.url_state).filter(Boolean);
    const note = `Netcraft: ${classes.join(", ") || "processing"}; takedown ${states.join(", ") || "not started"}`;
    if (states.includes("resolved")) return { status: "removed", note };
    if (states.includes("in progress")) return { status: "acknowledged", note };
    return { note };
  },
};

const cloudflare = {
  id: "cloudflare",
  label: "Cloudflare",
  role: "host",
  blurb:
    "Cloudflare's abuse desk passes the report to the origin host and can block the site. API with an account token, else the abuse.cloudflare.com form.",
  formUrl: "https://abuse.cloudflare.com/",
  canSubmit: (settings) =>
    Boolean(settings?.cloudflare?.accountId && settings?.cloudflare?.apiToken),
  prepare(c, ctx) {
    return {
      formUrl: this.formUrl,
      subject: subjectFor(c),
      body: text.body(c, ctx, { greeting: "Report for Cloudflare Trust & Safety:" }),
    };
  },
  /**
   * POST /accounts/{id}/abuse-reports/{report_param} with act abuse_phishing → { abuse_rand }.
   * The owner notice is anonymous so the site operator does not get the reporter's name.
   */
  async submit(c, r, ctx) {
    const { accountId, apiToken } = ctx.settings.cloudflare;
    const who = text.reporter(ctx);
    const body = {
      act: "abuse_phishing",
      email: who.email,
      email2: who.email,
      name: clip(who.name || who.email, 255),
      justification: clip(r.body || text.summary(c), 5000),
      urls: c.url,
      host_notification: "send",
      owner_notification: "send-anon",
      ...(who.org ? { company: clip(who.org, 100) } : {}),
      ...(c.protectedDomain ? { original_work: clip(`https://${c.protectedDomain}/`, 255) } : {}),
    };
    const { status, ok, json } = await call(
      `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(accountId)}/abuse-reports/abuse_phishing`,
      {
        method: "POST",
        fetch: ctx.fetchImpl || fetchImpl,
        headers: { authorization: `Bearer ${apiToken}` },
        body,
      }
    );
    const id = json?.abuse_rand || json?.result?.abuse_rand;
    if (ok && id) return { externalId: String(id) };
    const msg = json?.errors?.[0]?.message;
    throw new Error(`Cloudflare answered HTTP ${status}${msg ? `: ${msg}` : ""}`);
  },
};

const netbeacon = {
  id: "netbeacon",
  label: "NetBeacon (registrar)",
  role: "registrar",
  blurb:
    "NetBeacon routes the report to the domain's registrar in a standard format. No public API; you submit the prepared text through your NetBeacon account.",
  formUrl: "https://app.netbeacon.org/",
  canSubmit: () => false,
  prepare(c, ctx) {
    return {
      formUrl: this.formUrl,
      subject: subjectFor(c),
      body: text.body(c, ctx, {
        greeting: `Abuse report for the registrar${c.evidence?.registrar ? ` (${c.evidence.registrar})` : ""}:`,
        ask: "Under section 3.18 of the Registrar Accreditation Agreement, please confirm receipt, investigate and suspend the domain.",
      }),
    };
  },
};

const apwg = {
  id: "apwg",
  label: "APWG",
  role: "blocklist",
  blurb:
    "APWG shares the URL with its members' blocklists. Email or web form; its eCrime Exchange API is for members only.",
  to: "reportphishing@apwg.org",
  formUrl: "https://apwg.org/submissions/report-phishing",
  canSubmit: () => false,
  prepare(c, ctx) {
    return {
      to: this.to,
      formUrl: this.formUrl,
      subject: subjectFor(c),
      body: text.body(c, ctx, {
        greeting: "Phishing URL report:",
        ask: "Please share this URL with your members' blocklists. If you hold the phishing email, forward it to this address as an attachment.",
      }),
    };
  },
};

const icann = {
  id: "icann",
  label: "ICANN Compliance",
  role: "regulator",
  blurb:
    "Complaint to ICANN Contractual Compliance when a registrar does not act. Web form only, gTLDs only, after the registrar had the report.",
  formUrl: "https://icann-nsp.my.site.com/compliance/s/abuse-domain",
  canSubmit: () => false,
  prepare(c, ctx) {
    const reg = c.reports.find((r) => r.channel === "netbeacon" && r.sentAt);
    const registrar = c.evidence?.registrar || "the sponsoring registrar";
    const outcome =
      reg?.status === "refused"
        ? `The registrar declined to act${reg.note ? `: "${reg.note}"` : ""}.`
        : `The registrar has not suspended the domain since then${reg?.acknowledgedAt ? ` (it acknowledged the report on ${text.time(reg.acknowledgedAt)})` : ""}.`;
    return {
      formUrl: this.formUrl,
      subject: `Registrar did not act on DNS abuse: ${c.lookalike}`,
      body: [
        "Complaint type: Abuse/DNS Abuse (Registrar)",
        "",
        `Domain: ${c.lookalike}`,
        `Registrar: ${registrar}`,
        "",
        text.summary(c),
        "",
        ...text.evidenceLines(c),
        "",
        `We reported this domain to ${registrar} through NetBeacon on ${text.time(reg?.sentAt) || "(date)"}. ${outcome}`,
        "Section 3.18.2 of the Registrar Accreditation Agreement requires the registrar to promptly take the mitigation action reasonably necessary to stop or disrupt the abuse when it has actionable evidence. The evidence above is that evidence.",
        "",
        "Attach to the form: the NetBeacon report and any reply, a screenshot of the page with the full URL visible, the phishing email if you hold it, and proof that you may act for the brand.",
        "",
        "Reporter:",
        text.reporter(ctx).line.trim(),
      ].join("\n"),
    };
  },
};

const ALL = [cloudflare, netcraft, netbeacon, apwg, icann];
const BY_ID = new Map(ALL.map((ch) => [ch.id, ch]));

module.exports = {
  _setFetch,
  get: (id) => BY_ID.get(id),
  all: () => ALL,
  /** The ladder's channels in its order, then the other non-ICANN ones. */
  ladderChoices: (ladder) =>
    [...ladder, ...ALL.map((c) => c.id).filter((id) => !ladder.includes(id) && id !== "icann")]
      .map((id) => BY_ID.get(id))
      .filter(Boolean),
};
