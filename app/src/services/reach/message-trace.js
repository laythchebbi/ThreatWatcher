/**
 * Count mail between a tenant and lookalike domains through Graph message trace.
 *
 * Learn (2026-11-29): senderAddress and recipientAddress filter with `eq` only, so there is no
 * server-side domain match. We read every trace in the window, at most 10 days a request and
 * no more than 90 days back, and match domains here. Addresses and message IDs live only in
 * the Sets below for the length of one call; the result holds counts and timestamps.
 */

const DAY = 86_400_000;
// Start a little inside the 90-day limit so request latency cannot push it past.
const MARGIN_MS = 5 * 60_000;
const BASE = "/v1.0/admin/exchange/tracing/messageTraces";
// 2,000 pages of 5,000 traces is 10 million rows: far past any small or mid-size tenant.
const MAX_PAGES = 2000;

/** Consecutive windows of at most `sliceDays`, ending at `now`. */
function slices(now, days, sliceDays) {
  const start = now - days * DAY + MARGIN_MS;
  const out = [];
  for (let s = start; s < now; s += sliceDays * DAY) {
    out.push({ start: new Date(s), end: new Date(Math.min(now, s + sliceDays * DAY)) });
  }
  return out;
}

const iso = (d) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

const domainOf = (address) => {
  const a = String(address || "").toLowerCase();
  const at = a.lastIndexOf("@");
  return at === -1 ? "" : a.slice(at + 1);
};

const matches = (host, domain) => host === domain || host.endsWith(`.${domain}`);

function emptyTally() {
  return {
    messages: new Set(),
    recipients: new Set(),
    outbound: new Set(),
    delivered: 0,
    quarantined: 0,
    filtered: 0,
    failed: 0,
    firstAt: /** @type {number|null} */ (null),
    lastAt: /** @type {number|null} */ (null),
  };
}

const STATUS_FIELD = {
  delivered: "delivered",
  quarantined: "quarantined",
  filteredAsSpam: "filtered",
  failed: "failed",
};

/**
 * @param {{ get(url: string): Promise<any> }} graph
 * @param {string[]} domains lowercase lookalike domains
 * @param {{ now?: () => number, days?: number, sliceDays?: number, top?: number, maxPages?: number }} [opts]
 * @returns {Promise<Map<string, { windowDays: number, messages: number, recipients: number, delivered: number, quarantined: number, filtered: number, failed: number, outbound: number, firstAt: Date|null, lastAt: Date|null }>>}
 */
async function countMail(graph, domains, opts = {}) {
  const now = (opts.now || Date.now)();
  const days = opts.days ?? 90;
  const tallies = new Map(domains.map((d) => [d, emptyTally()]));
  if (!domains.length) return new Map();

  const maxPages = opts.maxPages ?? MAX_PAGES;
  let pages = 0;
  for (const { start, end } of slices(now, days, opts.sliceDays ?? 10)) {
    const filter = `receivedDateTime ge ${iso(start)} and receivedDateTime le ${iso(end)}`;
    /** @type {string|undefined} */
    let url = `${BASE}?$filter=${encodeURIComponent(filter)}&$top=${opts.top ?? 5000}`;
    while (url) {
      if (pages++ >= maxPages)
        throw Object.assign(new Error("message trace: page cap reached"), {
          code: "too_much_mail",
        });
      const page = await graph.get(url);
      for (const t of page.value || []) tally(t, tallies);
      url = page["@odata.nextLink"];
    }
  }

  const out = new Map();
  for (const [d, t] of tallies) {
    out.set(d, {
      windowDays: days,
      messages: t.messages.size,
      recipients: t.recipients.size,
      delivered: t.delivered,
      quarantined: t.quarantined,
      filtered: t.filtered,
      failed: t.failed,
      outbound: t.outbound.size,
      firstAt: t.firstAt === null ? null : new Date(t.firstAt),
      lastAt: t.lastAt === null ? null : new Date(t.lastAt),
    });
    t.messages.clear();
    t.recipients.clear();
    t.outbound.clear();
  }
  return out;
}

function tally(trace, tallies) {
  const from = domainOf(trace.senderAddress);
  const to = domainOf(trace.recipientAddress);
  const key = String(trace.messageId || trace.id || "");
  for (const [d, t] of tallies) {
    if (matches(from, d)) {
      t.messages.add(key);
      t.recipients.add(String(trace.recipientAddress || "").toLowerCase());
      const field = STATUS_FIELD[trace.status];
      if (field) t[field] += 1;
      const at = Date.parse(trace.receivedDateTime);
      if (Number.isFinite(at)) {
        if (t.firstAt === null || at < t.firstAt) t.firstAt = at;
        if (t.lastAt === null || at > t.lastAt) t.lastAt = at;
      }
    } else if (matches(to, d)) {
      t.outbound.add(key);
    }
  }
}

module.exports = { countMail, slices, domainOf, matches };
