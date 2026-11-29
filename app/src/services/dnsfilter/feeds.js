const { normaliseHost } = require("./guards");

/**
 * The two pulled feeds (spec "Feeds"). Pure: callers pass the account's entries.
 * RPZ record forms follow draft-vixie-dnsop-dns-rpz-00: `name CNAME .` answers NXDOMAIN, and a
 * name plus its subdomains needs a second record for `*.name`.
 */

const FEED_LIFETIME_MS = 72 * 60 * 60 * 1000;

/** @typedef {{ _id?: any, host: string, state: string, activatedAt?: Date, endedAt?: Date, expiresAt: Date }} FeedEntry */

/** Active, unexpired, well-formed entries, sorted by host. @param {FeedEntry[]} entries */
function listed(entries, now) {
  return entries
    .filter((e) => e.state === "active" && e.expiresAt > now && normaliseHost(e.host) === e.host)
    .sort((a, b) => (a.host < b.host ? -1 : a.host > b.host ? 1 : 0));
}

/**
 * Unix seconds of the last change to the listed set: an activation, a removal or an expiry
 * that has already happened. It moves only when the zone content does. Never below 1.
 * @param {FeedEntry[]} entries
 */
function rpzSerial(entries, now) {
  let latest = 0;
  const seen = (d) => {
    if (d && d <= now && d.getTime() > latest) latest = d.getTime();
  };
  for (const e of entries) {
    if (!e.activatedAt) continue; // never listed
    seen(e.activatedAt);
    seen(e.endedAt);
    seen(e.expiresAt);
  }
  return Math.max(1, Math.floor(latest / 1000));
}

const isoSecond = (d) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

/**
 * @param {FeedEntry[]} entries
 * @param {Date} now
 * @param {{ origin?: string }} [opts] origin: emit `$ORIGIN` for loaders that do not supply the
 *   zone name themselves. Ignored unless it is a plain host name.
 */
function rpzZone(entries, now, { origin } = {}) {
  const o = typeof origin === "string" ? normaliseHost(origin) : null;
  const lines = [
    "; Threat Watcher response policy zone: confirmed lookalikes, each with an expiry.",
    `; Generated ${isoSecond(now)}. Owner names are relative to the zone name you configure.`,
    ...(o ? [`$ORIGIN ${o}.`] : []),
    "$TTL 300",
    `@ IN SOA localhost. hostmaster.localhost. ( ${rpzSerial(entries, now)} 300 60 604800 300 )`,
    "@ IN NS localhost.",
  ];
  for (const e of listed(entries, now)) {
    lines.push(
      `; ${e.host} until ${isoSecond(e.expiresAt)}`,
      `${e.host} CNAME .`,
      `*.${e.host} CNAME .`
    );
  }
  return `${lines.join("\n")}\n`;
}

/**
 * JSON for the Windows DNS script. `notAfter` lets the script refuse a stale copy.
 * @param {{ account: string, entries: FeedEntry[], protectedDomains: string[], now: Date }} opts
 */
function windowsFeed({ account, entries, protectedDomains, now }) {
  return {
    v: 1,
    account: String(account),
    generatedAt: now.toISOString(),
    notAfter: new Date(now.getTime() + FEED_LIFETIME_MS).toISOString(),
    protected: protectedDomains,
    entries: listed(entries, now).map((e) => ({
      id: String(e._id),
      host: e.host,
      expiresAt: e.expiresAt.toISOString(),
    })),
  };
}

module.exports = { listed, rpzSerial, rpzZone, windowsFeed, FEED_LIFETIME_MS };
