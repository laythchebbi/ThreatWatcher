/**
 * The "did it reach us?" source. The runner depends only on this interface:
 *
 *   ReachSource.check(domains) -> { mail: Map<domain, MailCounts>,
 *                                   clicks: { available, error?, byDomain } | null }
 *   ReachSource.test()         -> { mail: "ok", clicks: "ok" | <code> | null }  (throws on mail)
 *
 * createGraphReach talks to the customer's tenant; createStubReach serves tests and demos.
 */
const { createGraphClient } = require("./graph");
const { countMail } = require("./message-trace");
const { countClicks } = require("./clicks");
const { createBucket } = require("../watch/providers");

// Message trace allows 100 requests per 5 minutes per tenant; stay under it.
const buckets = new Map();
function bucketFor(tenantId) {
  if (!buckets.has(tenantId)) buckets.set(tenantId, createBucket({ perMinute: 18 }));
  return buckets.get(tenantId);
}

/**
 * @param {{ tenantId: string, clientId: string, clientSecret: string, clicks?: boolean }} conn
 * @param {{ fetchImpl?: Function, now?: () => number, sleep?: (ms: number) => Promise<void> }} [deps]
 */
function createGraphReach(conn, deps = {}) {
  const graph = createGraphClient(conn, { ...deps, bucket: bucketFor(conn.tenantId) });
  return {
    async check(domains) {
      const mail = await countMail(graph, domains, { now: deps.now });
      const clicks = conn.clicks ? await countClicks(graph, domains) : null;
      return { mail, clicks };
    },
    async test() {
      // No filter = the last 48 hours; one row is enough to prove consent and provisioning.
      await graph.get("/v1.0/admin/exchange/tracing/messageTraces?$top=1");
      if (!conn.clicks) return { mail: "ok", clicks: null };
      try {
        await graph.post("/v1.0/security/runHuntingQuery", { Query: "UrlClickEvents | take 1" });
        return { mail: "ok", clicks: "ok" };
      } catch (err) {
        const e = /** @type {any} */ (err);
        return { mail: "ok", clicks: e?.status === 400 ? "no_hunting_data" : e?.code || "failed" };
      }
    },
  };
}

const zeroMail = () => ({
  windowDays: 90,
  messages: 0,
  recipients: 0,
  delivered: 0,
  quarantined: 0,
  filtered: 0,
  failed: 0,
  outbound: 0,
  firstAt: null,
  lastAt: null,
});
const zeroClicks = () => ({
  windowDays: 30,
  clicks: 0,
  users: 0,
  allowed: 0,
  blocked: 0,
  clickedThrough: 0,
  firstAt: null,
  lastAt: null,
});

/**
 * @param {{ mail?: Record<string, any>, clicks?: Record<string, any>, clicksError?: string, testResult?: any }} [fixtures]
 *   clicks omitted: the connection has clicks off.
 */
function createStubReach(fixtures = {}) {
  return {
    async check(domains) {
      const mail = new Map(
        domains.map((d) => [d, { ...zeroMail(), ...(fixtures.mail?.[d] || {}) }])
      );
      let clicks = null;
      if (fixtures.clicksError)
        clicks = { available: false, error: fixtures.clicksError, byDomain: new Map() };
      else if (fixtures.clicks)
        clicks = {
          available: true,
          byDomain: new Map(
            domains.map((d) => [d, { ...zeroClicks(), ...(fixtures.clicks[d] || {}) }])
          ),
        };
      return { mail, clicks };
    },
    async test() {
      return fixtures.testResult || { mail: "ok", clicks: fixtures.clicks ? "ok" : null };
    },
  };
}

module.exports = { createGraphReach, createStubReach };
