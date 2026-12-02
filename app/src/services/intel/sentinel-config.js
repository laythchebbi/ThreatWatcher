const { z } = require("zod");
const { IntelFeed } = require("../../models");
const box = require("./secret-box");

/**
 * Sentinel connection settings: input rules, credentials, status writes.
 * The rules keep every stored value from steering a request anywhere but
 * Microsoft's public-cloud hosts.
 */

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const INGEST_HOST_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})*\.ingest\.monitor\.azure\.com$/;

/** `https://<id>.<region>-1.ingest.monitor.azure.com`, nothing else. Returns the origin or null. */
function ingestOrigin(value) {
  let u;
  try {
    u = new URL(String(value).trim());
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || u.username || u.password || u.port) return null;
  if ((u.pathname !== "/" && u.pathname !== "") || u.search || u.hash) return null;
  return INGEST_HOST_RE.test(u.hostname) ? `https://${u.hostname}` : null;
}

const guid = (label) =>
  z
    .string()
    .trim()
    .regex(GUID_RE, `${label} must be a GUID, like 00000000-0000-0000-0000-000000000000.`)
    .transform((v) => v.toLowerCase());
// An unticked checkbox sends no key; parseConfig fills "" first, because zod 4
// rejects a missing key even when the union allows undefined ("expected nonoptional").
const checkbox = z
  .union([z.literal("on"), z.literal("true"), z.literal("1"), z.literal("")])
  .transform((v) => v === "on" || v === "true" || v === "1");

const configSchema = z.object({
  tenantId: guid("Tenant ID"),
  clientId: guid("Client ID"),
  clientSecret: z.string().max(512, "The client secret is too long.").optional(),
  workspaceId: guid("Workspace ID"),
  ingestEndpoint: z
    .string()
    .trim()
    .max(300)
    .refine(
      (v) => ingestOrigin(v) !== null,
      "The ingestion endpoint must look like https://<name>.<region>-1.ingest.monitor.azure.com."
    )
    .transform((v) => /** @type {string} */ (ingestOrigin(v))),
  dcrImmutableId: z
    .string()
    .trim()
    .regex(
      /^dcr-[0-9a-f]{32}$/i,
      "The DCR immutable ID looks like dcr- followed by 32 hex characters."
    )
    .transform((v) => v.toLowerCase()),
  streamName: z
    .string()
    .trim()
    .regex(/^Custom-[A-Za-z0-9_]{1,40}$/, "The stream name looks like Custom-ThreatWatcherEvents."),
  eventsEnabled: checkbox,
  indicatorsEnabled: checkbox,
});

/** Parse the settings form; unticked checkboxes count as off. */
function parseConfig(body) {
  const b = body && typeof body === "object" ? body : {};
  return configSchema.safeParse({
    ...b,
    eventsEnabled: b.eventsEnabled ?? "",
    indicatorsEnabled: b.indicatorsEnabled ?? "",
  });
}

/** Clear-text credentials for a feed, or null when incomplete or unreadable. */
function credsOf(feed) {
  const s = feed.sentinel || {};
  const clientSecret = box.open(s.secretSealed);
  if (!s.tenantId || !s.clientId || !clientSecret) return null;
  return { tenantId: s.tenantId, clientId: s.clientId, clientSecret };
}

/** @param {"events"|"indicators"} which @param {string|null} message */
async function setStatus(feed, which, message, now = new Date()) {
  const $set = {};
  const $unset = {};
  if (message) {
    $set[`sentinel.${which}Error`] = message.slice(0, 300);
    $set[`sentinel.${which}ErrorAt`] = now;
  } else {
    $unset[`sentinel.${which}Error`] = 1;
    $unset[`sentinel.${which}ErrorAt`] = 1;
    $set[which === "events" ? "sentinel.lastEventsPushAt" : "sentinel.lastIndicatorsPushAt"] = now;
  }
  await IntelFeed.updateOne({ _id: feed._id }, { $set, $unset });
}

module.exports = { GUID_RE, ingestOrigin, configSchema, parseConfig, credsOf, setStatus };
