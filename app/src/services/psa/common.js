const { z } = require("zod");

// A public DNS name, no scheme, port, path or IP literal. The sender (phase 2) still goes
// through the SSRF-guarded safePost; this only keeps obvious mistakes out of the config.
const hostname = z
  .string()
  .trim()
  .toLowerCase()
  .max(253)
  .regex(
    /^(?=.*[a-z])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/,
    "a host name such as api-na.myconnectwise.net"
  );

const posInt = z.coerce.number().int().positive();

/** Shared result shape. `retry` only for 429: a 5xx may already have created the ticket. */
function result(status, ok, id, error) {
  if (ok) return { ok: true, id: String(id) };
  return { ok: false, status, retry: status === 429, error: error || `HTTP ${status}` };
}

module.exports = { hostname, posInt, result };
