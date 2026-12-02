/**
 * Binding a Defender tenant to an account (spec "Decisions"). The tenant ID comes from the
 * ID token of a sign-in by that tenant's Global or Security Administrator, redeemed by us at
 * the token endpoint, never from a form field or the admin-consent callback (Microsoft Learn:
 * "don't use the callback's tenant value to authenticate or authorize a caller").
 *
 * The ID token is received directly from the token endpoint over TLS with our client secret,
 * so its signature need not be checked (OpenID Connect Core 3.1.3.7, step 6). Its `wids` claim
 * lists the user's directory roles when the operator app sets groupMembershipClaims to
 * "DirectoryRole".
 */

const LOGIN = "https://login.microsoftonline.com";
const DEFENDER_SCOPE = "https://api.securitycenter.microsoft.com/.default";
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Role template IDs (Microsoft Entra built-in roles) allowed to connect a tenant. */
const ADMIN_ROLES = {
  "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
  "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
};

/** Step 1: an OpenID Connect sign-in (authorization code) for any work account. */
function signInUrl({ clientId, redirectUri, state, nonce }) {
  const q = new URLSearchParams({
    client_id: clientId,
    response_type: "code",
    response_mode: "query",
    scope: "openid",
    redirect_uri: redirectUri,
    state,
    nonce,
    prompt: "select_account",
  });
  return `${LOGIN}/organizations/oauth2/v2.0/authorize?${q}`;
}

/** Step 2, after binding: admin consent to Ti.ReadWrite.All for the bound tenant only. */
function consentUrl({ clientId, tenantId, redirectUri }) {
  const q = new URLSearchParams({
    client_id: clientId,
    scope: DEFENDER_SCOPE,
    redirect_uri: redirectUri,
  });
  return `${LOGIN}/${tenantId}/v2.0/adminconsent?${q}`;
}

/** Redeem the code for an ID token. @returns {Promise<string>} the raw id_token */
async function redeemCode({
  fetch: fetchImpl = globalThis.fetch,
  clientId,
  clientSecret,
  code,
  redirectUri,
}) {
  const res = await fetchImpl(`${LOGIN}/organizations/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: clientId,
      client_secret: clientSecret,
      code: String(code),
      redirect_uri: redirectUri,
      scope: "openid",
    }).toString(),
  });
  const body = /** @type {any} */ (await res.json().catch(() => ({})));
  if (!res.ok || typeof body.id_token !== "string") {
    const e = new Error(
      `Sign-in could not be completed (${res.status} ${String(body.error || "").slice(0, 60)})`
    );
    /** @type {any} */ (e).code = "token_failed";
    throw e;
  }
  return body.id_token;
}

/**
 * @returns {{ ok: boolean, reason?: string, tenantId?: string, oid?: string, role?: string }}
 */
function checkIdToken(idToken, { clientId, nonce, now = Date.now() }) {
  let claims;
  try {
    const part = String(idToken).split(".")[1];
    claims = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  } catch {
    return { ok: false, reason: "bad_token" };
  }
  const tid = String(claims.tid || "").toLowerCase();
  if (claims.aud !== clientId) return { ok: false, reason: "bad_token" };
  if (!nonce || claims.nonce !== nonce) return { ok: false, reason: "bad_token" };
  if (!GUID.test(tid) || claims.iss !== `${LOGIN}/${tid}/v2.0`)
    return { ok: false, reason: "bad_token" };
  if (!Number.isFinite(claims.exp) || claims.exp * 1000 <= now)
    return { ok: false, reason: "bad_token" };
  const roles = Array.isArray(claims.wids) ? claims.wids : [];
  const role = roles.map((r) => ADMIN_ROLES[String(r).toLowerCase()]).find(Boolean);
  if (!role) return { ok: false, reason: "not_admin" };
  return { ok: true, tenantId: tid, oid: String(claims.oid || ""), role };
}

module.exports = { signInUrl, consentUrl, redeemCode, checkIdToken, ADMIN_ROLES, DEFENDER_SCOPE };
