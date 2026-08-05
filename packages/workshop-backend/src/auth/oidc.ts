// Enterprise OIDC identity verification (production identity mode).
//
// A deployment opts into enterprise identity by setting ENTERPRISE_OIDC_ISSUER (an Entra ID or
// Okta issuer URL). In that mode username/password sign-in is disabled and
// PublicApi.authenticateWithOidc() is the only way to obtain a session: the client sends an RS256
// ID token minted by the identity provider, we verify it locally against the issuer's public keys,
// and bind the session to the verified `oidc:<tenant>:<subject>` identity.
//
// Verification is fully local and needs no secrets: the JWKS is fetched from the issuer's
// `/.well-known/jwks.json` endpoint and cached per isolate (DO-friendly read-only module state,
// refreshed on a TTL, stale keys kept serving during an outage). A token is accepted only when it
// is signed with RS256 by a key in the JWKS (looked up by `kid`), its `exp` is in the future, its
// `iss` equals ENTERPRISE_OIDC_ISSUER, its `aud` equals ENTERPRISE_OIDC_AUDIENCE, and its tenant
// claim (default `tid`) is listed in ENTERPRISE_OIDC_ALLOWED_TENANTS. The verified identity is
// `{ tenant, subject }`, where `subject` is the token's `sub` claim.
//
// The pure verification core (verifyOidcAssertionWithJwks) takes the JWKS as a parameter so it is
// directly testable; verifyOidcAssertion is a thin wrapper that fetches + caches the JWKS.

export type OidcIdentity = {
  tenant: string;
  subject: string;
};

// A JWKS entry as served by an OIDC issuer's /.well-known/jwks.json. Extends the runtime
// JsonWebKey (which omits `kid`) with the key identifier used to select the signing key.
export type OidcJwk = JsonWebKey & { kid?: string };

// Environment configuration consumed by the verifier. Mirrors the ENTERPRISE_OIDC_* vars declared
// in env.d.ts; the fields are optional so unconfigured deployments can probe cleanly, but once
// ENTERPRISE_OIDC_ISSUER is set the verifier fails closed on missing audience/tenants.
export type OidcEnv = Readonly<{
  ENTERPRISE_OIDC_ISSUER?: string;
  ENTERPRISE_OIDC_AUDIENCE?: string;
  ENTERPRISE_OIDC_ALLOWED_TENANTS?: string;
  ENTERPRISE_OIDC_TENANT_CLAIM?: string;
}>;

// Default claim carrying the tenant id inside the ID token.
export const OIDC_TENANT_CLAIM_DEFAULT = "tid";

// How long a fetched JWKS is reused before the next verification re-fetches it. Long enough that
// most requests never hit the network, short enough that rotated signing keys propagate promptly.
const JWKS_CACHE_TTL_MS = 15 * 60 * 1000;

// Per-issuer JWKS cache in module state. Safe for Durable Objects: it holds write-once read-only
// data, so multiple DOs/isolates sharing a process can read it concurrently, and a failed refresh
// keeps serving the previous keys (which still verify tokens signed before the rotation).
const jwksCache = new Map<string, { fetchedAt: number; keys: OidcJwk[] }>();

// The user DO name (and session-token prefix) for an OIDC identity. Deliberately NOT a
// normalizeUsername()-valid name — it is derived from verified JWT claims, never user input, and
// cannot collide with password usernames (which must match the strict alphanumeric pattern, so no
// password-created name can ever start with "oidc:"). Session tokens are "<name>:<secret>";
// PublicApi.authenticate() splits on the LAST colon, so the colons inside the name are fine.
export function oidcIdentityName(tenant: string, subject: string): string {
  return `oidc:${tenant}:${subject}`;
}

// Whether a user DO name is an OIDC-bound identity. Used to gate session-token authentication in
// production identity mode (only OIDC identities exist there).
export function isOidcIdentity(name: string): boolean {
  return name.startsWith("oidc:");
}

type OidcConfig = {
  issuer: string;
  audience: string;
  allowedTenants: string[];
  tenantClaim: string;
};

// Resolve + validate the OIDC configuration, failing closed: when the deployment is in production
// identity mode but a required setting is missing, verification refuses rather than guessing.
function resolveOidcConfig(env: OidcEnv): OidcConfig {
  const issuer = env.ENTERPRISE_OIDC_ISSUER?.trim();
  if (!issuer) {
    throw new Error("OIDC is not configured: ENTERPRISE_OIDC_ISSUER is not set.");
  }
  const audience = env.ENTERPRISE_OIDC_AUDIENCE?.trim();
  if (!audience) {
    throw new Error("ENTERPRISE_OIDC_AUDIENCE must be set when ENTERPRISE_OIDC_ISSUER is set.");
  }
  const allowedTenants = (env.ENTERPRISE_OIDC_ALLOWED_TENANTS ?? "")
      .split(",").map(tenant => tenant.trim()).filter(Boolean);
  if (allowedTenants.length === 0) {
    throw new Error("ENTERPRISE_OIDC_ALLOWED_TENANTS must list at least one tenant when "
        + "ENTERPRISE_OIDC_ISSUER is set.");
  }
  const tenantClaim = env.ENTERPRISE_OIDC_TENANT_CLAIM?.trim() || OIDC_TENANT_CLAIM_DEFAULT;
  return { issuer, audience, allowedTenants, tenantClaim };
}

// Decode a base64url string (JWT-style, unpadded) to bytes. Works for the header/payload JSON
// segments and for the raw signature.
function base64urlDecode(input: string): Uint8Array {
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/")
      + "=".repeat((4 - (input.length % 4)) % 4);
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// Fetch (and cache) the signing keys for an issuer. On a network/HTTP failure, a previously cached
// key set is served so tokens signed before the outage still verify; with no cache the failure
// propagates (fail closed — we cannot verify anything without keys).
async function fetchJwks(issuer: string): Promise<OidcJwk[]> {
  const cached = jwksCache.get(issuer);
  if (cached && Date.now() - cached.fetchedAt < JWKS_CACHE_TTL_MS) {
    return cached.keys;
  }

  const jwksUrl = `${issuer.replace(/\/+$/, "")}/.well-known/jwks.json`;
  let response: Response;
  try {
    response = await fetch(jwksUrl);
  } catch (err) {
    if (cached) return cached.keys;
    throw new Error(`Failed to fetch JWKS from ${jwksUrl}: ${(err as Error).message}`);
  }
  if (!response.ok) {
    if (cached) return cached.keys;
    throw new Error(`Failed to fetch JWKS from ${jwksUrl}: HTTP ${response.status}`);
  }

  const body = (await response.json()) as { keys?: OidcJwk[] };
  if (!Array.isArray(body.keys) || body.keys.length === 0) {
    throw new Error(`JWKS from ${jwksUrl} contains no keys.`);
  }
  jwksCache.set(issuer, { fetchedAt: Date.now(), keys: body.keys });
  return body.keys;
}

// Verify an OIDC ID token against an explicit JWKS + environment configuration. Pure: no I/O, so it
// is directly unit-testable with a locally minted key set. Throws a descriptive Error on any
// verification failure; returns the verified `{ tenant, subject }` on success.
export async function verifyOidcAssertionWithJwks(
    assertion: string,
    jwks: OidcJwk[],
    env: OidcEnv,
): Promise<OidcIdentity> {
  const config = resolveOidcConfig(env);

  // --- Parse the compact JWT (header.payload.signature) ---
  const parts = assertion.split(".");
  if (parts.length !== 3) {
    throw new Error("Malformed OIDC assertion: expected a compact JWT (header.payload.signature).");
  }
  const [headerPart, payloadPart, signaturePart] = parts;

  let header: { alg?: string; kid?: string };
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(new TextDecoder().decode(base64urlDecode(headerPart)));
    payload = JSON.parse(new TextDecoder().decode(base64urlDecode(payloadPart)));
  } catch {
    throw new Error("Malformed OIDC assertion: header or payload is not valid base64url JSON.");
  }

  // --- Signature (RS256, key looked up by kid) ---
  if (header.alg !== "RS256") {
    throw new Error(`Unsupported OIDC token algorithm "${header.alg}": only RS256 is accepted.`);
  }
  if (!header.kid) {
    throw new Error("OIDC token is missing a key id (kid) in its header.");
  }
  const key = jwks.find(candidate => candidate.kid === header.kid);
  if (!key || key.kty !== "RSA" || !key.n || !key.e) {
    throw new Error(`OIDC token was signed with an unknown key (kid "${header.kid}").`);
  }
  // Import only the RSA public parameters: a JWKS entry's `use`/`alg` may be set for a different
  // purpose (e.g. "enc"), which would make importKey reject the full entry.
  let publicKey: CryptoKey;
  try {
    publicKey = await crypto.subtle.importKey(
        "jwk", { kty: key.kty, n: key.n, e: key.e },
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  } catch {
    throw new Error(`OIDC signing key (kid "${header.kid}") is not a usable RSA public key.`);
  }
  const signingInput = new TextEncoder().encode(`${headerPart}.${payloadPart}`);
  const valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5", publicKey, base64urlDecode(signaturePart), signingInput);
  if (!valid) {
    throw new Error("OIDC assertion signature verification failed.");
  }

  // --- Claims: iss, aud, sub, exp, tenant ---
  if (payload.iss !== config.issuer) {
    throw new Error(`OIDC token issuer mismatch (expected "${config.issuer}").`);
  }
  if (payload.aud !== config.audience) {
    throw new Error(`OIDC token audience mismatch (expected "${config.audience}").`);
  }
  const subject = payload.sub;
  if (typeof subject !== "string" || subject.length === 0) {
    throw new Error("OIDC token is missing a subject (sub).");
  }
  if (typeof payload.exp !== "number" || payload.exp * 1000 <= Date.now()) {
    throw new Error("OIDC token is missing an expiry (exp) or has expired.");
  }
  const tenant = payload[config.tenantClaim];
  if (typeof tenant !== "string" || tenant.length === 0) {
    throw new Error(`OIDC token is missing tenant claim "${config.tenantClaim}".`);
  }
  if (!config.allowedTenants.includes(tenant)) {
    throw new Error(`OIDC token tenant "${tenant}" is not in the allowed tenants list.`);
  }

  return { tenant, subject };
}

// Verify an OIDC ID token against the deployment's ENTERPRISE_OIDC_* configuration, fetching the
// issuer's JWKS (cached per issuer in module state). Throws on verification failure.
export async function verifyOidcAssertion(assertion: string, env: OidcEnv): Promise<OidcIdentity> {
  const config = resolveOidcConfig(env);
  const jwks = await fetchJwks(config.issuer);
  return await verifyOidcAssertionWithJwks(assertion, jwks, env);
}
