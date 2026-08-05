// Configuration for sign-in via authentication gatekeepers (an optional, additive login feature).
//
// Authentication is provided by gatekeepers (e.g. "google", "github", "cloudflare") that advertise
// `providesAuth`. A deployment opts specific gatekeepers into the login UI via the AUTH_GATEKEEPERS
// allowlist (comma-separated vendor ids). When set, each listed, auth-capable gatekeeper gets a
// "Continue with ..." button alongside the normal username/password form (unless password auth is
// disabled). All OFF by default.

// Parse the AUTH_GATEKEEPERS allowlist into a list of gatekeeper vendor ids (lowercased). These are
// the gatekeepers permitted to drive sign-in; a vendor must also actually advertise `providesAuth`
// to be offered. Empty when unset.
export function getAuthGatekeeperAllowlist(env: Cloudflare.Env): string[] {
  const raw = (env as { AUTH_GATEKEEPERS?: string }).AUTH_GATEKEEPERS;
  if (!raw) return [];
  return raw.split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
}

// Whether the deployment has opted any gatekeeper into sign-in.
export function hasAuthGatekeepers(env: Cloudflare.Env): boolean {
  return getAuthGatekeeperAllowlist(env).length > 0;
}

// Whether the deployment runs in production identity mode (enterprise OIDC, e.g. Entra ID / Okta).
// When ENTERPRISE_OIDC_ISSUER is set, the deployment's identity comes exclusively from a verified
// OIDC ID token (PublicApi.authenticateWithOidc): username/password login and signup are disabled,
// and session-token authentication only accepts OIDC-bound identities (`oidc:<tenant>:<subject>`).
export function isOidcEnabled(env: Cloudflare.Env): boolean {
  return Boolean(env.ENTERPRISE_OIDC_ISSUER);
}

// Whether username/password login + signup is available. Enabled by default. An installation can
// set DISABLE_PASSWORD_AUTH=true to be OAuth-only — but that only takes effect when at least one
// auth gatekeeper is allowlisted, otherwise we'd lock everyone out, so password auth stays on.
// Production identity mode (OIDC) always disables it: the enterprise identity provider is the only
// way in.
export function isPasswordAuthEnabled(env: Cloudflare.Env): boolean {
  if (isOidcEnabled(env)) return false;
  if (env.DISABLE_PASSWORD_AUTH !== "true") return true;
  return !hasAuthGatekeepers(env);
}
