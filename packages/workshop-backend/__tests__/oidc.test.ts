import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { env } from "cloudflare:workers";
import { runInDurableObject } from "cloudflare:test";
import { generateKeyPairSync, sign } from "node:crypto";
import type { UserDurableObject } from "../src/user.js";
import {
  OIDC_TENANT_CLAIM_DEFAULT,
  isOidcIdentity,
  oidcIdentityName,
  verifyOidcAssertion,
  verifyOidcAssertionWithJwks,
} from "../src/auth/oidc.js";
import { isOidcEnabled, isPasswordAuthEnabled } from "../src/auth/config.js";

// Test-only binding declared in vitest.config.ts so the UserDurableObject OIDC login-or-create
// path can be exercised directly (the production flow is PublicApi.authenticateWithOidc ->
// user.loginOrCreateViaOidc).
declare module "cloudflare:workers" {
  interface ProvidedEnv {
    TEST_USER: DurableObjectNamespace<UserDurableObject>;
  }
}

// --- Test identity provider: a local RS256 keypair + token minting ---

const ISSUER = "https://login.example.com";
const AUDIENCE = "workshop-app";
const TENANTS = "tenant-a, tenant-b";
const KID = "test-key-1";

const oidcEnv = {
  ENTERPRISE_OIDC_ISSUER: ISSUER,
  ENTERPRISE_OIDC_AUDIENCE: AUDIENCE,
  ENTERPRISE_OIDC_ALLOWED_TENANTS: TENANTS,
};

let privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"];
let jwks: JsonWebKey[];

beforeAll(() => {
  const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
  privateKey = pair.privateKey;
  jwks = [{ ...(pair.publicKey.export({ format: "jwk" }) as JsonWebKey), kid: KID }];
});

function base64urlEncode(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Mint a compact JWT signed with the test key. Overrides let each case corrupt one aspect
// (audience, tenant, expiry, ...) while everything else stays valid.
async function makeToken(
    payloadOverrides: Record<string, unknown> = {},
    headerOverrides: Record<string, unknown> = {}): Promise<string> {
  const header = { alg: "RS256", kid: KID, typ: "JWT", ...headerOverrides };
  const payload = {
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "user-123",
    tid: "tenant-a",
    iat: Math.floor(Date.now() / 1000) - 60,
    exp: Math.floor(Date.now() / 1000) + 3600,
    ...payloadOverrides,
  };
  const signingInput =
      `${base64urlEncode(JSON.stringify(header))}.${base64urlEncode(JSON.stringify(payload))}`;
  // workerd's nodejs_compat crypto.sign requires a TypedArray (Node accepts a string too).
  const signature = sign("sha256", new TextEncoder().encode(signingInput), privateKey);
  return `${signingInput}.${base64urlEncode(new Uint8Array(signature))}`;
}

// --- Pure verification core ---

describe("verifyOidcAssertionWithJwks", () => {
  it("accepts a valid RS256 token and returns the tenant+subject identity", async () => {
    const token = await makeToken();
    await expect(verifyOidcAssertionWithJwks(token, jwks, oidcEnv))
      .resolves.toEqual({ tenant: "tenant-a", subject: "user-123" });
  });

  it("rejects a token whose tenant is not in the allowed list", async () => {
    const token = await makeToken({ tid: "tenant-other" });
    await expect(verifyOidcAssertionWithJwks(token, jwks, oidcEnv))
      .rejects.toThrow(/tenant/);
  });

  it("rejects a token with the wrong audience", async () => {
    const token = await makeToken({ aud: "another-app" });
    await expect(verifyOidcAssertionWithJwks(token, jwks, oidcEnv))
      .rejects.toThrow(/audience/);
  });

  it("rejects a token with the wrong issuer", async () => {
    const token = await makeToken({ iss: "https://evil.example.com" });
    await expect(verifyOidcAssertionWithJwks(token, jwks, oidcEnv))
      .rejects.toThrow(/issuer/);
  });

  it("rejects an expired token", async () => {
    const token = await makeToken({ exp: Math.floor(Date.now() / 1000) - 60 });
    await expect(verifyOidcAssertionWithJwks(token, jwks, oidcEnv))
      .rejects.toThrow(/expired/);
  });

  it("rejects a token with a bad signature", async () => {
    const token = await makeToken();
    const [header, payload, signature] = token.split(".");
    // Flip one character of the signature so RSASSA-PKCS1-v1_5 verification fails.
    const mangled = `${header}.${payload}.${signature[0] === "A" ? "B" : "A"}${signature.slice(1)}`;
    await expect(verifyOidcAssertionWithJwks(mangled, jwks, oidcEnv))
      .rejects.toThrow(/signature/);
  });

  it("rejects a token signed by an unknown key (kid)", async () => {
    const token = await makeToken({}, { kid: "unknown-key" });
    await expect(verifyOidcAssertionWithJwks(token, jwks, oidcEnv))
      .rejects.toThrow(/unknown key/);
  });

  it("rejects non-RS256 algorithms", async () => {
    const token = await makeToken({}, { alg: "HS256" });
    await expect(verifyOidcAssertionWithJwks(token, jwks, oidcEnv))
      .rejects.toThrow(/algorithm/);
  });

  it("rejects malformed assertions", async () => {
    await expect(verifyOidcAssertionWithJwks("not-a-jwt", jwks, oidcEnv))
      .rejects.toThrow(/Malformed/);
  });
});

// --- Env wrapper: JWKS fetch + module-level cache ---

describe("verifyOidcAssertion (JWKS fetch + cache)", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("fetches <issuer>/.well-known/jwks.json once and reuses the cached keys", async () => {
    const issuer = "https://login.cache.example.com";
    const fetchMock = vi.fn(async () => Response.json({ keys: jwks }));
    vi.stubGlobal("fetch", fetchMock);

    const token = await makeToken({ iss: issuer });
    const wrapperEnv = { ...oidcEnv, ENTERPRISE_OIDC_ISSUER: issuer };
    await expect(verifyOidcAssertion(token, wrapperEnv))
      .resolves.toEqual({ tenant: "tenant-a", subject: "user-123" });
    await expect(verifyOidcAssertion(token, wrapperEnv))
      .resolves.toEqual({ tenant: "tenant-a", subject: "user-123" });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(`${issuer}/.well-known/jwks.json`);
  });

  it("fails closed when the JWKS endpoint is unreachable and nothing is cached", async () => {
    const issuer = "https://login.fail.example.com";
    vi.stubGlobal("fetch", vi.fn(async () => new Response("not found", { status: 404 })));

    const token = await makeToken({ iss: issuer });
    await expect(verifyOidcAssertion(token, { ...oidcEnv, ENTERPRISE_OIDC_ISSUER: issuer }))
      .rejects.toThrow(/JWKS/);
  });

  it("honors a custom ENTERPRISE_OIDC_TENANT_CLAIM", async () => {
    const issuer = "https://login.claim.example.com";
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ keys: jwks })));

    const token = await makeToken({ iss: issuer, tenant_id: "tenant-b" });
    const claimEnv = {
      ...oidcEnv,
      ENTERPRISE_OIDC_ISSUER: issuer,
      ENTERPRISE_OIDC_TENANT_CLAIM: "tenant_id",
    };
    await expect(verifyOidcAssertion(token, claimEnv))
      .resolves.toEqual({ tenant: "tenant-b", subject: "user-123" });
  });
});

// --- Production identity mode configuration ---

describe("production identity mode configuration", () => {
  it("enables OIDC mode only when ENTERPRISE_OIDC_ISSUER is set", () => {
    expect(isOidcEnabled({ ENTERPRISE_OIDC_ISSUER: ISSUER })).toBe(true);
    expect(isOidcEnabled({})).toBe(false);
  });

  it("denies password auth when OIDC is configured", () => {
    expect(isPasswordAuthEnabled({ ENTERPRISE_OIDC_ISSUER: ISSUER })).toBe(false);
    // ...even when DISABLE_PASSWORD_AUTH would otherwise leave it on
    expect(isPasswordAuthEnabled({ ENTERPRISE_OIDC_ISSUER: ISSUER, DISABLE_PASSWORD_AUTH: "false" }))
      .toBe(false);
    // ...while a password-only deployment keeps the default
    expect(isPasswordAuthEnabled({})).toBe(true);
  });

  it("builds and recognizes OIDC identity names", () => {
    expect(oidcIdentityName("tenant-a", "user-123")).toBe("oidc:tenant-a:user-123");
    expect(isOidcIdentity("oidc:tenant-a:user-123")).toBe(true);
    expect(isOidcIdentity("alice")).toBe(false);
    expect(OIDC_TENANT_CLAIM_DEFAULT).toBe("tid");
  });
});

// --- UserDurableObject login-or-create (the storage writes behind authenticateWithOidc) ---

describe("UserDurableObject OIDC login-or-create", () => {
  it("creates the user row on first sign-in and mints a session secret", async () => {
    const stub = env.TEST_USER.getByName("oidc-identity-1");
    const identity = oidcIdentityName("tenant-a", "user-123");
    await runInDurableObject(stub, async (instance: UserDurableObject) => {
      const result = await instance.loginOrCreateViaOidc(identity, "user-123", true);
      expect(result).not.toBeNull();
      expect(result!.created).toBe(true);
      expect(result!.secret.length).toBeGreaterThan(0);
      expect(await instance.whoami()).toEqual({
        type: "user",
        name: "user-123",
        id: identity,
      });
    });
  });

  it("returns null when signups are closed and the user does not exist yet", async () => {
    const stub = env.TEST_USER.getByName("oidc-identity-closed");
    await runInDurableObject(stub, async (instance: UserDurableObject) => {
      const result = await instance.loginOrCreateViaOidc(
          oidcIdentityName("tenant-a", "new-user"), "new-user", false);
      expect(result).toBeNull();
      expect(await instance.whoamiIfExists()).toBeNull();
    });
  });

  it("mints a fresh secret per sign-in and does not clobber the profile", async () => {
    const stub = env.TEST_USER.getByName("oidc-identity-reuse");
    const identity = oidcIdentityName("tenant-a", "user-123");
    await runInDurableObject(stub, async (instance: UserDurableObject) => {
      const first = await instance.loginOrCreateViaOidc(identity, "user-123", true);
      expect(first!.created).toBe(true);
      await instance.setOwnDisplayName("Renamed User");
      const second = await instance.loginOrCreateViaOidc(identity, "user-123", true);
      expect(second!.created).toBe(false);
      expect(second!.secret).not.toBe(first!.secret);
      expect((await instance.whoami())!.name).toBe("Renamed User");
    });
  });
});
