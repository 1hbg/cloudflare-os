// Enterprise key-source seam.
//
// All key material for state-at-rest encryption flows through resolveKeySource().
// In production this is the single seam where the Contrast Coordinator's attested
// key release plugs in (later: a socket/file source populated by Contrast), and the
// code FAILS CLOSED when no attested key source is present.
//
// Modes:
//   ENTERPRISE_MODE=production
//       Requires one of:
//         ENTERPRISE_KEY_SOURCE=file:/path/to/key      (file with 32 raw bytes or
//                                                       base64/hex 32-byte key)
//         ENTERPRISE_KEY_SOURCE=contrast-seed:/path    (Contrast workload-secret-seed
//                                                       file: hex secret from the
//                                                       initializer; HKDF-derived KEK)
//       Any dev key source (ENTERPRISE_DEV_KEY*) is REJECTED. No key -> hard failure.
//
//   ENTERPRISE_MODE=dev (or unset)
//       Local-only simulation. Uses ENTERPRISE_DEV_KEY (base64, 32 bytes) or
//       ENTERPRISE_DEV_KEY_FILE. The production container entrypoint refuses to run
//       with ENTERPRISE_MODE=dev, and the production image sets ENTERPRISE_REJECT_DEV=1
//       so even a misconfigured overlay cannot silently downgrade. This is a
//       workload-boundary SIMULATION, not attestation: it exercises the code paths,
//       it proves nothing about real TEE hardware.
//
// No key material is ever logged. Keys are returned once and held in memory only.

import { createHmac, createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

export const KEY_LENGTH = 32;
export const KEY_DERIVE_INFO = "enterprise-os:state-backup:v1";
export const SCHEME_FILE = "file:";
export const SCHEME_CONTRAST_SEED = "contrast-seed:";

export class KeySourceError extends Error {
  constructor(message) {
    super(message);
    this.name = "KeySourceError";
  }
}

/** Base64-decode a key with strict length validation. */
function decodeKey(raw, label) {
  let bytes;
  try {
    bytes = Buffer.from(raw.trim(), "base64");
  } catch {
    throw new KeySourceError(`${label}: not valid base64`);
  }
  if (bytes.length !== KEY_LENGTH) {
    throw new KeySourceError(
        `${label}: expected ${KEY_LENGTH} bytes after base64 decode, got ${bytes.length}`);
  }
  return bytes;
}

function fromHexOrBase64(text, label) {
  const trimmed = text.trim();
  // Hex (64 chars) parses to exactly 32 bytes; otherwise fall back to base64.
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }
  return decodeKey(trimmed, label);
}

/** HKDF-SHA256 (RFC 5869) — used to derive a KEK from the Contrast seed. */
export function hkdf(ikm, info, length) {
  const salt = Buffer.alloc(32, 0);
  const extract = createHmac("sha256", salt).update(ikm).digest();
  let t = Buffer.alloc(0);
  let out = Buffer.alloc(0);
  let counter = 1;
  while (out.length < length) {
    t = createHmac("sha256", extract)
        .update(t)
        .update(Buffer.from([counter]))
        .update(Buffer.from(info, "utf8"))
        .digest();
    out = Buffer.concat([out, t]);
    counter += 1;
  }
  return out.subarray(0, length);
}

function loadKeyFile(path, scheme, label) {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    throw new KeySourceError(`${label}: cannot read key source ${path}: ${err.message}`);
  }
  if (scheme === SCHEME_CONTRAST_SEED) {
    // The Contrast initializer writes a hex workload secret seed
    // (/contrast/secrets/workload-secret-seed). Derive a stable KEK with HKDF.
    const seed = fromHexOrBase64(text, label);
    return hkdf(seed, KEY_DERIVE_INFO, KEY_LENGTH);
  }
  return fromHexOrBase64(text, label);
}

function keyIdFor(kek) {
  return createHash("sha256").update(kek).digest("hex").slice(0, 16);
}

/**
 * Resolve the key-encryption key for state-at-rest encryption.
 *
 * Throws KeySourceError in production when no attested key source is configured
 * (fail closed). Never returns undefined.
 *
 * @returns {{ kek: Buffer, keyId: string, mode: "production" | "dev" }}
 */
export function resolveKeySource(env = process.env) {
  const mode = env.ENTERPRISE_MODE === "production" ? "production" : "dev";

  if (mode === "production") {
    if (env.ENTERPRISE_REJECT_DEV === "1" && env.ENTERPRISE_MODE !== "production") {
      throw new KeySourceError("dev mode rejected by production configuration");
    }
    const source = env.ENTERPRISE_KEY_SOURCE;
    if (!source) {
      throw new KeySourceError(
          "production mode requires ENTERPRISE_KEY_SOURCE (file:/path or contrast-seed:/path); " +
          "no attested key release available — refusing to start");
    }
    const scheme = source.startsWith(SCHEME_CONTRAST_SEED)
        ? SCHEME_CONTRAST_SEED
        : source.startsWith(SCHEME_FILE) ? SCHEME_FILE : null;
    if (!scheme) {
      throw new KeySourceError(
          `production key source must use ${SCHEME_FILE} or ${SCHEME_CONTRAST_SEED} scheme: ${source}`);
    }
    const path = source.slice(scheme.length);
    if (!path) throw new KeySourceError("production key source path is empty");
    const kek = loadKeyFile(path, scheme, "production key source");
    return { kek, keyId: keyIdFor(kek), mode };
  }

  // ---- dev simulation (explicitly NOT attested) ----
  if (env.ENTERPRISE_REJECT_DEV === "1") {
    throw new KeySourceError("dev key sources are rejected by this configuration (ENTERPRISE_REJECT_DEV=1)");
  }
  const devKey = env.ENTERPRISE_DEV_KEY;
  if (devKey) {
    const kek = decodeKey(devKey, "ENTERPRISE_DEV_KEY");
    return { kek, keyId: keyIdFor(kek), mode: "dev" };
  }
  if (env.ENTERPRISE_DEV_KEY_FILE) {
    const kek = loadKeyFile(env.ENTERPRISE_DEV_KEY_FILE, SCHEME_FILE, "ENTERPRISE_DEV_KEY_FILE");
    return { kek, keyId: keyIdFor(kek), mode: "dev" };
  }
  // Dev fallback: a random in-memory key, valid for the lifetime of the process only.
  // This is what makes the local test suite runnable without any configuration; it
  // is NOT durable across processes and is marked dev explicitly.
  const kek = randomBytes(KEY_LENGTH);
  return { kek, keyId: keyIdFor(kek), mode: "dev" };
}

// CLI: `node key-source.mjs verify` — used by the container entrypoint to fail
// closed before the server starts.
if (process.argv[1] && process.argv[1].endsWith("key-source.mjs")) {
  try {
    const ks = resolveKeySource();
    console.log(`key source OK: mode=${ks.mode} keyId=${ks.keyId}`);
  } catch (err) {
    console.error(`key source FAILED (fail closed): ${err.message}`);
    process.exit(1);
  }
}
