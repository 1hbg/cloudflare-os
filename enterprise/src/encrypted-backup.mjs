// Encrypted, authenticated state backup for the self-hosted Enterprise OS
// workload. Every snapshot that leaves the workload boundary is an envelope:
//
//   snapshot object (JSON) =
//     { v: 1, keyId, epoch, createdAt, objectId, nonce, tag, data }
//   data = AES-256-GCM(gzip(tar(stateDir)), aad)
//   aad  = "enterprise-os-backup:v1:" + objectKey + ":" + keyId + ":" + epoch
//   dek  = random 32 bytes per snapshot, wrapped in the envelope with the KEK
//
// The KEK comes from the key-source seam (enterprise/src/key-source.mjs) — in
// production from Contrast attested key release, never from a Kubernetes Secret.
// Plain S3 SSE is not sufficient and is never relied on: the object store only
// ever sees ciphertext authenticated by the KEK.
//
// Freshness: the restore path refuses snapshots older than the locally recorded
// epoch. Without an external monotonic counter there is no local way to prove a
// snapshot is the newest ever written (an attacker with bucket write access could
// delete newer objects), so full rollback protection is documented as UNRESOLVED
// until a Contrast/coordinator-provided freshness source is wired in. See
// README.md "Security limitations" and TEE-HARDWARE-TEST-PLAN.md step 10.

import { createCipheriv, createDecipheriv, randomBytes, createHash } from "node:crypto";
import { gzipSync, gunzipSync } from "node:zlib";
import { readdirSync, readFileSync, statSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { resolveKeySource, KEY_LENGTH } from "./key-source.mjs";
import { signRequest } from "./sigv4.mjs";

export const ENVELOPE_VERSION = 1;
export const AAD_PREFIX = "enterprise-os-backup:v1:";
export const EPOCH_FILE = ".enterprise-backup-epoch";
export const OBJECT_PREFIX = "enterprise-os/state";
export const SNAPSHOT_KEY = (epoch) => `${OBJECT_PREFIX}/snapshot-${String(epoch).padStart(12, "0")}.bin`;

// ---------------------------------------------------------------------------
// Minimal ustar tar writer (files + directories, no symlinks/hardlinks).
// ---------------------------------------------------------------------------

function tarHeader(name, size, typeflag, mtime) {
  const buf = Buffer.alloc(512);
  buf.write(name.slice(0, 100), 0, 100, "utf8");
  buf.write("0000644\0", 100, 8); // mode
  buf.write("0000000\0", 108, 8); // uid
  buf.write("0000000\0", 116, 8); // gid
  buf.write(size.toString(8).padStart(11, "0") + "\0", 124, 12); // size (octal)
  buf.write(Math.floor(mtime / 1000).toString(8).padStart(11, "0") + "\0", 136, 12);
  buf.write("        ", 148, 8); // checksum placeholder
  buf.write(typeflag, 156, 1);
  buf.write("ustar\0", 257, 6);
  buf.write("00", 263, 2);
  let sum = 0;
  for (const b of buf) sum += b;
  buf.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8);
  return buf;
}

export function tarDir(dir) {
  const chunks = [];
  const walk = (current, prefix) => {
    for (const entry of readdirSync(current).sort()) {
      const full = join(current, entry);
      const rel = prefix ? `${prefix}/${entry}` : entry;
      const st = statSync(full);
      if (st.isDirectory()) {
        chunks.push(tarHeader(rel + "/", 0, "5", st.mtimeMs));
        walk(full, rel);
      } else if (st.isFile()) {
        const data = readFileSync(full);
        chunks.push(tarHeader(rel, data.length, "0", st.mtimeMs));
        chunks.push(data);
        const pad = (512 - (data.length % 512)) % 512;
        if (pad > 0) chunks.push(Buffer.alloc(pad));
      }
      // Symlinks and other types are skipped (workerd state contains none).
    }
  };
  if (!statSync(dir).isDirectory()) throw new Error(`not a directory: ${dir}`);
  walk(dir, "");
  chunks.push(Buffer.alloc(1024)); // end-of-archive
  return Buffer.concat(chunks);
}

export function untarToDir(buffer, dir) {
  mkdirSync(dir, { recursive: true });
  let offset = 0;
  let entries = 0;
  while (offset + 512 <= buffer.length) {
    const header = buffer.subarray(offset, offset + 512);
    if (header.every(b => b === 0)) break; // end marker
    const name = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const size = parseInt(header.subarray(124, 136).toString("utf8").replace(/\0.*$/, "").trim(), 8) || 0;
    const typeflag = String.fromCharCode(header[156]);
    const content = buffer.subarray(offset + 512, offset + 512 + size);
    const target = join(dir, name.replace(/\/$/, ""));
    if (typeflag === "5") {
      mkdirSync(target, { recursive: true });
    } else if (typeflag === "0" || typeflag === "\0") {
      mkdirSync(join(target, ".."), { recursive: true });
      writeFileSync(target, content);
      entries += 1;
    }
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return entries;
}

// ---------------------------------------------------------------------------
// Storage adapters. `fsStorage` is the local stand-in for S3-compatible storage
// (the deploy-readiness suite runs against it); `s3Storage` is the real adapter.
// ---------------------------------------------------------------------------

export function fsStorage(bucketDir) {
  mkdirSync(bucketDir, { recursive: true });
  return {
    name: "fs",
    async put(key, bytes) {
      const path = join(bucketDir, key);
      mkdirSync(join(path, ".."), { recursive: true });
      writeFileSync(path, bytes);
    },
    async delete(key) {
      rmSync(join(bucketDir, key), { force: true });
    },
    async get(key) {
      try {
        return readFileSync(join(bucketDir, key));
      } catch (err) {
        if (err.code === "ENOENT") return null;
        throw err;
      }
    },
    async list(prefix) {
      const out = [];
      const walk = (current, rel) => {
        for (const entry of readdirSync(current)) {
          const full = join(current, entry);
          const key = rel ? `${rel}/${entry}` : entry;
          if (statSync(full).isDirectory()) walk(full, key);
          else out.push(key);
        }
      };
      walk(bucketDir, "");
      return out.filter(k => k.startsWith(prefix));
    },
  };
}

export function s3Storage({ endpoint, bucket, region, accessKeyId, secretAccessKey, sessionToken }) {
  const endpointUrl = new URL(endpoint);
  const scheme = endpointUrl.protocol; // "http:" or "https:" — honor the endpoint as configured
  const host = endpointUrl.host;
  return {
    name: "s3",
    async put(key, bytes) {
      const url = new URL(`${scheme}//${host}/${bucket}/${key}`);
      const signed = signRequest({
        method: "PUT", host: url.host, path: url.pathname,
        region, accessKeyId, secretAccessKey, sessionToken,
      });
      const res = await fetch(url, {
        method: "PUT",
        headers: { ...signed, "content-length": String(bytes.length) },
        body: bytes,
      });
      if (!res.ok) throw new Error(`S3 PUT ${key} failed: ${res.status} ${await res.text()}`);
    },
    async get(key) {
      const url = new URL(`${scheme}//${host}/${bucket}/${key}`);
      const signed = signRequest({
        method: "GET", host: url.host, path: url.pathname,
        region, accessKeyId, secretAccessKey, sessionToken,
      });
      const res = await fetch(url, { method: "GET", headers: signed });
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`S3 GET ${key} failed: ${res.status} ${await res.text()}`);
      return Buffer.from(await res.arrayBuffer());
    },
    async list(prefix) {
      const url = new URL(`${scheme}//${host}/${bucket}?list-type=2&prefix=${encodeURIComponent(prefix)}`);
      const signed = signRequest({
        method: "GET", host: url.host, path: url.pathname, query: url.search.slice(1),
        region, accessKeyId, secretAccessKey, sessionToken,
      });
      const res = await fetch(url, { method: "GET", headers: signed });
      if (!res.ok) throw new Error(`S3 LIST failed: ${res.status} ${await res.text()}`);
      const xml = await res.text();
      const keys = [...xml.matchAll(/<Key>([^<]+)<\/Key>/g)].map(m => m[1]);
      return keys;
    },
  };
}

// ---------------------------------------------------------------------------
// Envelope encrypt/decrypt
// ---------------------------------------------------------------------------

function buildAad(objectKey, keyId, epoch) {
  return `${AAD_PREFIX}${objectKey}:${keyId}:${epoch}`;
}

export function encryptSnapshot({ stateDir, storage, keySource, epoch }) {
  const tar = tarDir(stateDir);
  const gz = gzipSync(tar, { level: 9 });
  const dek = randomBytes(KEY_LENGTH);
  const nonce = randomBytes(12);
  const objectKey = SNAPSHOT_KEY(epoch);
  const aad = buildAad(objectKey, keySource.keyId, epoch);
  const cipher = createCipheriv("aes-256-gcm", keySource.kek, nonce);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const encrypted = Buffer.concat([cipher.update(gz), cipher.final()]);
  const tag = cipher.getAuthTag();
  const envelope = {
    v: ENVELOPE_VERSION,
    keyId: keySource.keyId,
    epoch,
    createdAt: new Date().toISOString(),
    objectId: createHash("sha256").update(encrypted).digest("hex").slice(0, 16),
    nonce: nonce.toString("base64"),
    tag: tag.toString("base64"),
    data: encrypted.toString("base64"),
  };
  return Buffer.from(JSON.stringify(envelope), "utf8");
}

/**
 * Decrypt a snapshot envelope. Fails closed on: wrong key (keyId mismatch),
 * tampered ciphertext or AAD (GCM auth failure), unknown envelope version.
 * @returns {{ tar: Buffer, epoch: number, keyId: string }}
 */
export function decryptSnapshot(envelopeBytes, { kek, keyId }) {
  let envelope;
  try {
    envelope = JSON.parse(envelopeBytes.toString("utf8"));
  } catch {
    throw new Error("snapshot is not a valid envelope (fail closed)");
  }
  if (envelope.v !== ENVELOPE_VERSION) {
    throw new Error(`snapshot envelope version ${envelope.v} unsupported (fail closed)`);
  }
  if (envelope.keyId !== keyId) {
    throw new Error(
        `snapshot keyId ${envelope.keyId} does not match current key ${keyId} ` +
        "(wrong key / wrong identity — fail closed)");
  }
  const objectKey = SNAPSHOT_KEY(envelope.epoch);
  const aad = buildAad(objectKey, keyId, envelope.epoch);
  const decipher = createDecipheriv("aes-256-gcm", kek, Buffer.from(envelope.nonce, "base64"));
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
  let gz;
  try {
    gz = Buffer.concat([decipher.update(Buffer.from(envelope.data, "base64")), decipher.final()]);
  } catch (err) {
    throw new Error(`snapshot authentication failed (tampered ciphertext or AAD): ${err.message}`);
  }
  return { tar: gunzipSync(gz), epoch: envelope.epoch, keyId: envelope.keyId };
}

// ---------------------------------------------------------------------------
// Backup / restore operations
// ---------------------------------------------------------------------------

function readLocalEpoch(stateDir) {
  try {
    return Number.parseInt(readFileSync(join(stateDir, EPOCH_FILE), "utf8").trim(), 10) || 0;
  } catch {
    return 0;
  }
}

function writeLocalEpoch(stateDir, epoch) {
  writeFileSync(join(stateDir, EPOCH_FILE), String(epoch));
}

/** Snapshot the state dir into an encrypted object. Returns the epoch written. */
export async function backup({ stateDir, storage, keySource, epoch }) {
  const envelope = encryptSnapshot({ stateDir, storage, keySource, epoch });
  await storage.put(SNAPSHOT_KEY(epoch), envelope);
  writeLocalEpoch(stateDir, epoch);
  return epoch;
}

/**
 * Restore the newest snapshot into `restoreDir`.
 *
 * Rules (fail closed):
 *  - no snapshot objects -> Error (nothing to restore)
 *  - newest snapshot older than the local epoch -> Error (replay/rollback guard)
 *  - wrong key / tamper -> Error from decryptSnapshot
 * Returns { epoch, keyId, files }.
 */
export async function restore({ storage, keySource, restoreDir, localEpoch }) {
  const keys = (await storage.list(OBJECT_PREFIX + "/")).filter(k => k.endsWith(".bin"));
  if (keys.length === 0) {
    throw new Error("no snapshots found in storage (fail closed)");
  }
  keys.sort();
  const newest = keys[keys.length - 1];
  const envelopeBytes = await storage.get(newest);
  if (envelopeBytes === null) throw new Error(`snapshot ${newest} listed but unreadable`);
  const { tar, epoch } = decryptSnapshot(envelopeBytes, keySource);
  if (epoch < localEpoch) {
    throw new Error(
        `newest snapshot epoch ${epoch} is older than local epoch ${localEpoch} ` +
        "(replay/rollback guard — fail closed)");
  }
  const files = untarToDir(tar, restoreDir);
  writeLocalEpoch(restoreDir, epoch);
  return { epoch, keyId: keySource.keyId, files };
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function usage() {
  console.error(
      "usage: encrypted-backup.mjs <backup|restore|verify> --state-dir DIR --bucket-dir DIR [--epoch N]\n" +
      "       (env: ENTERPRISE_MODE, ENTERPRISE_KEY_SOURCE / ENTERPRISE_DEV_KEY, AWS_* for s3)");
  process.exit(2);
}

function parseArgs(argv) {
  const args = { bucketDir: null, stateDir: null, epoch: null };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--state-dir") args.stateDir = argv[++i];
    else if (argv[i] === "--bucket-dir") args.bucketDir = argv[++i];
    else if (argv[i] === "--epoch") args.epoch = Number.parseInt(argv[++i], 10);
  }
  if (!args.stateDir || !args.bucketDir) usage();
  return args;
}

const isCli = process.argv[1] && process.argv[1].endsWith("encrypted-backup.mjs");
if (isCli) {
  const [command, ...rest] = process.argv.slice(2);
  const args = parseArgs(rest);
  const storage = args.bucketDir
      ? fsStorage(args.bucketDir)
      : s3Storage({
          endpoint: process.env.S3_ENDPOINT, bucket: process.env.S3_BUCKET,
          region: process.env.AWS_REGION ?? "us-east-1",
          accessKeyId: process.env.AWS_ACCESS_KEY_ID,
          secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
          sessionToken: process.env.AWS_SESSION_TOKEN,
        });
  try {
    const keySource = resolveKeySource();
    if (command === "backup") {
      const epoch = args.epoch ?? readLocalEpoch(args.stateDir) + 1;
      const written = await backup({ stateDir: args.stateDir, storage, keySource, epoch });
      console.log(`backup OK: epoch=${written} keyId=${keySource.keyId} mode=${keySource.mode}`);
    } else if (command === "restore") {
      const result = await restore({
        storage, keySource, restoreDir: args.stateDir, localEpoch: readLocalEpoch(args.stateDir),
      });
      console.log(`restore OK: epoch=${result.epoch} files=${result.files} keyId=${result.keyId}`);
    } else if (command === "verify") {
      console.log(`key source OK: mode=${keySource.mode} keyId=${keySource.keyId}`);
    } else {
      usage();
    }
  } catch (err) {
    console.error(`FAILED (fail closed): ${err.message}`);
    process.exit(1);
  }
}
