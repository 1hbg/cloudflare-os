// Real S3-compatible (MinIO) integration tests for the SigV4 S3 storage adapter:
// enterprise/src/sigv4.mjs + the `s3Storage` adapter in encrypted-backup.mjs.
//
// These are LOCAL SIMULATIONS — a locally spawned MinIO server, not AWS and not a
// TEE. They prove the signing and the encrypted backup/restore envelope work end
// to end over a real S3-compatible HTTP API (path-style, AWS4-HMAC-SHA256).
//
// Run:
//   node --test enterprise/tests/s3.test.mjs
//
// Requires a MinIO server; endpoint/creds default to a local dev instance and are
// overridable via S3_TEST_ENDPOINT / S3_TEST_ACCESS_KEY / S3_TEST_SECRET_KEY /
// S3_TEST_BUCKET. If the server is unreachable the whole suite skips gracefully.
//
// Quick local server (binary not committed; ~100 MB):
//   MINIO_ROOT_USER=minioadmin MINIO_ROOT_PASSWORD=minioadmin123 \
//     /tmp/minio server /tmp/minio-data --address 127.0.0.1:19000 --console-address 127.0.0.1:19001

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import {
  backup, restore, s3Storage, encryptSnapshot, SNAPSHOT_KEY, OBJECT_PREFIX, EPOCH_FILE,
} from "../src/encrypted-backup.mjs";
import { signRequest } from "../src/sigv4.mjs";

const CANARY = "ENTERPRISE_S3_CANARY_5c8e2f91";

const MINIO = {
  endpoint: process.env.S3_TEST_ENDPOINT ?? "http://127.0.0.1:19000",
  bucket: process.env.S3_TEST_BUCKET ?? "enterprise-os-test",
  region: "us-east-1",
  accessKeyId: process.env.S3_TEST_ACCESS_KEY ?? "minioadmin",
  secretAccessKey: process.env.S3_TEST_SECRET_KEY ?? "minioadmin123",
};

let minioUp = false;
let skipReason = "";
let epochCounter = 0;
// Unique, strictly increasing epochs above any artifact; 13 digits so the
// lexicographic sort restore() uses matches numeric order.
const nextEpoch = () => 9_000_000_000_000 + ++epochCounter;

function makeKey(byte) {
  const kek = Buffer.alloc(32, byte);
  return { kek, keyId: createHash("sha256").update(kek).digest("hex").slice(0, 16), mode: "production" };
}

function collectDirs() {
  const base = mkdtempSync(join(tmpdir(), "s3t-"));
  const stateDir = join(base, "state");
  const restoreDir = join(base, "restore");
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(restoreDir, { recursive: true });
  return { base, stateDir, restoreDir };
}

function buildStateDir(dir) {
  mkdirSync(join(dir, "v3", "do", "test-do"), { recursive: true });
  mkdirSync(join(dir, "nested", "deep"), { recursive: true });
  writeFileSync(join(dir, "v3", "do", "test-do", "a.sqlite"),
      Buffer.from([0, 1, 2, 3, 255, 254, 253, ...Array.from({ length: 200 }, (_, i) => i % 251)]));
  writeFileSync(join(dir, "v3", "do", "test-do", "b.sqlite"), "workspace state row\n");
  writeFileSync(join(dir, "plain.txt"), `contains ${CANARY} and other secrets`);
  writeFileSync(join(dir, "nested", "deep", "file.json"), JSON.stringify({ user: "alice", token: "sekrit" }));
}

// Raw signed S3 request via sigv4.mjs — used for bucket create/delete and the
// direct object PUT/DELETE the suite needs outside the adapter's API surface.
async function signedRequest({ method, path, query = "", headers = {}, body }) {
  const endpointUrl = new URL(MINIO.endpoint);
  const url = new URL(`${endpointUrl.protocol}//${endpointUrl.host}${path}${query ? `?${query}` : ""}`);
  const signed = signRequest({
    method, host: url.host, path: url.pathname, query: url.search.slice(1),
    region: MINIO.region, accessKeyId: MINIO.accessKeyId, secretAccessKey: MINIO.secretAccessKey,
    headers,
  });
  const res = await fetch(url, {
    method,
    headers: { ...signed, ...headers, ...(body !== undefined ? { "content-length": String(body.length) } : {}) },
    body,
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`signed ${method} ${path} failed: ${res.status} ${text.slice(0, 200)}`);
  return { status: res.status, text };
}

async function listAllKeys() {
  return s3Storage(MINIO).list("");
}

async function deleteAllObjects() {
  for (const key of await listAllKeys()) {
    await signedRequest({ method: "DELETE", path: `/${MINIO.bucket}/${key}` });
  }
}

function guard(t) {
  if (!minioUp) {
    t.skip(`skipping: ${skipReason}`);
    return false;
  }
  return true;
}

before(async () => {
  try {
    const live = await fetch(`${MINIO.endpoint}/minio/health/live`, { signal: AbortSignal.timeout(2000) });
    if (!live.ok) {
      skipReason = `MinIO health check failed (HTTP ${live.status}) at ${MINIO.endpoint}`;
      return;
    }
  } catch (err) {
    skipReason = `MinIO not reachable at ${MINIO.endpoint}: ${err.message}`;
    return;
  }
  try {
    // Bucket create via signed PUT (path-style: PUT /bucket, empty body).
    // 200 on first create; 409 BucketAlreadyOwnedByYou if it already exists.
    await signedRequest({ method: "PUT", path: `/${MINIO.bucket}`, body: Buffer.alloc(0) });
  } catch (err) {
    if (!/BucketAlreadyOwnedByYou/.test(err.message)) {
      skipReason = `cannot use bucket ${MINIO.bucket}: ${err.message}`;
      return;
    }
  }
  minioUp = true;
  // Hermetic: remove objects left by earlier runs so restore() only ever sees
  // this run's snapshots (restore picks the lexicographically newest key).
  await deleteAllObjects();
});

after(async () => {
  if (!minioUp) return;
  try {
    await deleteAllObjects(); // leave the test bucket pristine for other suites
  } catch {
    // best-effort cleanup only
  }
});

test("roundtrip: put/get/list an encrypted snapshot envelope via backup + restore", async (t) => {
  if (!guard(t)) return;
  const { stateDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(1);
  const storage = s3Storage(MINIO);
  const epoch = nextEpoch();
  const key = SNAPSHOT_KEY(epoch);
  await backup({ stateDir, storage, keySource: ks, epoch });

  // list sees the snapshot; get returns an envelope-shaped object with no plaintext
  const keys = await storage.list(OBJECT_PREFIX + "/");
  assert.ok(keys.includes(key), `list should contain ${key}, got: ${keys.join(", ")}`);
  const envelopeBytes = await storage.get(key);
  assert.ok(envelopeBytes !== null, "get must return the stored object");
  const text = envelopeBytes.toString("utf8");
  assert.ok(text.startsWith('{"v":1,'), "stored object is the JSON envelope, not raw payload");
  assert.equal(text.includes(CANARY), false, "plaintext canary must not appear in stored object");
  assert.equal(text.includes("sekrit"), false);
  const envelope = JSON.parse(text);
  assert.equal(envelope.keyId, ks.keyId);
  assert.equal(envelope.epoch, epoch);

  // wipe local state (pod reschedule with emptyDir) and restore from the object store
  rmSync(stateDir, { recursive: true, force: true });
  mkdirSync(stateDir, { recursive: true });
  const result = await restore({ storage: s3Storage(MINIO), keySource: ks, restoreDir: stateDir, localEpoch: 0 });
  assert.equal(result.epoch, epoch);
  assert.equal(result.keyId, ks.keyId);
  assert.equal(readFileSync(join(stateDir, "plain.txt"), "utf8").includes(CANARY), true);
  assert.equal(readFileSync(join(stateDir, "v3", "do", "test-do", "a.sqlite")).length, 207);
  assert.equal(readFileSync(join(stateDir, "nested", "deep", "file.json"), "utf8"),
      JSON.stringify({ user: "alice", token: "sekrit" }));
  assert.equal(readFileSync(join(stateDir, EPOCH_FILE), "utf8"), String(epoch),
      "restore must record the restored epoch locally");
});

test("wrong credentials (bad access key) fail closed", async (t) => {
  if (!guard(t)) return;
  const { stateDir } = collectDirs();
  buildStateDir(stateDir);
  const bad = s3Storage({ ...MINIO, accessKeyId: "no-such-access-key" });
  await assert.rejects(
      () => backup({ stateDir, storage: bad, keySource: makeKey(2), epoch: nextEpoch() }),
      /S3 PUT .* failed: 403/);
});

test("tampered object fails authentication (GCM) and restores nothing", async (t) => {
  if (!guard(t)) return;
  const { stateDir, restoreDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(3);
  const storage = s3Storage(MINIO);
  const epoch = nextEpoch();
  await backup({ stateDir, storage, keySource: ks, epoch });

  // Fetch the object, flip one ciphertext byte, PUT it back (signed). Flipping
  // inside the base64 ciphertext trips the GCM auth check, not the JSON/keyId
  // guards.
  const obj = await storage.get(SNAPSHOT_KEY(epoch));
  const envelope = JSON.parse(obj.toString("utf8"));
  const data = Buffer.from(envelope.data, "base64");
  data[Math.floor(data.length / 2)] ^= 0xff;
  envelope.data = data.toString("base64");
  await storage.put(SNAPSHOT_KEY(epoch), Buffer.from(JSON.stringify(envelope)));

  await assert.rejects(
      () => restore({ storage: s3Storage(MINIO), keySource: ks, restoreDir, localEpoch: 0 }),
      /authentication failed/);
  assert.deepEqual(readdirSync(restoreDir), [], "fail closed: nothing extracted into restoreDir");
});

test("wrong KEK (keyId mismatch) fails closed", async (t) => {
  if (!guard(t)) return;
  const { stateDir, restoreDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(4);
  await backup({ stateDir, storage: s3Storage(MINIO), keySource: ks, epoch: nextEpoch() });
  await assert.rejects(
      () => restore({ storage: s3Storage(MINIO), keySource: makeKey(5), restoreDir, localEpoch: 0 }),
      /does not match current key/);
  assert.deepEqual(readdirSync(restoreDir), [], "fail closed: nothing extracted into restoreDir");
});

test("interrupted upload (truncated object) fails closed and preserves local state", async (t) => {
  if (!guard(t)) return;
  const { stateDir, restoreDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(6);
  const epoch = nextEpoch();
  // A real envelope, truncated mid-body — simulates a connection dropped mid-PUT.
  const envelopeBytes = encryptSnapshot({ stateDir, storage: s3Storage(MINIO), keySource: ks, epoch });
  const truncated = envelopeBytes.subarray(0, Math.floor(envelopeBytes.length / 2));
  await s3Storage(MINIO).put(SNAPSHOT_KEY(epoch), truncated);

  // Local state dir holds a pre-existing marker; a failed restore must not touch it.
  const marker = join(restoreDir, "local-marker.txt");
  writeFileSync(marker, "pre-existing local state\n");

  await assert.rejects(
      () => restore({ storage: s3Storage(MINIO), keySource: ks, restoreDir, localEpoch: 0 }),
      /not a valid envelope/);
  assert.deepEqual(readdirSync(restoreDir), ["local-marker.txt"],
      "local state dir must be untouched (no partial extraction, no epoch promotion)");
});

test("restart: a fresh adapter instance (new signature) restores after successful backup", async (t) => {
  if (!guard(t)) return;
  const { stateDir, restoreDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(7);
  const epoch = nextEpoch();
  await backup({ stateDir, storage: s3Storage(MINIO), keySource: ks, epoch });

  // New adapter instance re-signs every request with a fresh clock — including a
  // new amzDate across the second boundary — so signing must be fully stateless.
  await new Promise((resolve) => setTimeout(resolve, 1100));
  const fresh = s3Storage(MINIO);
  const result = await restore({ storage: fresh, keySource: ks, restoreDir, localEpoch: 0 });
  assert.equal(result.epoch, epoch);
  assert.equal(result.files, 4, "plain.txt, a.sqlite, b.sqlite, file.json");
  assert.equal(readFileSync(join(restoreDir, "plain.txt"), "utf8").includes(CANARY), true);
  assert.equal(readFileSync(join(restoreDir, EPOCH_FILE), "utf8"), String(epoch));
});
