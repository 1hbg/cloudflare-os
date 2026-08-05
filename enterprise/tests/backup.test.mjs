// Encrypted-backup deploy-readiness tests: ciphertext-at-rest, wrong key,
// tamper, replay guard, log hygiene. Run:
//   node --test enterprise/tests/backup.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import {
  backup, restore, fsStorage, encryptSnapshot, decryptSnapshot, SNAPSHOT_KEY, EPOCH_FILE,
} from "../src/encrypted-backup.mjs";

const CANARY = "ENTERPRISE_CANARY_9f3a7c1e";

function makeKey(byte) {
  const kek = Buffer.alloc(32, byte);
  return { kek, keyId: createHash("sha256").update(kek).digest("hex").slice(0, 16), mode: "production" };
}

// Build a state dir that mirrors workerd's on-disk state: nested dirs, binary
// and text files, plus the canary that must never appear in stored objects.
function buildStateDir(dir) {
  mkdirSync(join(dir, "v3", "do", "test-do"), { recursive: true });
  mkdirSync(join(dir, "nested", "deep"), { recursive: true });
  writeFileSync(join(dir, "v3", "do", "test-do", "a.sqlite"),
      Buffer.from([0, 1, 2, 3, 255, 254, 253, ...Array.from({ length: 200 }, (_, i) => i % 251)]));
  writeFileSync(join(dir, "v3", "do", "test-do", "b.sqlite"), "workspace state row\n");
  writeFileSync(join(dir, "plain.txt"), `contains ${CANARY} and other secrets`);
  writeFileSync(join(dir, "nested", "deep", "file.json"), JSON.stringify({ user: "alice", token: "sekrit" }));
}

function collectDirs() {
  const base = mkdtempSync(join(tmpdir(), "eb-"));
  const stateDir = join(base, "state");
  const bucketDir = join(base, "bucket");
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(bucketDir, { recursive: true });
  return { base, stateDir, bucketDir };
}

test("roundtrip: backup -> wipe -> restore reproduces state exactly", async () => {
  const { stateDir, bucketDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(1);
  const storage = fsStorage(bucketDir);
  const epoch = await backup({ stateDir, storage, keySource: ks, epoch: 1 });
  assert.equal(epoch, 1);

  // Wipe the state dir (simulates pod reschedule with emptyDir).
  rmSync(stateDir, { recursive: true, force: true });
  mkdirSync(stateDir, { recursive: true });

  const result = await restore({ storage, keySource: ks, restoreDir: stateDir, localEpoch: 0 });
  assert.equal(result.epoch, 1);
  assert.equal(readFileSync(join(stateDir, "plain.txt"), "utf8").includes(CANARY), true);
  const sqlite = readFileSync(join(stateDir, "v3", "do", "test-do", "a.sqlite"));
  assert.equal(sqlite.length, 207);
  assert.equal(sqlite[0], 0);
  assert.equal(sqlite[206], 199);
  assert.equal(readFileSync(join(stateDir, "nested", "deep", "file.json"), "utf8"),
      JSON.stringify({ user: "alice", token: "sekrit" }));
});

test("ciphertext-at-rest: stored objects contain no plaintext canary, no gzip magic, envelope-shaped", async () => {
  const { stateDir, bucketDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(2);
  const storage = fsStorage(bucketDir);
  await backup({ stateDir, storage, keySource: ks, epoch: 1 });

  const keys = await storage.list("enterprise-os/state/");
  assert.equal(keys.length, 1);
  const object = await storage.get(keys[0]);
  const text = object.toString("utf8");
  assert.equal(text.includes(CANARY), false, "plaintext canary must not appear in stored object");
  assert.equal(text.includes("sekrit"), false, "other plaintext must not appear");
  assert.equal(text.includes("workspace state row"), false);
  assert.ok(text.startsWith('{"v":1,'), "stored object is the JSON envelope, not raw payload");
  assert.notEqual(object[0], 0x1f, "object must not start with gzip magic");
  const envelope = JSON.parse(text);
  assert.equal(typeof envelope.data, "string");
  assert.equal(typeof envelope.tag, "string");
  assert.equal(envelope.keyId, ks.keyId);
});

test("wrong key fails closed (keyId mismatch)", async () => {
  const { stateDir, bucketDir } = collectDirs();
  buildStateDir(stateDir);
  const storage = fsStorage(bucketDir);
  await backup({ stateDir, storage, keySource: makeKey(3), epoch: 1 });

  rmSync(stateDir, { recursive: true, force: true });
  mkdirSync(stateDir, { recursive: true });
  await assert.rejects(
      () => restore({ storage, keySource: makeKey(4), restoreDir: stateDir, localEpoch: 0 }),
      /does not match current key/);
});

test("tampered ciphertext fails closed (GCM auth)", async () => {
  const { stateDir, bucketDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(5);
  const storage = fsStorage(bucketDir);
  await backup({ stateDir, storage, keySource: ks, epoch: 1 });
  const keys = await storage.list("enterprise-os/state/");
  const object = Buffer.from(await storage.get(keys[0]));
  // Flip one byte inside the ciphertext payload (decode the envelope, mutate the
  // base64 data, re-encode) — a byte flip in the JSON envelope itself would trip
  // the keyId/JSON guards instead of the GCM auth check.
  const envelope = JSON.parse(object.toString("utf8"));
  const data = Buffer.from(envelope.data, "base64");
  data[Math.floor(data.length / 2)] ^= 0x01;
  envelope.data = data.toString("base64");
  await storage.put(keys[0], Buffer.from(JSON.stringify(envelope)));

  rmSync(stateDir, { recursive: true, force: true });
  mkdirSync(stateDir, { recursive: true });
  await assert.rejects(
      () => restore({ storage, keySource: ks, restoreDir: stateDir, localEpoch: 0 }),
      /authentication failed/);
});

test("corrupted envelope (not JSON) fails closed", async () => {
  const { stateDir, bucketDir } = collectDirs();
  const storage = fsStorage(bucketDir);
  await storage.put(SNAPSHOT_KEY(1), Buffer.from("garbage not an envelope"));
  await assert.rejects(
      () => restore({ storage, keySource: makeKey(6), restoreDir: stateDir, localEpoch: 0 }),
      /not a valid envelope/);
});

test("replay guard: newest snapshot older than local epoch is refused", async () => {
  const { stateDir, bucketDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(7);
  const storage = fsStorage(bucketDir);
  await backup({ stateDir, storage, keySource: ks, epoch: 1 });
  await backup({ stateDir, storage, keySource: ks, epoch: 2 });

  // Normal restore picks epoch 2.
  rmSync(stateDir, { recursive: true, force: true });
  mkdirSync(stateDir, { recursive: true });
  const result = await restore({ storage, keySource: ks, restoreDir: stateDir, localEpoch: 0 });
  assert.equal(result.epoch, 2);

  // Attacker deletes the newest snapshot; local epoch is 2 -> refuse.
  const keys = await storage.list("enterprise-os/state/");
  await storage.delete(keys[keys.length - 1]);
  await assert.rejects(
      () => restore({ storage, keySource: ks, restoreDir: stateDir, localEpoch: 2 }),
      /older than local epoch/);
});

test("replay guard documents the unresolved rollback boundary", async () => {
  // A fresh pod (localEpoch 0) with only the old snapshot restores it. Without an
  // external monotonic counter we cannot distinguish "first boot" from "rollback
  // after total wipe" — this is the documented unresolved limitation.
  const { stateDir, bucketDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(8);
  const storage = fsStorage(bucketDir);
  await backup({ stateDir, storage, keySource: ks, epoch: 1 });
  rmSync(stateDir, { recursive: true, force: true });
  mkdirSync(stateDir, { recursive: true });
  const result = await restore({ storage, keySource: ks, restoreDir: stateDir, localEpoch: 0 });
  assert.equal(result.epoch, 1);
});

test("no key material in logs", async () => {
  const { stateDir, bucketDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(9);
  const storage = fsStorage(bucketDir);
  const logs = [];
  const orig = { log: console.log, error: console.error };
  console.log = (...a) => logs.push(a.join(" "));
  console.error = (...a) => logs.push(a.join(" "));
  try {
    await backup({ stateDir, storage, keySource: ks, epoch: 1 });
    rmSync(stateDir, { recursive: true, force: true });
    mkdirSync(stateDir, { recursive: true });
    await restore({ storage, keySource: ks, restoreDir: stateDir, localEpoch: 0 });
  } finally {
    console.log = orig.log;
    console.error = orig.error;
  }
  const joined = logs.join("\n");
  assert.equal(joined.includes(ks.kek.toString("base64")), false, "KEK must never be logged");
  assert.equal(joined.includes(CANARY), false, "state content must never be logged");
});

test("encrypt/decrypt envelope roundtrip preserves epoch and keyId", async () => {
  const { stateDir, bucketDir } = collectDirs();
  buildStateDir(stateDir);
  const ks = makeKey(10);
  const storage = fsStorage(bucketDir);
  const envelope = encryptSnapshot({ stateDir, storage, keySource: ks, epoch: 3 });
  const out = decryptSnapshot(envelope, ks);
  assert.equal(out.epoch, 3);
  assert.equal(out.keyId, ks.keyId);
  assert.ok(out.tar.length > 100);
});
