// Deploy-readiness tests for the enterprise key-source seam (fail-closed behavior).
// Run: node --test enterprise/tests/key-source.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveKeySource, hkdf, KeySourceError } from "../src/key-source.mjs";

const DEV_KEY_B64 = Buffer.alloc(32, 7).toString("base64");

function tmpKeyFile(content) {
  const dir = mkdtempSync(join(tmpdir(), "keysrc-"));
  const path = join(dir, "key");
  writeFileSync(path, content);
  return path;
}

test("production without any key source fails closed", () => {
  assert.throws(
      () => resolveKeySource({ ENTERPRISE_MODE: "production" }),
      (err) => err instanceof KeySourceError && /refusing to start/.test(err.message));
});

test("production rejects dev key sources", () => {
  assert.throws(
      () => resolveKeySource({ ENTERPRISE_MODE: "production", ENTERPRISE_DEV_KEY: DEV_KEY_B64 }),
      (err) => err instanceof KeySourceError);
});

test("production rejects unknown key source schemes", () => {
  assert.throws(
      () => resolveKeySource({ ENTERPRISE_MODE: "production", ENTERPRISE_KEY_SOURCE: "env:FOO" }),
      (err) => err instanceof KeySourceError && /scheme/.test(err.message));
});

test("production accepts file: key source and derives a stable keyId", () => {
  const path = tmpKeyFile(Buffer.alloc(32, 42).toString("base64"));
  const a = resolveKeySource({ ENTERPRISE_MODE: "production", ENTERPRISE_KEY_SOURCE: `file:${path}` });
  const b = resolveKeySource({ ENTERPRISE_MODE: "production", ENTERPRISE_KEY_SOURCE: `file:${path}` });
  assert.equal(a.mode, "production");
  assert.equal(a.keyId, b.keyId);
  assert.equal(a.kek.length, 32);
});

test("production accepts hex file: keys", () => {
  const path = tmpKeyFile(Buffer.alloc(32, 42).toString("hex"));
  const a = resolveKeySource({ ENTERPRISE_MODE: "production", ENTERPRISE_KEY_SOURCE: `file:${path}` });
  assert.equal(a.kek[0], 42);
});

test("production accepts contrast-seed: and derives a stable HKDF KEK", () => {
  const path = tmpKeyFile(Buffer.alloc(32, 1).toString("hex"));
  const a = resolveKeySource({ ENTERPRISE_MODE: "production", ENTERPRISE_KEY_SOURCE: `contrast-seed:${path}` });
  const b = resolveKeySource({ ENTERPRISE_MODE: "production", ENTERPRISE_KEY_SOURCE: `contrast-seed:${path}` });
  assert.equal(a.keyId, b.keyId);
  assert.notEqual(a.kek.toString("hex"), Buffer.alloc(32, 1).toString("hex"));
  assert.equal(hkdf(Buffer.alloc(32, 1), "enterprise-os:state-backup:v1", 32).toString("hex"),
      a.kek.toString("hex"));
});

test("production contrast-seed with garbage content fails closed (simulated negative policy input)", () => {
  const path = tmpKeyFile("this is not a key at all");
  assert.throws(
      () => resolveKeySource({ ENTERPRISE_MODE: "production", ENTERPRISE_KEY_SOURCE: `contrast-seed:${path}` }),
      (err) => err instanceof KeySourceError);
});

test("production key source file missing fails closed", () => {
  assert.throws(
      () => resolveKeySource({ ENTERPRISE_MODE: "production", ENTERPRISE_KEY_SOURCE: "file:/nonexistent/key" }),
      (err) => err instanceof KeySourceError && /cannot read/.test(err.message));
});

test("dev mode with explicit key is marked dev and works", () => {
  const ks = resolveKeySource({ ENTERPRISE_MODE: "dev", ENTERPRISE_DEV_KEY: DEV_KEY_B64 });
  assert.equal(ks.mode, "dev");
  assert.equal(ks.kek.toString("hex"), Buffer.alloc(32, 7).toString("hex"));
});

test("dev fallback (no config) is random per process and marked dev", () => {
  const a = resolveKeySource({ ENTERPRISE_MODE: "dev" });
  const b = resolveKeySource({ ENTERPRISE_MODE: "dev" });
  assert.equal(a.mode, "dev");
  assert.notEqual(a.kek.toString("hex"), b.kek.toString("hex"));
});

test("ENTERPRISE_REJECT_DEV=1 blocks dev key sources even in dev mode", () => {
  assert.throws(
      () => resolveKeySource({ ENTERPRISE_MODE: "dev", ENTERPRISE_DEV_KEY: DEV_KEY_B64, ENTERPRISE_REJECT_DEV: "1" }),
      (err) => err instanceof KeySourceError && /rejected/.test(err.message));
});

test("CLI verify exits 1 in production without a key source (fail closed)", async () => {
  const { spawnSync } = await import("node:child_process");
  const res = spawnSync(process.execPath, ["src/key-source.mjs", "verify"], {
    cwd: new URL("..", import.meta.url).pathname,
    env: { ...process.env, ENTERPRISE_MODE: "production" },
    encoding: "utf8",
  });
  assert.equal(res.status, 1);
  assert.match(res.stderr, /refusing to start/);
});
