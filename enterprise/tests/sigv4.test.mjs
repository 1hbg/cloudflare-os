// SigV4 signer sanity tests. Run: node --test enterprise/tests/sigv4.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { signRequest, selfCheck } from "../src/sigv4.mjs";

const BASE = {
  method: "PUT",
  host: "bucket.example.com",
  path: "/enterprise-os/state/snapshot-000000000001.bin",
  region: "us-east-1",
  accessKeyId: "AKIDEXAMPLE",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
  date: new Date("2026-01-01T00:00:00.000Z"),
};

test("self-check passes (stable wire shape)", () => {
  const auth = selfCheck();
  assert.match(auth.authorization, /Signature=[0-9a-f]{64}$/);
});

test("signature is deterministic for identical inputs", () => {
  const a = signRequest(BASE);
  const b = signRequest(BASE);
  assert.equal(a.authorization, b.authorization);
});

test("signature changes with date and method", () => {
  const a = signRequest(BASE);
  const b = signRequest({ ...BASE, date: new Date("2026-01-02T00:00:00.000Z") });
  const c = signRequest({ ...BASE, method: "GET" });
  assert.notEqual(a.authorization, b.authorization);
  assert.notEqual(a.authorization, c.authorization);
});

test("session token adds x-amz-security-token and SignedHeaders", () => {
  const a = signRequest({ ...BASE, sessionToken: "tok123" });
  assert.match(a.authorization, /x-amz-security-token/);
  assert.match(a["x-amz-security-token"], /tok123/);
});

test("scope encodes region and service", () => {
  const a = signRequest(BASE);
  assert.match(a.authorization, /\/20260101\/us-east-1\/s3\/aws4_request,/);
});
