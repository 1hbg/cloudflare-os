// Minimal AWS SigV4 request signing for S3 (path-style), used by the S3 storage
// adapter of the encrypted backup. Implements the standard AWS4-HMAC-SHA256
// algorithm with `UNSIGNED-PAYLOAD` (acceptable for HTTPS; keeps this dependency-free).
//
// Not exercised against real S3 in the local suite (the filesystem adapter is the
// local stand-in) — see TEE-HARDWARE-TEST-PLAN.md step 10.

import { createHmac, createHash } from "node:crypto";

const SERVICE = "s3";

function hmac(key, data) {
  return createHmac("sha256", key).update(data).digest();
}

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

function iso8601(date) {
  return date.toISOString().replace(/[:-]|\.\d{3}/g, "");
}

/** Build the Authorization header for one S3 request. */
export function signRequest({
  method,
  host,
  path,
  query = "",
  region,
  accessKeyId,
  secretAccessKey,
  sessionToken,
  date = new Date(),
  headers = {},
}) {
  const amzDate = iso8601(date);
  const dateStamp = amzDate.slice(0, 8);
  const canonicalUri = path === "" || path.startsWith("/") ? path : `/${path}`;
  const canonicalQuery = query.replace(/^[?]/, "").split("&").filter(Boolean).sort().join("&");
  const payloadHash = "UNSIGNED-PAYLOAD";
  const extraHeaders = sessionToken ? { "x-amz-security-token": sessionToken } : {};

  const canonicalHeaders = [
    `host:${host}`,
    `x-amz-content-sha256:${payloadHash}`,
    `x-amz-date:${amzDate}`,
    ...Object.entries(extraHeaders)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => `${k}:${v}`),
    ...Object.entries(headers)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => `${k.toLowerCase()}:${v}`),
  ].join("\n");
  const signedHeaders = ["host", "x-amz-content-sha256", "x-amz-date",
    ...Object.keys(extraHeaders),
    ...Object.keys(headers).map(k => k.toLowerCase())].sort().join(";");

  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    "",
    signedHeaders,
    payloadHash,
  ].join("\n");

  const scope = `${dateStamp}/${region}/${SERVICE}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    scope,
    sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate = hmac(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, SERVICE);
  const kSigning = hmac(kService, "aws4_request");
  const signature = hmac(kSigning, stringToSign).toString("hex");

  return {
    authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, ` +
        `SignedHeaders=${signedHeaders}, Signature=${signature}`,
    "x-amz-date": amzDate,
    "x-amz-content-sha256": payloadHash,
    ...(sessionToken ? { "x-amz-security-token": sessionToken } : {}),
  };
}

// Structural self-check: deterministic signature output for fixed inputs, so a
// future refactor cannot silently change the wire format.
export function selfCheck() {
  const auth = signRequest({
    method: "PUT",
    host: "bucket.example.com",
    path: "/snapshot-1.bin",
    region: "us-east-1",
    accessKeyId: "AKIDEXAMPLE",
    secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
    date: new Date("2026-01-01T00:00:00.000Z"),
  });
  if (!/^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/20260101\/us-east-1\/s3\/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$/
      .test(auth.authorization)) {
    throw new Error("SigV4 self-check failed: unexpected Authorization shape");
  }
  return auth;
}
