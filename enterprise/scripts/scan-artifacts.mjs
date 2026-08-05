#!/usr/bin/env node
// Production-artifact scan for the Enterprise OS deployment.
//
// Verifies the deploy-ready artifacts contain:
//   - no credentials (Cloudflare, AWS, GitHub, AI provider) outside test fixtures
//   - no dev mocks / dev key paths in production entrypoints, images, or manifests
//   - no plaintext Kubernetes Secrets with key material
//   - production-only entrypoint semantics in the backend image
//
// Run: node enterprise/scripts/scan-artifacts.mjs

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const ROOT = new URL("../..", import.meta.url).pathname;
const ENTERPRISE = join(ROOT, "enterprise");

// Directories that never contribute to a shipped artifact.
const SKIP_DIRS = new Set(["node_modules", ".git", ".wrangler", "dist", "target", ".pnpm", "generated"]);
const SKIP_FILES = new Set([
  "pnpm-lock.yaml",
  "Cargo.lock",
  "package-lock.json",
]);

// Files where dev fixtures / documented test vectors are allowed.
const DEV_FIXTURE_PATHS = [
  join(ENTERPRISE, "tests"),
  join(ENTERPRISE, "src", "key-source.mjs"), // contains the dev-mode branch (gated)
];

const CREDENTIAL_PATTERNS = [
  [/CLOUDFLARE_API_TOKEN\s*=\s*[A-Za-z0-9_-]{20,}/g, "Cloudflare API token"],
  [/CF_API_TOKEN\s*=\s*[A-Za-z0-9_-]{20,}/g, "Cloudflare API token (short)"],
  [/AWS_ACCESS_KEY_ID\s*=\s*(?!\$)[A-Z0-9]{16,}/g, "AWS access key id"],
  [/AWS_SECRET_ACCESS_KEY\s*=\s*(?!\$)[A-Za-z0-9/+=]{20,}/g, "AWS secret access key"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "AWS access key id (AKIA...)"],
  [/\bghp_[A-Za-z0-9]{36}\b/g, "GitHub PAT"],
  [/\bgithub_pat_[A-Za-z0-9_]{30,}\b/g, "GitHub fine-grained PAT"],
  [/\bgho_[A-Za-z0-9]{36}\b/g, "GitHub OAuth token"],
  [/-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g, "private key"],
  [/\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, "Anthropic API key"],
  [/\bsk-proj-[A-Za-z0-9_-]{20,}\b/g, "OpenAI API key"],
];

// Documented AWS SigV4 test vector (sigv4.mjs self-check) — not a real credential.
const ALLOWED_VALUES = new Set(["AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"]);

// Production artifacts that must never contain dev-mode material. The base
// manifests and the contrast overlay are production-path; the local overlay is
// an explicit SIMULATION-NOT-ATTESTED overlay and is intentionally excluded.
const PROD_FILES = [
  "enterprise/images/backend.Dockerfile",
  "enterprise/images/frontend.Dockerfile",
  "enterprise/images/backend-entrypoint.sh",
  "enterprise/k8s/base/20-backend.yaml",
  "enterprise/k8s/base/21-backup-cronjob.yaml",
  "enterprise/k8s/base/30-frontend.yaml",
  "enterprise/k8s/base/10-networkpolicy.yaml",
  "enterprise/k8s/overlay/contrast/20-backend.yaml",
  "enterprise/k8s/overlay/contrast/21-backup-cronjob.yaml",
  "enterprise/k8s/overlay/contrast/40-coordinator-egress.yaml",
];
const DEV_MARKERS = [
  [/ENTERPRISE_DEV_KEY\s*=/, "dev key env in production artifact"],
  [/\bENTERPRISE_MODE[=:]\s*dev\b/, "dev mode in production artifact"],
  [/\bFakeAttestation\b/, "fake attestation reference"],
  [/\bDevKeySource\b/, "dev key source reference"],
  [/--experimental-remote/, "remote bindings flag"],
];

let failures = 0;

function fail(path, message) {
  failures += 1;
  console.error(`FAIL ${path}: ${message}`);
}

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue;
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (!SKIP_FILES.has(entry)) out.push(full);
  }
  return out;
}

function isDevFixture(path) {
  return DEV_FIXTURE_PATHS.some(fx => path.startsWith(fx));
}

// ---- credential scan over all tracked artifact sources ----
const files = walk(ENTERPRISE).filter(p => p.endsWith(".mjs") || p.endsWith(".sh")
    || p.endsWith(".yaml") || p.endsWith(".conf") || p.endsWith(".md"));
for (const f of [...files, join(ENTERPRISE, "images", "backend.Dockerfile"),
  join(ENTERPRISE, "images", "frontend.Dockerfile")]) {
  const rel = relative(ROOT, f);
  if (SKIP_FILES.has(rel)) continue;
  const text = readFileSync(f, "utf8");
  for (const [re, label] of CREDENTIAL_PATTERNS) {
    for (const m of text.matchAll(re)) {
      if (ALLOWED_VALUES.has(m[0].split("=").pop()?.trim() ?? m[0])) continue;
      fail(rel, `credential pattern (${label})`);
    }
  }
}

// ---- dev markers in production artifacts ----
for (const rel of PROD_FILES) {
  const f = join(ROOT, rel);
  const text = readFileSync(f, "utf8");
  for (const [re, label] of DEV_MARKERS) {
    if (re.test(text)) fail(rel, `dev marker (${label})`);
  }
}

// ---- backend image semantics ----
const dockerfile = readFileSync(join(ENTERPRISE, "images", "backend.Dockerfile"), "utf8");
if (!/^USER\s+(?!root\b)\S+/m.test(dockerfile)) fail("backend.Dockerfile", "must run as non-root (USER)");
if (!dockerfile.includes("ENTERPRISE_REJECT_DEV=1")) {
  fail("backend.Dockerfile", "must set ENTERPRISE_REJECT_DEV=1 (no dev downgrade)");
}
if (!dockerfile.includes("ENTERPRISE_MODE=production")) {
  fail("backend.Dockerfile", "must default ENTERPRISE_MODE=production");
}
const entrypoint = readFileSync(join(ENTERPRISE, "images", "backend-entrypoint.sh"), "utf8");
if (!/ENTERPRISE_MODE.*!= "production"/.test(entrypoint)) {
  fail("backend-entrypoint.sh", "must require production mode");
}
if (!entrypoint.includes("key-source.mjs verify")) {
  fail("backend-entrypoint.sh", "must fail closed on missing key source");
}

// ---- no plaintext Secret objects in k8s (base + overlays) ----
const k8sYaml = [];
const k8sDirs = [join(ENTERPRISE, "k8s", "base"), join(ENTERPRISE, "k8s", "overlay")];
for (const dir of k8sDirs) walk(dir, k8sYaml);
for (const f of k8sYaml.filter(p => p.endsWith(".yaml"))) {
  const rel = relative(ROOT, f);
  const text = readFileSync(f, "utf8");
  if (/^kind:\s*Secret\s*$/m.test(text)) {
    fail(rel, "plaintext Secret object present (keys must come from attested key release)");
  }
}

// ---- no fake attestation claims anywhere in docs/manifests ----
for (const f of files.filter(p => p.endsWith(".md") || p.endsWith(".yaml"))) {
  const text = readFileSync(f, "utf8");
  if (/attest(ed|ation).*(verified|genuine)|genuine TEE/.test(text) &&
      /local container|simulation|placeholder/.test(text) === false) {
    // Only flag unsupported claims: "verified"/"genuine" assertions without an
    // explicit simulation/placeholder disclaimer.
    if (/verified|genuine/.test(text) && !/not verified|not genuine|unverified/.test(text)) {
      fail(relative(ROOT, f), "claims real attestation without disclaimer");
    }
  }
}

if (failures > 0) {
  console.error(`\nscan-artifacts: ${failures} finding(s) — fix before release.`);
  process.exit(1);
}
console.log("scan-artifacts: PASS — no credentials, no dev mocks in production artifacts.");
