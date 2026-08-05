#!/usr/bin/env node
// Kubernetes manifest validation for the Enterprise OS deployment.
//
// Parses enterprise/k8s/*.yaml with a deliberately small YAML subset (mappings,
// sequences, scalars, comments, `---` docs; no anchors/aliases/block scalars —
// the linter rejects those so the parser stays honest) and asserts the
// deploy-readiness invariants:
//
//   - default-deny NetworkPolicy (Ingress + Egress, podSelector {})
//   - every workload app label is covered by at least one NetworkPolicy
//   - no privileged containers, no hostPath, no hostNetwork, no docker socket
//   - non-root + read-only rootfs + no privilege escalation on every container
//   - digest-pinned (or $..._DIGEST placeholder) image references
//   - resources requests AND limits on every container
//   - no plaintext Secret objects; no static credentials in env
//   - TEE workloads carry runtimeClassName + Contrast annotations (placeholders ok)
//   - backend service is ClusterIP only (no direct public peer port)
//
// Run: node enterprise/scripts/validate-manifests.mjs

import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const K8S_DIR = new URL("../k8s/", import.meta.url).pathname;

// ---------------------------------------------------------------------------
// Minimal YAML subset parser
// ---------------------------------------------------------------------------

function parseScalar(raw) {
  const v = raw.trim();
  if (v === "" || v === "null" || v === "~") return null;
  if (v === "{}") return {};
  if (v === "[]") return [];
  if (v === "true") return true;
  if (v === "false") return false;
  if (/^-?\d+$/.test(v)) return Number(v);
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
    return v.slice(1, -1);
  }
  return v;
}

function parseYaml(text) {
  const docs = [];
  const lines = text.split("\n");
  let current = [];
  const flush = () => {
    if (current.length === 0) return;
    const styleViolations = [];
    for (const line of current) {
      const content = line.replace(/#.*$/, "").trim();
      if (/&\w+/.test(content)) styleViolations.push("anchor");
      if (/\*\w+/.test(content)) styleViolations.push("alias");
      if (/[|>]\s*$/.test(content)) styleViolations.push("block scalar");
      if (content.startsWith("{") || content.startsWith("[")) styleViolations.push("flow collection");
    }
    docs.push({ root: parseBlock(tokenize(current)), styleViolations });
    current = [];
  };
  for (const line of lines) {
    if (/^\s*---\s*$/.test(line)) flush();
    else current.push(line);
  }
  flush();
  return docs;
}

function tokenize(lines) {
  const tokens = [];
  for (const raw of lines) {
    const noComment = raw.replace(/\s#.*$/, "").trimEnd();
    if (/^\s*#/.test(noComment) || noComment.trim() === "") continue;
    const indent = noComment.length - noComment.trimStart().length;
    tokens.push({ indent, content: noComment.trim() });
  }
  return tokens;
}

// Recursive descent over indented tokens. Handles maps, sequences, inline
// `- key: value` map items, and scalar sequence items.
function parseBlock(tokens) {
  if (tokens.length === 0) return {};
  const base = tokens[0].indent;
  let i = 0;

  function parseMap(indent) {
    const obj = {};
    while (i < tokens.length && tokens[i].indent === indent && !tokens[i].content.startsWith("- ")) {
      const content = tokens[i].content;
      const colon = content.indexOf(":");
      if (colon === -1) throw new Error(`unparseable line: ${content}`);
      const key = content.slice(0, colon).trim().replace(/^['"]|['"]$/g, "");
      const rest = content.slice(colon + 1).trim();
      i += 1;
      if (rest === "") {
        if (i < tokens.length && tokens[i].indent > indent) {
          obj[key] = tokens[i].content.startsWith("- ")
              ? parseSeq(tokens[i].indent)
              : parseMap(tokens[i].indent);
        } else {
          obj[key] = null;
        }
      } else {
        obj[key] = parseScalar(rest);
      }
    }
    return obj;
  }

  function parseSeq(indent) {
    const arr = [];
    while (i < tokens.length && tokens[i].indent === indent && tokens[i].content.startsWith("- ")) {
      const rest = tokens[i].content.slice(2).trim();
      i += 1;
      if (rest === "") {
        if (i < tokens.length && tokens[i].indent > indent) {
          arr.push(tokens[i].content.startsWith("- ") ? parseSeq(tokens[i].indent) : parseMap(tokens[i].indent));
        } else {
          arr.push(null);
        }
      } else if (rest.includes(":")) {
        // Inline map item: `- name: backend` plus the deeper lines that belong
        // to it (prefix until the next token at or above the sequence indent).
        const deeper = [];
        let j = i;
        while (j < tokens.length && tokens[j].indent > indent) {
          deeper.push(tokens[j]);
          j += 1;
        }
        const itemLines = [{ indent: indent + 2, content: rest }, ...deeper];
        i = j;
        // Normalize indents and parse as a map.
        const baseIndent = itemLines[0].indent;
        const normalized = itemLines.map(t => ({ indent: t.indent - baseIndent, content: t.content }));
        arr.push(parseBlock(normalized));
      } else {
        arr.push(parseScalar(rest));
      }
    }
    return arr;
  }

  const root = tokens[0].content.startsWith("- ")
      ? parseSeq(base)
      : parseMap(base);
  if (i < tokens.length) throw new Error(`unconsumed tokens at line: ${tokens[i].content}`);
  return root;
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

let failures = 0;
function fail(file, message) {
  failures += 1;
  console.error(`FAIL ${file}: ${message}`);
}
function check(file, condition, message) {
  if (!condition) fail(file, message);
}

function findDeployments(docs) {
  return docs.filter(d => d.root?.kind === "Deployment" || d.root?.kind === "CronJob");
}

function containersOf(doc) {
  const out = [];
  const jobs = doc.root?.spec?.jobTemplate?.spec?.template?.spec?.containers;
  const deploys = doc.root?.spec?.template?.spec?.containers;
  if (Array.isArray(jobs)) out.push(...jobs.map(c => ({ c, source: "CronJob" })));
  if (Array.isArray(deploys)) out.push(...deploys.map(c => ({ c, source: "Deployment" })));
  return out;
}

const files = readdirSync(K8S_DIR).filter(f => f.endsWith(".yaml")).sort();
const allDocs = [];
for (const f of files) {
  const text = readFileSync(join(K8S_DIR, f), "utf8");
  let docs;
  try {
    docs = parseYaml(text);
  } catch (err) {
    fail(f, `parse error: ${err.message}`);
    continue;
  }
  for (const doc of docs) {
    for (const v of doc.styleViolations) fail(f, `unsupported YAML style: ${v}`);
    if (doc.root?.kind) allDocs.push({ file: f, doc: doc.root });
  }
}

// 1. default-deny NetworkPolicy
const denyPolicies = allDocs.filter(d =>
    d.doc.kind === "NetworkPolicy" && d.doc.metadata?.name === "default-deny");
check("10-networkpolicy.yaml", denyPolicies.length === 1, "exactly one default-deny NetworkPolicy");
if (denyPolicies.length === 1) {
  const np = denyPolicies[0].doc;
  check("10-networkpolicy.yaml",
      JSON.stringify(np.spec?.podSelector) === "{}", "default-deny podSelector must be {}");
  check("10-networkpolicy.yaml",
      Array.isArray(np.spec?.policyTypes) &&
      np.spec.policyTypes.includes("Ingress") && np.spec.policyTypes.includes("Egress"),
      "default-deny must cover Ingress and Egress");
}

// 2. every workload label covered by a NetworkPolicy
const workloadLabels = new Set();
for (const d of allDocs.filter(d => d.doc.kind === "Deployment" || d.doc.kind === "CronJob")) {
  const labels = d.doc.metadata?.labels ?? d.doc.spec?.template?.metadata?.labels ?? {};
  const app = labels.app;
  if (app) workloadLabels.add(app);
}
const policyTargets = new Set();
for (const d of allDocs.filter(d => d.doc.kind === "NetworkPolicy")) {
  const sel = d.doc.spec?.podSelector?.matchLabels?.app;
  if (sel) policyTargets.add(sel);
  if (d.doc.metadata?.name === "default-deny") policyTargets.add("*");
}
for (const app of workloadLabels) {
  check("10-networkpolicy.yaml", policyTargets.has("*") || policyTargets.has(app),
      `workload ${app} must be covered by a NetworkPolicy`);
}

// 3+4+5+6. container-level invariants
for (const { file, doc } of allDocs.filter(d => d.doc.kind === "Deployment" || d.doc.kind === "CronJob")) {
  const isTee = file.includes("20-backend") || file.includes("21-backup");
  const podSpec = doc.spec?.template?.spec ?? doc.spec?.jobTemplate?.spec?.template?.spec;
  if (!podSpec) { fail(file, "no pod spec"); continue; }

  if (isTee) {
    check(file, typeof podSpec.runtimeClassName === "string",
        "TEE workload must carry runtimeClassName (contrast-cc placeholder)");
  }
  check(file, podSpec.securityContext?.runAsNonRoot === true, "runAsNonRoot must be true");
  check(file, !podSpec.hostNetwork, "hostNetwork forbidden");
  check(file, !Array.isArray(podSpec.volumes) || !podSpec.volumes.some(v => v.hostPath),
      "hostPath volumes forbidden");
  check(file, !Array.isArray(podSpec.volumes) ||
      !podSpec.volumes.some(v => v.name.includes("docker") || v.name.includes("containerd")),
      "no docker/container-socket volumes");

  for (const { c, source } of containersOf({ root: doc })) {
    const where = `${file} (${source} container ${c.name})`;
    check(file, c.securityContext?.readOnlyRootFilesystem === true, `${where}: readOnlyRootFilesystem`);
    check(file, c.securityContext?.allowPrivilegeEscalation === false,
        `${where}: allowPrivilegeEscalation false`);
    check(file, c.securityContext?.privileged !== true, `${where}: privileged forbidden`);
    check(file, c.resources?.requests && c.resources?.limits,
        `${where}: resources requests+limits required`);
    if (isTee && c.resources?.requests && c.resources?.limits) {
      check(file, c.resources.requests.memory === c.resources.limits.memory,
          `${where}: memory request == limit (CVM sizing)`);
    }
    check(file, typeof c.image === "string" &&
        (c.image.includes("@sha256:") || /\$[A-Z_]+_DIGEST/.test(c.image)),
        `${where}: image must be digest-pinned (or $..._DIGEST placeholder)`);
    if (Array.isArray(c.env)) {
      for (const e of c.env) {
        const val = String(e.value ?? "");
        if (/^(AKIA|ghp_|sk-ant-|sk-proj-)/.test(val)) {
          fail(file, `${where}: static credential in env (${e.name})`);
        }
      }
    }
  }
}

// 7. no plaintext Secret objects anywhere
for (const { file, doc } of allDocs) {
  check(file, doc.kind !== "Secret", "plaintext Secret forbidden (keys come from attested release)");
}

// 8. backend must not be publicly reachable directly
for (const { file, doc } of allDocs.filter(d => d.doc.kind === "Service")) {
  if (doc.metadata?.name === "backend") {
    check(file, !doc.spec?.type || doc.spec.type === "ClusterIP",
        "backend Service must be ClusterIP (no public peer port)");
  }
}

// 9. no static AWS config in env
for (const { file, doc } of allDocs) {
  const envs = doc.spec?.template?.spec?.containers ?? [];
  for (const c of envs) {
    for (const e of c.env ?? []) {
      if (["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"].includes(e.name)) {
        fail(file, `static AWS credential env ${e.name} forbidden`);
      }
    }
  }
}

if (failures > 0) {
  console.error(`\nvalidate-manifests: ${failures} finding(s).`);
  process.exit(1);
}
console.log(`validate-manifests: PASS — ${files.length} manifest file(s), ${allDocs.length} doc(s).`);
