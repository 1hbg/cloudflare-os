#!/usr/bin/env node
// Kubernetes manifest validation for the Enterprise OS deployment.
//
// Parses enterprise/k8s/base/*.yaml and enterprise/k8s/overlay/<name>/*.yaml
// with a deliberately small YAML subset (mappings, sequences, scalars,
// comments, `---` docs; no anchors/aliases/block scalars — the linter rejects
// those so the parser stays honest) and asserts the deploy-readiness
// invariants.
//
// Base (enterprise/k8s/base/) — full document validation:
//   - default-deny NetworkPolicy (Ingress + Egress, podSelector {})
//   - every workload app label is covered by at least one NetworkPolicy
//   - no privileged containers, no hostPath, no hostNetwork, no docker socket
//   - non-root + read-only rootfs + no privilege escalation on every container
//   - digest-pinned (or $..._DIGEST placeholder) image references
//   - resources requests AND limits on every container
//   - no plaintext Secret objects; no static credentials in env
//   - backend service is ClusterIP only (no direct public peer port)
//   - base is platform-generic: no runtimeClassName, no
//     contrast.edgeless.systems/* annotations, no ENTERPRISE_KEY_SOURCE
//     (those come from the overlays)
//
// Overlays (enterprise/k8s/overlay/<name>/) — additive security checks on the
// kustomize-style merge patches (a patch is a fragment, so container/image/
// resource invariants from base are not re-checked here; the render script
// re-validates the merged output):
//   - no Secret kinds, no hostPath, no privileged, no docker socket
//   - no static credentials in env values
//   - contrast overlay: runtimeClassName present on the TEE workloads,
//     contrast.edgeless.systems/workload-secret-id + servicemesh annotations,
//     ENTERPRISE_KEY_SOURCE=contrast-seed:/contrast/secrets/workload-secret-seed,
//     contrast-secrets volume at /contrast, contrast-coordinator-egress
//     NetworkPolicy; no dev-key material
//   - local overlay: SIMULATION-NOT-ATTESTED markers, NO runtimeClassName,
//     NO contrast.edgeless.systems annotations,
//     ENTERPRISE_KEY_SOURCE=file:/run/secrets/dev-key
//
// Run: node enterprise/scripts/validate-manifests.mjs

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const K8S_ROOT = new URL("../k8s/", import.meta.url).pathname;
const BASE_DIR = join(K8S_ROOT, "base");
const OVERLAY_DIR = join(K8S_ROOT, "overlay");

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

// PodTemplateSpec metadata (where pod annotations live), for Deployment and CronJob.
function podTemplateMetadata(doc) {
  return doc.spec?.template?.metadata ?? doc.spec?.jobTemplate?.spec?.template?.metadata ?? {};
}

function loadDocs(dir, label) {
  const out = [];
  for (const f of readdirSync(dir).filter(f => f.endsWith(".yaml")).sort()) {
    const text = readFileSync(join(dir, f), "utf8");
    let docs;
    try {
      docs = parseYaml(text);
    } catch (err) {
      fail(`${label}/${f}`, `parse error: ${err.message}`);
      continue;
    }
    for (const doc of docs) {
      for (const v of doc.styleViolations) fail(`${label}/${f}`, `unsupported YAML style: ${v}`);
      if (doc.root?.kind) out.push({ file: `${label}/${f}`, doc: doc.root, text });
    }
  }
  return out;
}

// ---- base: full document validation ----
const baseFiles = readdirSync(BASE_DIR).filter(f => f.endsWith(".yaml")).sort();
const baseDocs = loadDocs(BASE_DIR, "base");

// 1. default-deny NetworkPolicy
const denyPolicies = baseDocs.filter(d =>
    d.doc.kind === "NetworkPolicy" && d.doc.metadata?.name === "default-deny");
check("base/10-networkpolicy.yaml", denyPolicies.length === 1, "exactly one default-deny NetworkPolicy");
if (denyPolicies.length === 1) {
  const np = denyPolicies[0].doc;
  check("base/10-networkpolicy.yaml",
      JSON.stringify(np.spec?.podSelector) === "{}", "default-deny podSelector must be {}");
  check("base/10-networkpolicy.yaml",
      Array.isArray(np.spec?.policyTypes) &&
      np.spec.policyTypes.includes("Ingress") && np.spec.policyTypes.includes("Egress"),
      "default-deny must cover Ingress and Egress");
}

// 2. every workload label covered by a NetworkPolicy
const workloadLabels = new Set();
for (const d of baseDocs.filter(d => d.doc.kind === "Deployment" || d.doc.kind === "CronJob")) {
  const labels = d.doc.metadata?.labels ?? d.doc.spec?.template?.metadata?.labels ?? {};
  const app = labels.app;
  if (app) workloadLabels.add(app);
}
const policyTargets = new Set();
for (const d of baseDocs.filter(d => d.doc.kind === "NetworkPolicy")) {
  const sel = d.doc.spec?.podSelector?.matchLabels?.app;
  if (sel) policyTargets.add(sel);
  if (d.doc.metadata?.name === "default-deny") policyTargets.add("*");
}
for (const app of workloadLabels) {
  check("base/10-networkpolicy.yaml", policyTargets.has("*") || policyTargets.has(app),
      `workload ${app} must be covered by a NetworkPolicy`);
}

// 3+4+5+6. container-level invariants (base only — patches are fragments)
for (const { file, doc } of baseDocs.filter(d => d.doc.kind === "Deployment" || d.doc.kind === "CronJob")) {
  const podSpec = doc.spec?.template?.spec ?? doc.spec?.jobTemplate?.spec?.template?.spec;
  if (!podSpec) { fail(file, "no pod spec"); continue; }

  // Base is platform-generic: confidential-computing bits belong to overlays.
  check(file, typeof podSpec.runtimeClassName !== "string",
      "base must NOT set runtimeClassName (overlay concern)");
  const annotations = podTemplateMetadata(doc).annotations ?? {};
  check(file, !Object.keys(annotations).some(a => a.startsWith("contrast.edgeless.systems/")),
      "base must NOT carry contrast.edgeless.systems annotations (overlay concern)");
  for (const { c } of containersOf({ root: doc })) {
    if ((c.env ?? []).some(e => e.name === "ENTERPRISE_KEY_SOURCE")) {
      fail(file, "base must NOT set ENTERPRISE_KEY_SOURCE (attested key source is an overlay concern)");
    }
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

// 7. no plaintext Secret objects anywhere in base or overlays
for (const d of baseDocs) {
  check(d.file, d.doc.kind !== "Secret", "plaintext Secret forbidden (keys come from attested release)");
}

// 8. backend must not be publicly reachable directly
for (const { file, doc } of baseDocs.filter(d => d.doc.kind === "Service")) {
  if (doc.metadata?.name === "backend") {
    check(file, !doc.spec?.type || doc.spec.type === "ClusterIP",
        "backend Service must be ClusterIP (no public peer port)");
  }
}

// 9. no static AWS config in env (base)
for (const { file, doc } of baseDocs) {
  const envs = doc.spec?.template?.spec?.containers ?? [];
  for (const c of envs) {
    for (const e of c.env ?? []) {
      if (["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"].includes(e.name)) {
        fail(file, `static AWS credential env ${e.name} forbidden`);
      }
    }
  }
}

// ---- overlays: additive security checks on the merge patches ----
const overlays = readdirSync(OVERLAY_DIR)
    .filter(name => statSync(join(OVERLAY_DIR, name)).isDirectory())
    .sort();
let overlayDocCount = 0;

for (const name of overlays) {
  const dir = join(OVERLAY_DIR, name);
  const docs = loadDocs(dir, `overlay/${name}`);
  const isContrast = name === "contrast";
  const isLocal = name === "local";
  overlayDocCount += docs.length;

  for (const { file, doc, text } of docs) {
    check(file, doc.kind !== "Secret", "plaintext Secret forbidden in overlays");
    const podSpec = doc.spec?.template?.spec ?? doc.spec?.jobTemplate?.spec?.template?.spec;
    if (podSpec) {
      check(file, !podSpec.hostNetwork, "hostNetwork forbidden");
      check(file, !Array.isArray(podSpec.volumes) || !podSpec.volumes.some(v => v.hostPath),
          "hostPath volumes forbidden");
      check(file, !Array.isArray(podSpec.volumes) ||
          !podSpec.volumes.some(v => v.name.includes("docker") || v.name.includes("containerd")),
          "no docker/container-socket volumes");
      for (const c of [...(podSpec.containers ?? [])]) {
        check(file, c.securityContext?.privileged !== true,
            `${file}: privileged container forbidden (${c.name})`);
        for (const e of c.env ?? []) {
          const val = String(e.value ?? "");
          if (/^(AKIA|ghp_|sk-ant-|sk-proj-)/.test(val)) {
            fail(file, `static credential in env (${e.name})`);
          }
        }
      }
    }

    if (isContrast) {
      const nameOf = doc.metadata?.name ?? "";
      // TEE workloads must gain runtimeClassName + attested key source.
      if (nameOf === "enterprise-os-backend" || nameOf === "enterprise-os-backup") {
        const rtc = podSpec?.runtimeClassName;
        check(file, typeof rtc === "string" && rtc !== "",
            `${nameOf}: contrast overlay must set runtimeClassName (versioned contrast-cc-* or $CONTRAST_RUNTIME_CLASS)`);
        if (typeof rtc === "string" && rtc !== "contrast-cc" && !/\$[A-Z_]+/.test(rtc) &&
            !/^contrast-cc(-[a-z0-9-]+)+$/.test(rtc)) {
          fail(file, `${nameOf}: runtimeClassName '${rtc}' is not a documented contrast-cc-* class`);
        }
        const annotations = podTemplateMetadata(doc).annotations ?? {};
        check(file, (annotations["contrast.edgeless.systems/workload-secret-id"] ?? "") !== "",
            `${nameOf}: contrast overlay must set workload-secret-id annotation`);
        const keySource = (podSpec?.containers ?? []).flatMap(c => c.env ?? [])
            .find(e => e.name === "ENTERPRISE_KEY_SOURCE");
        check(file, keySource?.value === "contrast-seed:/contrast/secrets/workload-secret-seed",
            `${nameOf}: ENTERPRISE_KEY_SOURCE must be contrast-seed:/contrast/secrets/workload-secret-seed`);
        check(file, (podSpec?.volumes ?? []).some(v => v.name === "contrast-secrets"),
            `${nameOf}: contrast overlay must declare contrast-secrets volume`);
        check(file, (podSpec?.containers ?? []).some(c =>
            (c.volumeMounts ?? []).some(m => m.name === "contrast-secrets" && m.mountPath === "/contrast")),
            `${nameOf}: contrast overlay must mount contrast-secrets at /contrast`);
      }
      if (nameOf === "enterprise-os-backend") {
        check(file, (podTemplateMetadata(doc).annotations?.["contrast.edgeless.systems/servicemesh-ingress"] ?? "") !== "",
            "backend contrast overlay must set servicemesh-ingress annotation");
      }
      // No dev-key material may leak into the production overlay.
      check(file, !text.includes("/run/secrets/dev-key") && !text.includes("ENTERPRISE_DEV_KEY"),
          "contrast overlay must not reference dev-key material");
      // Coordinator egress must exist somewhere in the overlay.
      if (doc.kind === "NetworkPolicy" && nameOf === "contrast-coordinator-egress") {
        const ports = (doc.spec?.egress ?? []).flatMap(r => r.ports ?? []).map(p => Number(p.port));
        check(file, ports.includes(7777) && ports.includes(8200),
            "coordinator egress must cover mesh API 7777 and transit API 8200");
      }
    }

    if (isLocal) {
      // SIMULATION-NOT-ATTESTED must be clearly labeled in comments.
      check(file, text.includes("SIMULATION-NOT-ATTESTED"),
          "local overlay files must carry the SIMULATION-NOT-ATTESTED label");
      if (podSpec) {
        check(file, typeof podSpec.runtimeClassName !== "string",
            "local overlay must NOT set runtimeClassName (no TEE in simulation)");
        check(file, !Object.keys(podSpec.metadata?.annotations ?? {})
            .some(a => a.startsWith("contrast.edgeless.systems/")),
            "local overlay must not carry contrast.edgeless.systems annotations");
        for (const c of [...(podSpec.containers ?? [])]) {
          const keySource = (c.env ?? []).find(e => e.name === "ENTERPRISE_KEY_SOURCE");
          check(file, keySource?.value === "file:/run/secrets/dev-key",
              `${c.name}: local overlay ENTERPRISE_KEY_SOURCE must be file:/run/secrets/dev-key`);
          check(file, (c.volumeMounts ?? []).some(m => m.name === "dev-key"),
              `${c.name}: local overlay must mount the dev-key volume`);
        }
      }
    }
  }

  // Cross-file structural requirements.
  const kinds = docs.map(d => d.doc.kind);
  if (isContrast) {
    check(`overlay/${name}`, kinds.includes("NetworkPolicy") &&
        docs.some(d => d.doc.metadata?.name === "contrast-coordinator-egress"),
        "contrast overlay must contain the contrast-coordinator-egress NetworkPolicy");
    check(`overlay/${name}`, docs.some(d => d.doc.metadata?.name === "enterprise-os-backend") &&
        docs.some(d => d.doc.metadata?.name === "enterprise-os-backup"),
        "contrast overlay must patch both backend and backup workloads");
  }
  if (isLocal) {
    check(`overlay/${name}`, docs.some(d => d.doc.metadata?.name === "enterprise-os-backend") &&
        docs.some(d => d.doc.metadata?.name === "enterprise-os-backup"),
        "local overlay must patch both backend and backup workloads");
  }
}

if (failures > 0) {
  console.error(`\nvalidate-manifests: ${failures} finding(s).`);
  process.exit(1);
}
console.log(`validate-manifests: PASS — ${baseFiles.length} base file(s) across ${overlays.length} overlay(s), ${baseDocs.length + overlayDocCount} doc(s).`);
