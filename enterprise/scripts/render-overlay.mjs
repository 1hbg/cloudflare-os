#!/usr/bin/env node
// Enterprise OS — overlay renderer.
//
// Merges the platform-generic base (enterprise/k8s/base/*.yaml) with one
// overlay (enterprise/k8s/overlay/<name>/*.yaml) and substitutes $PLACEHOLDERS
// from a KEY=VALUE vars file. Overlay YAML files are kustomize-style strategic
// merge patches: a document matching a base document by kind + metadata.name is
// deep-merged (scalars replace values by path, maps merge, sequences of named
// objects merge by `name`, everything else replaces); documents that match
// nothing are appended.
//
// YAML is handled by the same minimal subset parser used by
// validate-manifests.mjs (mappings, sequences, scalars, comments, `---` docs;
// no anchors/aliases/block scalars) plus a matching serializer.
//
// Render FAILS (exit 1) when the contrast overlay is selected and, after
// rendering:
//   - image digests are missing (any workload image not @sha256:-pinned)
//   - runtimeClassName is missing or still placeholder-only (bare `contrast-cc`
//     or an unresolved $… placeholder)
//   - ENTERPRISE_KEY_SOURCE is missing on the TEE workloads
// The contrast render additionally requires memory request == limit on the TEE
// workloads and the /contrast (contrast-secrets) volume + mount.
//
// The local overlay render SUCCEEDS without digests (they are only warned
// about); it generates a random dev key, emits it as a SIMULATION ConfigMap
// (`enterprise-os-dev-key`) and writes the raw key next to the rendered output.
//
// Usage:
//   node enterprise/scripts/render-overlay.mjs --overlay contrast \
//       --vars enterprise/k8s/overlay/contrast/vars.env \
//       --out enterprise/k8s/generated/contrast
//   node enterprise/scripts/render-overlay.mjs --overlay local \
//       --out enterprise/k8s/generated/local

import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { randomBytes } from "node:crypto";

const ROOT = resolve(dirname(new URL(import.meta.url).pathname), "../..");
const BASE_DIR = join(ROOT, "enterprise/k8s/base");
const OVERLAY_DIR = join(ROOT, "enterprise/k8s/overlay");

// ---------------------------------------------------------------------------
// Minimal YAML subset parser (shared style with validate-manifests.mjs)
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
        const deeper = [];
        let j = i;
        while (j < tokens.length && tokens[j].indent > indent) {
          deeper.push(tokens[j]);
          j += 1;
        }
        const itemLines = [{ indent: indent + 2, content: rest }, ...deeper];
        i = j;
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

function parseYaml(text) {
  const docs = [];
  const lines = text.split("\n");
  let current = [];
  const flush = () => {
    if (current.length === 0) return;
    docs.push(parseBlock(tokenize(current)));
    current = [];
  };
  for (const line of lines) {
    if (/^\s*---\s*$/.test(line)) flush();
    else current.push(line);
  }
  flush();
  return docs;
}

// ---------------------------------------------------------------------------
// YAML serializer (subset-compatible with the parser above)
// ---------------------------------------------------------------------------

const PLAIN_KEY = /^[A-Za-z0-9_.\-/]+$/;      // safe to emit bare
const PLAIN_SCALAR = /^[A-Za-z_][A-Za-z0-9._/-]*$/;
const RESERVED_SCALARS = new Set(["true", "false", "null", "yes", "no", "on", "off", "~"]);

function emitScalar(v) {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return String(v);
  const s = String(v);
  if (s === "") return '""';
  if (PLAIN_SCALAR.test(s) && !RESERVED_SCALARS.has(s)) return s;
  // Double-quote everything else; escape per YAML double-quote rules.
  return `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function emitKey(k) {
  return PLAIN_KEY.test(String(k)) ? String(k) : emitScalar(String(k));
}

function emitValue(v, indent, out) {
  if (v === null) {
    out.push(" ".repeat(indent) + "null");
    return;
  }
  if (Array.isArray(v)) {
    if (v.length === 0) { out.push(" ".repeat(indent) + "[]"); return; }
    for (const item of v) emitSeqItem(item, indent, out);
    return;
  }
  if (typeof v === "object") {
    if (Object.keys(v).length === 0) { out.push(" ".repeat(indent) + "{}"); return; }
    emitMap(v, indent, out);
    return;
  }
  out.push(" ".repeat(indent) + emitScalar(v));
}

function emitSeqItem(item, indent, out) {
  const prefix = " ".repeat(indent) + "-";
  if (item === null) { out.push(prefix); return; }
  if (Array.isArray(item)) {
    out.push(prefix);
    emitValue(item, indent + 2, out);
    return;
  }
  if (typeof item === "object") {
    const keys = Object.keys(item);
    if (keys.length === 0) { out.push(prefix + " {}"); return; }
    const first = keys[0];
    const rest = keys.slice(1);
    const fv = item[first];
    if (fv !== null && typeof fv === "object") {
      const empty = Array.isArray(fv) ? fv.length === 0 : Object.keys(fv).length === 0;
      if (empty) {
        out.push(`${prefix} ${emitKey(first)}: ${Array.isArray(fv) ? "[]" : "{}"}`);
      } else {
        // First value is a nested map/sequence (e.g. `- from:` / `- to:` in
        // NetworkPolicy rules): emit it as children at +4 depth (the subset
        // parser normalizes inline seq items relative to indent+2, so nested
        // seq items must sit at indent+4 to become children, not siblings),
        // then the remaining keys at +2.
        out.push(`${prefix} ${emitKey(first)}:`);
        emitValue(fv, indent + 4, out);
      }
    } else {
      out.push(`${prefix} ${emitKey(first)}: ${fv === null ? "null" : emitScalar(fv)}`);
    }
    for (const k of rest) emitMapKey(item, k, indent + 2, out);
    return;
  }
  out.push(prefix + " " + emitScalar(item));
}

function emitMapKey(obj, k, indent, out) {
  const v = obj[k];
  if (v === null) { out.push(" ".repeat(indent) + emitKey(k) + ":"); return; }
  if (Array.isArray(v)) {
    if (v.length === 0) { out.push(" ".repeat(indent) + emitKey(k) + ": []"); return; }
    out.push(" ".repeat(indent) + emitKey(k) + ":");
    emitValue(v, indent + 2, out);
    return;
  }
  if (typeof v === "object") {
    if (Object.keys(v).length === 0) { out.push(" ".repeat(indent) + emitKey(k) + ": {}"); return; }
    out.push(" ".repeat(indent) + emitKey(k) + ":");
    emitValue(v, indent + 2, out);
    return;
  }
  out.push(" ".repeat(indent) + emitKey(k) + ": " + emitScalar(v));
}

function emitMap(obj, indent, out) {
  for (const k of Object.keys(obj)) emitMapKey(obj, k, indent, out);
}

function serializeDocs(docs) {
  const out = [];
  for (const doc of docs) {
    out.push("---");
    emitMap(doc, 0, out);
  }
  return out.join("\n") + "\n";
}

// ---------------------------------------------------------------------------
// Merge (replace values by path; named sequences merge by `name`)
// ---------------------------------------------------------------------------

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function merge(base, patch) {
  if (patch === null) return base; // explicit null in patch: no-op
  if (Array.isArray(base) && Array.isArray(patch)) return mergeArrays(base, patch);
  if (isObject(base) && isObject(patch)) {
    const out = { ...base };
    for (const [k, v] of Object.entries(patch)) {
      if (v === null) { delete out[k]; continue; }
      out[k] = merge(out[k], v);
    }
    return out;
  }
  return patch;
}

function mergeArrays(base, patch) {
  const named = patch.length > 0 && patch.every(item => isObject(item) && typeof item.name === "string");
  if (!named) return patch; // unnamed sequences (policyTypes, egress rules…): replace
  const byName = new Map(base.map(item => [item.name, item]));
  for (const item of patch) {
    const existing = byName.get(item.name);
    byName.set(item.name, existing ? merge(existing, item) : item);
  }
  return [...byName.values()];
}

function docKey(doc) {
  return `${doc.kind ?? "?"}|${doc.metadata?.name ?? "?"}`;
}

// ---------------------------------------------------------------------------
// Placeholder substitution
// ---------------------------------------------------------------------------

function loadVars(path) {
  const vars = {};
  if (!path || !existsSync(path)) return vars;
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let value = trimmed.slice(eq + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    if (/^[A-Z][A-Z0-9_]*$/.test(key)) vars[key] = value;
  }
  return vars;
}

// Substitute $PLACEHOLDERS in the in-memory document tree, so the serialized
// output can be verified byte-for-byte against the intended structure.
function deepSubstitute(v, vars) {
  if (typeof v === "string") {
    return v.replace(/\$([A-Z][A-Z0-9_]*)/g, (m, key) =>
        Object.prototype.hasOwnProperty.call(vars, key) ? vars[key] : m);
  }
  if (Array.isArray(v)) return v.map(x => deepSubstitute(x, vars));
  if (v !== null && typeof v === "object") {
    const out = {};
    for (const [k, val] of Object.entries(v)) out[k] = deepSubstitute(val, vars);
    return out;
  }
  return v;
}

// ---------------------------------------------------------------------------
// Post-render checks
// ---------------------------------------------------------------------------

function workloads(docs) {
  return docs.filter(d => d.kind === "Deployment" || d.kind === "CronJob");
}
function podSpecOf(doc) {
  return doc.kind === "CronJob"
      ? doc.spec?.jobTemplate?.spec?.template?.spec
      : doc.spec?.template?.spec;
}
function containersOf(podSpec) {
  return [...(podSpec?.containers ?? [])];
}

function collectErrors(checks) {
  return checks.flatMap(([cond, msg]) => (cond ? [] : [msg]));
}

function checkContrast(docs) {
  const errors = [];
  const tees = workloads(docs).filter(d => {
    const name = d.metadata?.name ?? "";
    return name === "enterprise-os-backend" || name === "enterprise-os-backup";
  });
  if (tees.length !== 2) {
    errors.push(`expected exactly 2 TEE workloads (backend + backup), found ${tees.length}`);
    return errors;
  }
  // Every image in the deployment must be digest-pinned for a contrast render.
  for (const doc of workloads(docs)) {
    const name = doc.metadata?.name ?? "?";
    const podSpec = podSpecOf(doc);
    for (const c of containersOf(podSpec ?? {})) {
      if (typeof c.image !== "string" || !/^[^@]+@sha256:[0-9a-f]{64}$/.test(c.image)) {
        errors.push(`${name} container ${c.name}: image must be digest-pinned (@sha256:…) after render (got '${c.image ?? "<missing>"}')`);
      }
    }
  }
  for (const doc of tees) {
    const name = doc.metadata.name;
    const podSpec = podSpecOf(doc);
    if (!podSpec) { errors.push(`${name}: no pod spec`); continue; }

    // runtimeClassName must be present and versioned (not the bare placeholder).
    const rtc = podSpec.runtimeClassName;
    if (typeof rtc !== "string" || rtc === "") {
      errors.push(`${name}: runtimeClassName missing (contrast overlay requires it)`);
    } else if (rtc === "contrast-cc") {
      errors.push(`${name}: runtimeClassName is the bare placeholder 'contrast-cc' — use a versioned contrast-cc-* class (see NOTES.md §1)`);
    } else if (rtc.includes("$")) {
      errors.push(`${name}: runtimeClassName still contains an unresolved $ placeholder ('${rtc}') — set CONTRAST_RUNTIME_CLASS in the vars file`);
    } else if (!/^contrast-cc(-[a-z0-9-]+)+$/.test(rtc)) {
      errors.push(`${name}: runtimeClassName '${rtc}' does not look like a documented contrast-cc-* class (see NOTES.md §1)`);
    }

    // contrast-secrets volume + /contrast mount (Initializer-populated).
    const volumes = podSpec.volumes ?? [];
    if (!volumes.some(v => v.name === "contrast-secrets")) {
      errors.push(`${name}: missing contrast-secrets volume (populated by the Contrast Initializer)`);
    }

    for (const c of containersOf(podSpec)) {
      const where = `${name} container ${c.name}`;
      // attested key source.
      const keySource = (c.env ?? []).find(e => e.name === "ENTERPRISE_KEY_SOURCE");
      if (!keySource || typeof keySource.value !== "string" || !keySource.value.startsWith("contrast-seed:")) {
        errors.push(`${where}: ENTERPRISE_KEY_SOURCE missing — must be contrast-seed:/contrast/secrets/workload-secret-seed`);
      }
      if (!(c.volumeMounts ?? []).some(m => m.name === "contrast-secrets" && m.mountPath === "/contrast")) {
        errors.push(`${where}: missing contrast-secrets volumeMount at /contrast`);
      }
      // CVM sizing: memory request == limit.
      if (c.resources?.requests?.memory !== c.resources?.limits?.memory) {
        errors.push(`${where}: memory request must equal memory limit (CVM sizing, NOTES.md §1)`);
      }
    }
  }
  return errors;
}

function checkLocal(docs) {
  const errors = [];
  for (const doc of workloads(docs)) {
    const name = doc.metadata?.name ?? "?";
    const podSpec = podSpecOf(doc);
    if (!podSpec) continue;
    if (typeof podSpec.runtimeClassName === "string") {
      errors.push(`${name}: local overlay must NOT set runtimeClassName (no TEE in simulation)`);
    }
    const annotations = podSpec.metadata?.annotations ?? {};
    if (Object.keys(annotations).some(a => a.startsWith("contrast.edgeless.systems/"))) {
      errors.push(`${name}: local overlay must not carry contrast.edgeless.systems annotations`);
    }
    // The local overlay patches only the backend and the backup CronJob (the
    // state-carrying workloads); the stateless frontend is untouched.
    const patched = name === "enterprise-os-backend" || name === "enterprise-os-backup";
    for (const c of containersOf(podSpec)) {
      const keySource = (c.env ?? []).find(e => e.name === "ENTERPRISE_KEY_SOURCE");
      if (patched && (!keySource || keySource.value !== "file:/run/secrets/dev-key")) {
        errors.push(`${name} container ${c.name}: ENTERPRISE_KEY_SOURCE must be file:/run/secrets/dev-key in the local overlay`);
      }
      if (patched && !(c.volumeMounts ?? []).some(m => m.name === "dev-key")) {
        errors.push(`${name} container ${c.name}: missing dev-key volumeMount`);
      }
      if (typeof c.image === "string" && !/^[^@]+@sha256:[0-9a-f]{64}$/.test(c.image) && !/\$[A-Z_]+_DIGEST/.test(c.image)) {
        // warn-level only: digests are not required for the local overlay
        console.error(`  note: ${name} container ${c.name}: image not digest-pinned (OK for local simulation)`);
      }
    }
  }
  const secrets = docs.filter(d => d.kind === "Secret");
  if (secrets.length > 0) errors.push("plaintext Secret objects are never allowed in rendered output");
  return errors;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--overlay") args.overlay = argv[++i];
    else if (a === "--vars") args.vars = argv[++i];
    else if (a === "--out") args.out = argv[++i];
    else if (a === "--help" || a === "-h") args.help = true;
  }
  return args;
}

function usage() {
  return `Usage: render-overlay.mjs --overlay <contrast|local> [--vars <vars.env>] [--out <dir>]

  --overlay  overlay directory under enterprise/k8s/overlay/ (contrast | local)
  --vars     KEY=VALUE vars file for \$PLACEHOLDERS (default: overlay/vars.env if present)
  --out      output directory (default: enterprise/k8s/generated/<overlay>)`;
}

const args = parseArgs(process.argv.slice(2));
if (args.help || !args.overlay) {
  console.log(usage());
  process.exit(args.help ? 0 : 1);
}

const overlayName = args.overlay;
const overlayPath = join(OVERLAY_DIR, overlayName);
const outDir = args.out ? resolve(ROOT, args.out) : join(ROOT, `enterprise/k8s/generated/${overlayName}`);
const varsPath = args.vars
    ? resolve(ROOT, args.vars)
    : join(overlayPath, "vars.env");

if (!existsSync(overlayPath)) {
  console.error(`render-overlay: no such overlay: ${overlayPath}`);
  process.exit(1);
}
if (args.vars && !existsSync(varsPath)) {
  console.error(`render-overlay: vars file not found: ${varsPath}`);
  process.exit(1);
}

const vars = loadVars(varsPath);
if (args.vars) console.log(`render-overlay: vars file ${varsPath} (${Object.keys(vars).length} var(s))`);

// 1. parse base + overlay
const baseFiles = readdirSorted(BASE_DIR);
const baseDocs = [];
for (const f of baseFiles) {
  for (const doc of parseYaml(readFileSync(join(BASE_DIR, f), "utf8"))) {
    if (!doc.kind) continue; // comment-only docs carry no kind
    baseDocs.push(doc);
  }
}
const overlayFiles = readdirSorted(overlayPath).filter(f => f.endsWith(".yaml"));
if (overlayFiles.length === 0) {
  console.error(`render-overlay: no overlay YAML files in ${overlayPath}`);
  process.exit(1);
}
const merged = baseDocs.map(doc => ({ ...doc }));
const byKey = new Map(merged.map(doc => [docKey(doc), doc]));
for (const f of overlayFiles) {
  for (const patch of parseYaml(readFileSync(join(overlayPath, f), "utf8"))) {
    if (!patch.kind) continue; // comment-only docs carry no kind
    const key = docKey(patch);
    const target = byKey.get(key);
    if (target) {
      const mergedDoc = merge(target, patch);
      Object.assign(target, mergedDoc);
    } else {
      byKey.set(key, patch);
      merged.push(patch);
    }
  }
}

// 2. substitute $PLACEHOLDERS in memory, then serialize and re-parse
const preText = serializeDocs(merged);
const renderedInMemory = deepSubstitute(merged, vars);
let text = serializeDocs(renderedInMemory);
const leftOver = [...new Set([...text.matchAll(/\$([A-Z][A-Z0-9_]*)/g)].map(m => m[1]))];

// 3. re-parse the rendered text and verify round-trip fidelity: the serializer
// must reproduce the intended structure exactly (catches dropped keys such as
// NetworkPolicy `from:`/`to:` selectors).
let renderedDocs;
try {
  renderedDocs = parseYaml(text);
} catch (err) {
  console.error(`render-overlay: rendered output failed to re-parse: ${err.message}`);
  process.exit(1);
}
if (JSON.stringify(renderedDocs) !== JSON.stringify(renderedInMemory)) {
  console.error("render-overlay: round-trip fidelity check FAILED — serializer lost or altered content");
  process.exit(1);
}

// 4. local overlay: synthesize the SIMULATION dev-key ConfigMap
let devKey = null;
if (overlayName === "local") {
  devKey = randomBytes(32).toString("base64");
  renderedDocs.push({
    apiVersion: "v1",
    kind: "ConfigMap",
    metadata: {
      name: "enterprise-os-dev-key",
      namespace: "enterprise-os",
      annotations: { "enterprise-os.edgeless.systems/simulation": "not-attested" },
    },
    data: { "dev-key": devKey },
  });
  text = serializeDocs(renderedDocs);
}

// 5. overlay-specific checks
const errors = overlayName === "contrast"
    ? checkContrast(renderedDocs)
    : overlayName === "local"
        ? checkLocal(renderedDocs)
        : [`unknown overlay '${overlayName}' (expected contrast or local)`];

// 6. write output
mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, "rendered.yaml"), text);
let keyPath = null;
if (devKey) {
  keyPath = join(outDir, "dev-key");
  writeFileSync(keyPath, `${devKey}\n`);
}

if (errors.length > 0) {
  console.error(`render-overlay: FAIL — ${overlayName} overlay`);
  for (const e of errors) console.error(`  - ${e}`);
  console.error(`(rendered output written to ${outDir}/rendered.yaml for inspection)`);
  process.exit(1);
}

console.log(`render-overlay: PASS — ${overlayName} overlay`);
console.log(`  base files:      ${baseFiles.length}`);
console.log(`  overlay files:   ${overlayFiles.length}`);
console.log(`  rendered docs:   ${renderedDocs.length}`);
if (leftOver.length > 0) {
  console.log(`  leftover placeholders (resolve at deploy time): ${leftOver.join(", ")}`);
}
if (devKey) {
  console.log(`  dev key:         ${keyPath} (SIMULATION-NOT-ATTESTED, not committed)`);
}
console.log(`  output:          ${join(outDir, "rendered.yaml")}`);
console.log(`  vars resolved:   ${Object.keys(vars).filter(k => preText.includes("$" + k)).length}/${Object.keys(vars).length}`);

function readdirSorted(dir) {
  return readdirSync(dir).filter(f => f.endsWith(".yaml")).sort();
}
