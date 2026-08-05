# Enterprise OS — self-hosted deployment layer.
#
# This directory is the deploy-ready packaging of the Cloudflare OS fork for
# confidential-computing deployments (target: Contrast on AWS EKS). The runtime is
# SELF-HOSTED WORKERD — the same open-source runtime Cloudflare's Workers run on —
# inside plain Linux OCI containers. No Cloudflare account, no managed Workers,
# Durable Objects, KV, R2, Access or AI Gateway are involved in the sensitive path.

## Runtime decision (Gate A)

**DIRECT WORKERD: PASS.**

Evidence (all reproduced locally, no Cloudflare account, no network to Cloudflare):

1. Minimal standalone-workerd spike: a worker using `env.LOADER.load(def)` and
   `env.LOADER.get(name, cb)` (the dynamic-dispatch / Worker Loader API the backend
   uses for gadget code) executes dynamically loaded workers natively in
   workerd 1.20260731.1 (`--experimental` flag only). `workerd.capnp` documents the
   `workerLoader` binding: "dynamically load Workers from code presented at runtime",
   with a shared cache.
2. The full vertical slice passes end to end against a real backend running in
   wrangler dev (miniflare = workerd): account -> workspace -> gadget -> server code
   written -> **gadget code executes** (facet DO in a dynamically loaded worker)
   -> state written to the gadget's own facet SQLite -> **state survives a process
   restart** and remains readable/writable. See
   `packages/workshop-backend/scripts/e2e-selfhost.mjs` (phases `create` / `verify`).
3. All 279 upstream backend unit tests pass in-process in workerd.
4. Scout analysis across the whole repo: every persisted byte is workerd-native DO
   KV/SQLite storage; KV/R2 (BLUEPRINTS/AVATARS/BLUEPRINT_CONTENT) are only on the
   blueprint-instantiation path and are satisfied by miniflare's local
   implementations; gatekeepers are optional (zero needed for the first gate);
   AI inference is BYOK (key-less ollama endpoint supported natively).

celld was evaluated and is **not** used: it lacks KV, its R2 binding throws, its
experimental loader cannot carry the env/tails the backend passes to gadget workers,
and its `node:` subset is a runtime blocker for the AI/PDF layer. Workerd covers the
entire surface natively with zero code changes to the app.

## What is real vs. what is still simulation

| Item | Status |
|---|---|
| Server process (workspace state, gadget exec, agent context, credentials) | REAL, runs in self-hosted workerd in our container |
| Gadget server-code execution | REAL (workerd Worker Loader + DO facets) |
| State persistence across restart | REAL (SQLite on disk, `wrangler --persist-to /state`) |
| State-at-rest encryption before leaving the container | REAL (AES-256-GCM envelope, tested incl. canary/tamper/wrong-key) |
| Key source seam | REAL seam; production fed by Contrast attested seed (contrast-seed:) |
| Attestation | SIMULATION ONLY — a local container is a workload boundary, not a TEE. `ENTERPRISE_MODE=dev` + dev key sources exist solely for local tests and are rejected by the production image/entrypoint |
| Rollback protection | UNRESOLVED without an external monotonic freshness source (see below) |
| S3 backup/restore adapter | Filesystem adapter tested; SigV4 S3 adapter implemented, NOT exercised against real S3 locally |
| Contrast manifest generation / real attestation / key release | Deferred to real hardware — see TEE-HARDWARE-TEST-PLAN.md |

## Layout

- `src/key-source.mjs` — the key-source seam (fail-closed in production).
- `src/sigv4.mjs` — minimal AWS SigV4 for the S3 adapter.
- `src/encrypted-backup.mjs` — client-side encrypted, authenticated snapshots of the
  workerd state dir; backup/restore/verify CLI.
- `tests/` — deploy-readiness tests (`node --test enterprise/tests/`).
- `images/` — rootless multi-stage Dockerfiles + entrypoints + nginx config.
- `k8s/` — restricted manifests (default-deny NetworkPolicies, no Secrets, no
  privileged/hostPath, digest-pinned image placeholders, Contrast annotations).
- `scripts/` — build-images.sh, scan-artifacts.mjs, validate-manifests.mjs.

## Run locally (no containers needed)

```sh
# backend (workerd via wrangler dev, state under .wrangler/state)
pnpm --filter @gadgets/workshop-backend exec wrangler dev --port 9000 --ip 127.0.0.1

# in another shell — vertical E2E (create then verify after a restart)
E2E_BASE_URL=http://127.0.0.1:9000 E2E_USER=alice \
  node packages/workshop-backend/scripts/e2e-selfhost.mjs create
# ... restart the backend process ...
E2E_USER=alice node packages/workshop-backend/scripts/e2e-selfhost.mjs verify

# deploy-readiness suite
node --test "enterprise/tests/*.test.mjs"
node enterprise/scripts/scan-artifacts.mjs
node enterprise/scripts/validate-manifests.mjs

# encrypted backup round-trip against the filesystem adapter
export ENTERPRISE_MODE=production ENTERPRISE_DEV_KEY=...
node enterprise/src/encrypted-backup.mjs backup --state-dir <dir> --bucket-dir <dir>
node enterprise/src/encrypted-backup.mjs restore --state-dir <dir> --bucket-dir <dir>
```

## Build the images

```sh
pnpm --filter @gadgets/workshop-frontend build          # dist for the frontend image
enterprise/scripts/build-images.sh                       # podman or docker, sequential
```

Needs >= 2GB free disk; the script refuses to run otherwise. Images:
`ghcr.io/1hbg/enterprise-os-backend` (sensitive server path) and
`ghcr.io/1hbg/enterprise-os-frontend` (stateless nginx + SPA). Digests are written
to `k8s/generated/digests.env` and manifests rendered digest-pinned.

## Deploy (placeholders to fill at deploy time)

See `k8s/` files for `$PLACEHOLDER` annotations (runtime class, ingress CIDRs, S3
endpoint/bucket/region, coordinator addresses). Backend is a single replica:
Durable Object state is single-writer. Pod-level durability = emptyDir + the
encrypted backup CronJob; the backend also restores from the bucket at boot when
configured (`restore` command wired via a post-start hook — see CronJob).

## Security model and limitations

- Everything outside the TEE is ciphertext: snapshots are AES-256-GCM envelopes
  (random per-snapshot data key wrapped by the KEK; AAD binds object key, keyId and
  epoch). S3 SSE is never relied on.
- The KEK comes from the Contrast workload-secret-seed (HKDF-derived) in production;
  never from Kubernetes Secrets. The production image fails closed without it.
- Freshness: restore refuses snapshots older than the local epoch. True rollback
  protection needs an external monotonic counter (S3 Object Lock/versioning or a
  coordinator counter); until one is wired in, a bucket attacker who can delete
  newer objects and wipe the local epoch can force an older snapshot — documented
  UNRESOLVED.
- The workload is a single-process workerd (miniflare). It is not yet hardened for
  hostile multi-tenant isolation beyond what workerd's isolate model provides, and
  it is a dev-shaped runtime (wrangler dev) — fine for the first slice, to be
  replaced by a programmatic miniflare launcher before wide production use.
- No Cloudflare dependency at runtime; the only outbound traffic is (optionally) AI
  model endpoints and the state bucket.
