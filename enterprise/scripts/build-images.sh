#!/usr/bin/env bash
# Build the Enterprise OS OCI images and emit digest-pinned references.
#
#  1. prepares the worker bundle (wrangler deploy --dry-run) into the build
#     context (gitignored),
#  2. stages the pinned workerd binary into the build context,
#  3. builds backend + frontend images (sequential, never parallel — disk),
#  4. writes enterprise/k8s/generated/digests.env and renders the requested
#     overlay via render-overlay.mjs.
#
# Usage: enterprise/scripts/build-images.sh [--builder podman|docker] [--tag T]
#        [--only backend|frontend] [--overlay contrast|local] [--vars FILE]
#
# Requires >= 2GB free disk; the script refuses to run otherwise.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

BUILDER="${BUILDER:-podman}"
TAG="${TAG:-dev-$(date +%Y%m%d)}"
ONLY="${ONLY:-all}"
OVERLAY="${OVERLAY:-contrast}"
VARS_FILE="${VARS_FILE:-}"
BACKEND_IMAGE="ghcr.io/1hbg/enterprise-os-backend:${TAG}"
FRONTEND_IMAGE="ghcr.io/1hbg/enterprise-os-frontend:${TAG}"

command -v "$BUILDER" >/dev/null || { echo "no $BUILDER found" >&2; exit 1; }
free_gb=$(df -Pk / | awk 'NR==2 {print int($4/1024/1024)}')
if [ "$free_gb" -lt 2 ]; then
  echo "FATAL: only ${free_gb}GB free; refusing to build (need >= 2GB)." >&2
  exit 1
fi

# --- 1. worker bundle (host toolchain) ---
echo "== preparing worker bundle"
node enterprise/src/runner.mjs prepare --state-dir /tmp/runner-prep --bundle-dir enterprise/.runner-bundle
rm -rf /tmp/runner-prep

# --- 2. stage workerd binary ---
echo "== staging workerd binary"
WORKERD_SRC="$(node -e '
const { existsSync, readdirSync } = require("node:fs");
const pnpm = "node_modules/.pnpm";
if (!existsSync(pnpm)) process.exit(1);
const entry = readdirSync(pnpm).find(e => e.startsWith("@cloudflare+workerd-linux-64@"));
if (!entry) process.exit(1);
process.stdout.write(pnpm + "/" + entry + "/node_modules/@cloudflare/workerd-linux-64/bin/workerd");
')"
if [ -z "$WORKERD_SRC" ] || [ ! -x "$WORKERD_SRC" ]; then
  echo "FATAL: workerd binary not found in node_modules" >&2
  exit 1
fi
mkdir -p enterprise/images/.workerd-binary
cp "$WORKERD_SRC" enterprise/images/.workerd-binary/workerd

# --- 3. builds ---
if [ "$ONLY" = "all" ] || [ "$ONLY" = "backend" ]; then
  echo "== building backend image ${BACKEND_IMAGE}"
  $BUILDER build -f enterprise/images/backend.Dockerfile -t "$BACKEND_IMAGE" .
fi
if [ "$ONLY" = "all" ] || [ "$ONLY" = "frontend" ]; then
  echo "== building frontend image ${FRONTEND_IMAGE}"
  $BUILDER build -f enterprise/images/frontend.Dockerfile -t "$FRONTEND_IMAGE" .
fi

# --- 4. digests + rendered manifests ---
mkdir -p enterprise/k8s/generated
BACKEND_DIGEST=$($BUILDER image inspect --format '{{index .RepoDigests 0}}' "$BACKEND_IMAGE" | sed 's/.*@//')
FRONTEND_DIGEST=$($BUILDER image inspect --format '{{index .RepoDigests 0}}' "$FRONTEND_IMAGE" | sed 's/.*@//')
DIGESTS_ENV=enterprise/k8s/generated/digests.env
cat > "$DIGESTS_ENV" <<EOF
BACKEND_IMAGE_DIGEST=${BACKEND_DIGEST}
FRONTEND_IMAGE_DIGEST=${FRONTEND_DIGEST}
EOF
echo "== rendering overlay: ${OVERLAY}"
RENDER_ARGS=(--overlay "$OVERLAY" --out enterprise/k8s/generated)
if [ -n "$VARS_FILE" ]; then RENDER_ARGS+=(--vars "$VARS_FILE" --vars "$DIGESTS_ENV"); fi
node enterprise/scripts/render-overlay.mjs "${RENDER_ARGS[@]}"

echo "== done."
echo "Backend:  ${BACKEND_IMAGE}@sha256:${BACKEND_DIGEST}"
echo "Frontend: ${FRONTEND_IMAGE}@sha256:${FRONTEND_DIGEST}"
echo "Digests:  ${DIGESTS_ENV}"
echo "Manifests: enterprise/k8s/generated/"
