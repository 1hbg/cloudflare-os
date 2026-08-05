#!/usr/bin/env bash
# Build the Enterprise OS OCI images (multi-stage, non-root) and emit digest-pinned
# references for the Kubernetes manifests.
#
# Requires a container builder (podman or docker). The images are intentionally
# built sequentially (never in parallel) so disk stays bounded.
#
# Usage: enterprise/scripts/build-images.sh [--tag <tag>] [--backend-only|--frontend-only]
#   --tag      image tag (default: dev-<date>)
#   --builder  podman (default) or docker
#
# Outputs:
#   enterprise/k8s/generated/digests.env   BACKEND_IMAGE_DIGEST / FRONTEND_IMAGE_DIGEST
#   enterprise/k8s/generated/*.yaml        manifests with digests and $PLACEHOLDERS resolved
#
# Note: with less than ~4GB free disk, do NOT run this (see README "disk budget").

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

TAG="${TAG:-dev-$(date +%Y%m%d)}"
BUILDER="${BUILDER:-podman}"
BACKEND_IMAGE="ghcr.io/1hbg/enterprise-os-backend:${TAG}"
FRONTEND_IMAGE="ghcr.io/1hbg/enterprise-os-frontend:${TAG}"
ONLY="${1:-all}"

command -v "$BUILDER" >/dev/null || { echo "no $BUILDER found" >&2; exit 1; }

free_gb=$(df -Pk / | awk 'NR==2 {print int($4/1024/1024)}')
if [ "$free_gb" -lt 2 ]; then
  echo "FATAL: only ${free_gb}GB free; refusing to build (need >= 2GB)." >&2
  exit 1
fi

# The backend image needs the frontend dist for nothing (frontend is its own image),
# but the backend build itself requires the workspace deps + generated files.
if [ "$ONLY" = "all" ] || [ "$ONLY" = "backend" ]; then
  echo "== building backend image ${BACKEND_IMAGE}"
  $BUILDER build -f enterprise/images/backend.Dockerfile -t "$BACKEND_IMAGE" .
fi
if [ "$ONLY" = "all" ] || [ "$ONLY" = "frontend" ]; then
  echo "== building frontend image ${FRONTEND_IMAGE}"
  $BUILDER build -f enterprise/images/frontend.Dockerfile -t "$FRONTEND_IMAGE" .
fi

mkdir -p enterprise/k8s/generated
BACKEND_DIGEST=$($BUILDER image inspect --format '{{index .RepoDigests 0}}' "$BACKEND_IMAGE" | sed 's/.*@//')
FRONTEND_DIGEST=$($BUILDER image inspect --format '{{index .RepoDigests 0}}' "$FRONTEND_IMAGE" | sed 's/.*@//')
cat > enterprise/k8s/generated/digests.env <<EOF
BACKEND_IMAGE_DIGEST=${BACKEND_DIGEST}
FRONTEND_IMAGE_DIGEST=${FRONTEND_DIGEST}
EOF

echo "== rendering manifests with digests"
for f in enterprise/k8s/20-backend.yaml enterprise/k8s/21-backup-cronjob.yaml; do
  sed "s|\\\$BACKEND_IMAGE_DIGEST|${BACKEND_DIGEST}|g" "$f" \
    > "enterprise/k8s/generated/$(basename "$f")"
done
sed "s|\\\$FRONTEND_IMAGE_DIGEST|${FRONTEND_DIGEST}|g" enterprise/k8s/30-frontend.yaml \
  > enterprise/k8s/generated/30-frontend.yaml

echo "== done. Digest-pinned references:"
cat enterprise/k8s/generated/digests.env
echo "Remaining \\\$PLACEHOLDERS (ingress CIDRs, S3 endpoint, coordinator) are resolved at deploy time;"
echo "see enterprise/README.md and TEE-HARDWARE-TEST-PLAN.md."
