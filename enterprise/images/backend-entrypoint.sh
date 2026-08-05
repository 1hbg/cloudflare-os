#!/bin/sh
# Enterprise OS backend entrypoint — production image.
#
# Enforcement (this image cannot run in dev simulation):
#   1. ENTERPRISE_MODE must be "production" (dev mode is not available here).
#   2. The attested key source (ENTERPRISE_KEY_SOURCE=file:...|contrast-seed:...)
#      must resolve BEFORE the server starts; otherwise the process fails closed.
#
# A local container is a workload-boundary SIMULATION, never attestation: these
# checks exercise the same code paths a Contrast TEE will run, they do not prove
# anything about real hardware. See TEE-HARDWARE-TEST-PLAN.md.
set -e

if [ "${ENTERPRISE_MODE:-}" != "production" ]; then
  echo "FATAL: production image requires ENTERPRISE_MODE=production (got '${ENTERPRISE_MODE:-unset}')." >&2
  echo "FATAL: Dev simulation (ENTERPRISE_DEV_KEY) is not permitted in this image." >&2
  exit 1
fi

if [ -n "${ENTERPRISE_DEV_KEY:-}" ] || [ -n "${ENTERPRISE_DEV_KEY_FILE:-}" ]; then
  echo "FATAL: dev key sources are rejected by the production image." >&2
  exit 1
fi

# Fail closed without an attested key source: key-source.mjs exits 1 in production
# mode when no key source is configured or the configured source is unreadable.
node /app/enterprise/src/key-source.mjs verify || {
  echo "FATAL: no attested key release available; refusing to start (fail closed)." >&2
  exit 1
}

echo "enterprise-os backend: production mode, key source verified, starting workerd."
exec "$@"
