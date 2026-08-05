# Enterprise OS — backend runtime image (standalone workerd runner).
#
# Runs the entire sensitive server path (workspace state, gadget execution via
# workerd's Worker Loader + DO facets, KV/R2 local stores) under the standalone
# workerd runner (enterprise/src/runner.mjs) with an explicit generated config.
# No wrangler dev, no Cloudflare account, no network access to Cloudflare.
#
# The worker bundle is NOT built inside the image: it is produced by the repo
# toolchain (enterprise/scripts/build-images.sh -> runner.mjs prepare, i.e.
# `wrangler deploy --dry-run --outdir`) and copied in from the build context.
# The image itself contains no toolchain and no package manager — a smaller
# supply-chain surface (the bundle is the signed artifact).
#
# Required build-context inputs (created by build-images.sh, gitignored):
#   enterprise/images/.workerd-binary/workerd   the pinned workerd binary
#   enterprise/.runner-bundle/                  the prepared worker bundle
#
# Properties (verified by enterprise/scripts/scan-artifacts.mjs):
#   - non-root (UID 65532), read-only root filesystem at runtime
#   - writable state only under /state (workerd DO SQLite + KV + R2 files)
#   - production-only: dev mode and dev key sources rejected by the entrypoint
#   - fails closed when no attested key source is present (key-source.mjs verify)
#   - no privileged mode, no hostPath, no docker socket, no nested virtualization
#
# Build (context = repo root, with docker/podman):
#   podman build -f enterprise/images/backend.Dockerfile -t ghcr.io/1hbg/enterprise-os-backend:<tag> .

FROM node:22-bookworm-slim
ENV NODE_ENV=production
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY enterprise/images/.workerd-binary/workerd /usr/local/bin/workerd
COPY enterprise/.runner-bundle/ /app/bundle/
COPY enterprise/src /app/enterprise/src
COPY enterprise/images/backend-entrypoint.sh /usr/local/bin/enterprise-entrypoint
RUN chmod 0555 /usr/local/bin/enterprise-entrypoint /usr/local/bin/workerd && chmod -R a+rX /app
RUN mkdir -p /state && chown 65532:65532 /state
USER 65532:65532
ENV ENTERPRISE_MODE=production \
    ENTERPRISE_REJECT_DEV=1 \
    PORT=9000
VOLUME ["/state"]
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/enterprise-entrypoint"]
CMD ["node", "/app/enterprise/src/runner.mjs", "start", "--state-dir", "/state", \
     "--bundle-dir", "/app/bundle", "--workerd", "/usr/local/bin/workerd", \
     "--port", "9000", "--foreground"]
