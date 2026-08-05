# Enterprise OS — backend runtime image.
#
# Runs the entire sensitive server path (workshop-backend: user DOs, overseer DOs,
# gadget execution via workerd's Worker Loader, facets, KV/R2 local stores) inside
# self-hosted workerd (wrangler dev / miniflare). No Cloudflare account, no network
# access to Cloudflare, no managed services.
#
# Properties (verified by enterprise/scripts/scan-artifacts.mjs):
#   - multi-stage, non-root (UID 65532), read-only root filesystem at runtime
#   - writable state only under /state (wrangler --persist-to /state) and /tmp
#   - production-only: dev mode and dev key sources are rejected by the entrypoint
#   - fails closed when no attested key source is present (key-source.mjs verify)
#   - no privileged mode, no hostPath, no docker socket, no nested virtualization
#
# Build (context = repo root):
#   docker build -f enterprise/images/backend.Dockerfile -t ghcr.io/1hbg/enterprise-os-backend:<tag> .

FROM node:22-bookworm-slim AS build
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.json ./
COPY packages/workshop-shared/package.json packages/workshop-shared/
COPY packages/typed-storage/package.json packages/typed-storage/
COPY packages/backend-utils/package.json packages/backend-utils/
COPY packages/error-reporting/package.json packages/error-reporting/
COPY packages/workshop-backend/package.json packages/workshop-backend/
RUN pnpm install --frozen-lockfile --ignore-scripts=false
COPY packages ./packages
# Build only what the backend needs (order matters: shared -> typed-storage -> backend).
RUN cd packages/workshop-shared && pnpm build && \
    cd ../typed-storage && pnpm build && \
    cd ../backend-utils && pnpm build && \
    cd ../error-reporting && pnpm build && \
    cd ../workshop-backend && pnpm build:worker && pnpm build

FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /app /app
COPY enterprise/src /app/enterprise/src
COPY enterprise/images/backend-entrypoint.sh /usr/local/bin/enterprise-entrypoint
RUN chmod 0555 /usr/local/bin/enterprise-entrypoint && chmod -R a+rX /app
# Non-root, no writable code paths: only /state and /tmp are writable.
RUN mkdir -p /state && chown 65532:65532 /state
USER 65532:65532
ENV ENTERPRISE_MODE=production \
    ENTERPRISE_REJECT_DEV=1 \
    PORT=9000
VOLUME ["/state"]
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/enterprise-entrypoint"]
CMD ["wrangler", "dev", "-c", "packages/workshop-backend/wrangler.jsonc", \
     "--port", "9000", "--ip", "0.0.0.0", "--persist-to", "/state"]
