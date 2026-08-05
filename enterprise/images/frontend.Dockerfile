# Enterprise OS — frontend image.
#
# Stateless: serves the pre-built SPA (packages/workshop-frontend/dist) and proxies
# the sensitive paths (/api WebSocket RPC, /blueprint-screenshot) to the backend
# container. Runs as non-root nginx on port 8080, read-only rootfs.
#
# Build (context = repo root, after `pnpm --filter @gadgets/workshop-frontend build`):
#   docker build -f enterprise/images/frontend.Dockerfile -t ghcr.io/1hbg/enterprise-os-frontend:<tag> .

FROM docker.io/library/nginx:1.27-alpine
COPY packages/workshop-frontend/dist /usr/share/nginx/html
COPY enterprise/images/nginx.conf /etc/nginx/conf.d/default.conf
RUN chown -R nginx:nginx /usr/share/nginx/html /var/cache/nginx /var/run \
    && chmod -R a+rX /usr/share/nginx/html
USER nginx
EXPOSE 8080
