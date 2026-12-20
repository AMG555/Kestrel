# ── Stage 1: Build Frontend SPA ──────────────────────────────────────────────
FROM node:22-alpine AS frontend-builder
WORKDIR /app/web
COPY web/package*.json ./
RUN npm ci --silent
COPY web/ ./
RUN npm run build

# ── Stage 2: Build Backend Binary ───────────────────────────────────────────
FROM golang:1.26-alpine AS backend-builder
WORKDIR /app
RUN apk add --no-cache git gcc musl-dev
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=frontend-builder /app/web/dist ./web/dist
RUN CGO_ENABLED=1 GOOS=linux go build -ldflags="-s -w" -o kestrel-server ./cmd/server
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o kestrel-mcp ./cmd/mcp-stdio

# ── Stage 3: Production Runtime ─────────────────────────────────────────────
FROM alpine:3.19
LABEL maintainer="Kestrel Team"
WORKDIR /opt/kestrel

# Install standard security tools and runtime utilities
RUN apk add --no-cache \
    ca-certificates \
    tzdata \
    bash \
    curl \
    python3 \
    py3-pip \
    nmap \
    bind-tools \
    git \
    openssl \
    && rm -rf /var/cache/apk/*

# Copy binaries and assets. Runtime resources are copied beside the config so
# config-relative paths (tools_dir, skills_dir, agents_dir, roles_dir) resolve
# inside the persisted /opt/kestrel/config volume. knowledge_base is also
# exposed at the working-directory path used by the knowledge manager.
COPY --from=backend-builder /app/kestrel-server /opt/kestrel/kestrel-server
COPY --from=backend-builder /app/kestrel-mcp /opt/kestrel/kestrel-mcp
COPY --from=backend-builder /app/web/dist /opt/kestrel/web/dist
COPY config.example.yaml /opt/kestrel/config.example.yaml
COPY agents /opt/kestrel/config/agents
COPY roles /opt/kestrel/config/roles
COPY tools /opt/kestrel/config/tools
COPY skills /opt/kestrel/config/skills
COPY knowledge_base /opt/kestrel/config/knowledge_base
COPY requirements.txt /opt/kestrel/requirements.txt

# Install python dependencies in container (optional helpers for tool scripts)
RUN python3 -m venv /opt/kestrel/venv && \
    /opt/kestrel/venv/bin/pip install --no-cache-dir -r /opt/kestrel/requirements.txt || true

# Create non-root system user and storage directories. config/ is pre-seeded
# with config.example.yaml as config.yaml (plus the runtime resource folders)
# so a fresh named volume mounted there is writable by the container user and
# the server can persist jwt_secret/user edits back to it.
RUN addgroup -S kestrel && adduser -S kestrel -G kestrel && \
    cp /opt/kestrel/config.example.yaml /opt/kestrel/config/config.yaml && \
    ln -s /opt/kestrel/config/knowledge_base /opt/kestrel/knowledge_base && \
    mkdir -p /opt/kestrel/data /opt/kestrel/log /opt/kestrel/scratch && \
    chown -hR kestrel:kestrel /opt/kestrel

EXPOSE 8080 8443

# Note: no VOLUME directive here on purpose. Persist /opt/kestrel/config,
# /opt/kestrel/data and /opt/kestrel/log with explicit named volumes (see
# docker-compose.yml) or mounts. Some PaaS builders reject the VOLUME keyword.
#
# The shipped config uses HTTPS with a self-signed certificate on :8080, so the
# healthcheck succeeds on either HTTPS (verified with -k for the self-signed
# cert) or plain HTTP when the operator disables TLS in config.yaml.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fks https://127.0.0.1:8080/healthz >/dev/null 2>&1 || curl -fs http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1

USER kestrel

ENTRYPOINT ["/opt/kestrel/kestrel-server"]
CMD ["-config", "/opt/kestrel/config/config.yaml"]
