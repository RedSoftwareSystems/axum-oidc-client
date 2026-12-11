# ──────────────────────────────────────────────────────────────────────────────
# www-server Dockerfile
#
# Multi-stage build:
#   1. builder  – compiles the binary using the full Rust toolchain
#   2. runtime  – copies only the binary into a minimal Debian image
#
# Build context must be the repository root: the example is a member of the
# Cargo workspace, so the workspace manifest, `Cargo.lock` and every library
# crate (`crates/axum-oidc-client/` and the `crates/oidc-session-*` crates it
# depends on) must be in the context.
#
# Build:
#   docker build -f examples/www-server/Dockerfile \
#       [--build-arg FEATURES=cache-l1] \
#       -t axum-www-server .
#
# Run:
#   docker run --rm \
#       -e OAUTH_ISSUER=https://accounts.google.com \
#       -e OAUTH_CLIENT_ID=your-client-id \
#       -e OAUTH_CLIENT_SECRET=your-client-secret \
#       -e OAUTH_REDIRECT_URI=http://localhost:8080/auth/callback \
#       -e PRIVATE_COOKIE_KEY=change-me-to-64-random-bytes \
#       -p 8080:8080 \
#       axum-www-server
#
# Cache backend selection (--build-arg FEATURES=<value>):
#   cache-l1          Moka in-process only (default, no external backend)
#   cache-l2          Redis only
#   cache-l1-l2       Moka L1 + Redis L2
#   cache-pg          PostgreSQL only
#   cache-l1-pg       Moka L1 + PostgreSQL L2
#   cache-mysql       MySQL / MariaDB only
#   cache-l1-mysql    Moka L1 + MySQL L2
#   cache-sqlite      SQLite only
#   cache-l1-sqlite   Moka L1 + SQLite L2
#   cache-hiqlite     Hiqlite only (embedded node; data in /data/hiqlite)
#   cache-l1-hiqlite  Moka L1 + Hiqlite L2
# ──────────────────────────────────────────────────────────────────────────────

# ── Stage 1: builder ──────────────────────────────────────────────────────────
# 1.95: the minimum `hiqlite` (cache-hiqlite / cache-l1-hiqlite) supports.
FROM rust:1.95-slim-bookworm AS builder

# System packages needed to compile C/C++ dependencies (ring, sqlx, etc.).
RUN apt-get update && apt-get install -y --no-install-recommends \
        pkg-config \
        libssl-dev \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# ── Cache Cargo registry and crate dependencies before copying source ─────────
#
# Copy only the manifests and the lock file first, and stub every workspace
# member (cargo needs a target for each one to load the workspace).  Docker
# caches this layer, and the `cargo fetch` below, until a manifest or the lock
# file changes, so editing source does not trigger a new download.
COPY Cargo.toml Cargo.lock ./
COPY crates/axum-oidc-client/Cargo.toml crates/axum-oidc-client/Cargo.toml
COPY crates/oidc-session-core/Cargo.toml crates/oidc-session-core/Cargo.toml
COPY crates/oidc-session-moka-cache/Cargo.toml crates/oidc-session-moka-cache/Cargo.toml
COPY crates/oidc-session-hiqlite-cache/Cargo.toml crates/oidc-session-hiqlite-cache/Cargo.toml
COPY crates/oidc-session-redis-cache/Cargo.toml crates/oidc-session-redis-cache/Cargo.toml
COPY crates/oidc-session-sqlx-cache/Cargo.toml crates/oidc-session-sqlx-cache/Cargo.toml
COPY examples/api-server/Cargo.toml examples/api-server/Cargo.toml
COPY examples/www-server/Cargo.toml examples/www-server/Cargo.toml

RUN mkdir -p crates/axum-oidc-client/src crates/oidc-session-core/src \
             crates/oidc-session-moka-cache/src crates/oidc-session-hiqlite-cache/src crates/oidc-session-redis-cache/src crates/oidc-session-sqlx-cache/src \
             examples/api-server/src examples/www-server/src && \
    echo '' > crates/axum-oidc-client/src/lib.rs && \
    echo '' > crates/oidc-session-core/src/lib.rs && \
    echo '' > crates/oidc-session-moka-cache/src/lib.rs && \
    echo '' > crates/oidc-session-hiqlite-cache/src/lib.rs && \
    echo '' > crates/oidc-session-redis-cache/src/lib.rs && \
    echo '' > crates/oidc-session-sqlx-cache/src/lib.rs && \
    echo 'fn main() {}' > examples/api-server/src/main.rs && \
    echo 'fn main() {}' > examples/www-server/src/main.rs

# Fetch all dependencies (populates the Cargo registry cache layer).
RUN cargo fetch --locked

# ── Copy full source and build ─────────────────────────────────────────────────
COPY . .

# FEATURES selects the cache backend compiled into the binary.
# Defaults to `cache-l1` (Moka in-process — no external backend required).
ARG FEATURES=cache-l1

# Build only this example; the workspace `target/` is at /build/target.
RUN cargo build \
        --release \
        --locked \
        -p axum-www-server \
        --no-default-features \
        --features "${FEATURES}"

# ── Stage 2: runtime ──────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS runtime

# Install CA certificates so the server can reach OIDC discovery endpoints
# over HTTPS, and curl for Docker health-check probes.
# No Rust toolchain, no build tools.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Run as a non-root user with a fixed uid (1000): /data belongs to it, so a
# fresh named volume mounted there (Hiqlite's data directory, the SQLite file)
# starts out writable.  The SQLite stack's sqlite-tools helper runs as the
# same uid.
RUN useradd --uid 1000 --no-create-home --shell /bin/false appuser \
    && mkdir /data \
    && chown appuser:appuser /data
USER appuser

COPY --from=builder /build/target/release/axum-www-server /usr/local/bin/www-server

EXPOSE 8080

# Sensible defaults — override at runtime via -e / --env-file.
ENV SERVER_HOST=0.0.0.0
ENV SERVER_PORT=8080

ENTRYPOINT ["www-server"]
