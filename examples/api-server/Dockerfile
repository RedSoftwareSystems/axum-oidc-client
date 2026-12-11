# ──────────────────────────────────────────────────────────────────────────────
# api-server Dockerfile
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
#   docker build -f examples/api-server/Dockerfile \
#       -t axum-api-server .
#
# Run:
#   docker run --rm \
#       -e JWT_ISSUER=https://accounts.google.com \
#       -p 8181:8181 \
#       axum-api-server
# ──────────────────────────────────────────────────────────────────────────────

# ── Stage 1: builder ──────────────────────────────────────────────────────────
FROM rust:1.93-slim-bookworm AS builder

# System packages needed to compile C/C++ dependencies (ring, etc.).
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

# Build only this example; the workspace `target/` is at /build/target.
RUN cargo build \
        --release \
        --locked \
        -p axum-api-server

# ── Stage 2: runtime ──────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS runtime

# Install CA certificates so the server can reach OIDC discovery endpoints
# over HTTPS, and curl for Docker health-check probes.
# No Rust toolchain, no build tools.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Run as a non-root user.
RUN useradd --no-create-home --shell /bin/false appuser
USER appuser

COPY --from=builder /build/target/release/axum-api-server /usr/local/bin/api-server

EXPOSE 8181

# Sensible defaults — override at runtime via -e / --env-file.
ENV SERVER_HOST=0.0.0.0
ENV SERVER_PORT=8181

ENTRYPOINT ["api-server"]
