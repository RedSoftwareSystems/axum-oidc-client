#!/usr/bin/env bash
# post-create.sh — Run once after the devcontainer is first created.
#
# Sets up the axum-oidc-client workspace:
#   1. Ensures rustup and the stable toolchain are up to date
#   2. Creates examples/.env.local from the Rauthy example
#   3. Runs a cargo check to warm up the build cache
#   4. Runs cargo audit to surface any known vulnerabilities
#   5. Runs cargo deny to enforce the dependency policy
#   6. Prints a summary of the environment

set -euo pipefail

# ── Colours ───────────────────────────────────────────────────────────────────
BOLD=$(tput bold    2>/dev/null || true)
GREEN=$(tput setaf 2 2>/dev/null || true)
CYAN=$(tput setaf  6 2>/dev/null || true)
YELLOW=$(tput setaf 3 2>/dev/null || true)
RESET=$(tput sgr0   2>/dev/null || true)

step()  { echo "${CYAN}${BOLD}» ${1}${RESET}"; }
ok()    { echo "${GREEN}${BOLD}✓ ${1}${RESET}"; }
warn()  { echo "${YELLOW}${BOLD}⚠ ${1}${RESET}"; }

# Workspace root is the directory that contains this script's parent (.devcontainer).
WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${WORKSPACE_ROOT}"

echo ""
echo "${BOLD}━━━  Oxigate devcontainer setup  ━━━${RESET}"
echo ""

# ── 1. Rust toolchain ─────────────────────────────────────────────────────────
step "Updating rustup and the stable toolchain…"
rustup self update 2>/dev/null || true   # may be read-only in some envs
rustup update stable --no-self-update
rustup component add rustfmt clippy rust-src rust-analyzer 2>/dev/null || true
# wasm32 target: needed to check the `wasm` feature (JWT without server deps).
rustup target add wasm32-unknown-unknown 2>/dev/null || true
ok "Rust $(rustc --version)"

# ── 2. Example environment file ───────────────────────────────────────────────
step "Setting up examples/.env.local…"
if [ -f "examples/.env.local" ]; then
    ok "examples/.env.local already exists — skipping"
elif [ -f "examples/.env.rauthy.example" ]; then
    cp examples/.env.rauthy.example examples/.env.local
    ok "examples/.env.local created from .env.rauthy.example (local Rauthy provider)"
else
    warn "examples/.env.rauthy.example not found — skipping .env.local creation"
fi

# ── 3. Warm up the Cargo build cache ──────────────────────────────────────────
step "Running cargo check to warm up the build cache (this may take a while on first run)…"
# The library and both examples are members of one workspace (shared target/).
cargo check --workspace --all-targets --message-format=short 2>&1 | tail -5 || true
ok "Build cache warmed"

# ── 4. Security audit ─────────────────────────────────────────────────────────
step "Running cargo audit for known vulnerabilities…"
if command -v cargo-audit &>/dev/null; then
    cargo audit --color always 2>&1 || warn "cargo audit reported issues — review the output above"
else
    warn "cargo-audit not installed — skipping vulnerability scan"
fi

# ── 5. Dependency policy ──────────────────────────────────────────────────────
step "Checking license and dependency policy (cargo deny)…"
if command -v cargo-deny &>/dev/null; then
    if [ -f "deny.toml" ]; then
        # Covers the library and the examples (all workspace members).
        cargo deny check 2>&1 || warn "cargo deny reported issues for the workspace"
    else
        warn "deny.toml not found — skipping cargo deny check"
    fi
else
    warn "cargo-deny not installed — skipping policy check"
fi

# ── 6. Environment summary ────────────────────────────────────────────────────
echo ""
echo "${BOLD}━━━  Environment summary  ━━━${RESET}"
echo ""
printf "  %-24s %s\n" "Rust:"       "$(rustc --version 2>/dev/null)"
printf "  %-24s %s\n" "Cargo:"      "$(cargo --version 2>/dev/null)"
printf "  %-24s %s\n" "Node.js:"    "$(node --version 2>/dev/null)"
printf "  %-24s %s\n" "npm:"        "$(npm --version 2>/dev/null)"
printf "  %-24s %s\n" "OpenSSL:"    "$(openssl version 2>/dev/null)"
printf "  %-24s %s\n" "Docker CLI:" "$(docker --version 2>/dev/null || echo 'not available')"
printf "  %-24s %s\n" "Make:"       "$(make --version 2>/dev/null | head -1)"
printf "  %-24s %s\n" "Git:"        "$(git --version 2>/dev/null)"
echo ""
echo "${GREEN}${BOLD}Devcontainer ready.${RESET}  To start the example stack:"
echo ""
echo "  cd examples"
echo "  make run"
echo ""
