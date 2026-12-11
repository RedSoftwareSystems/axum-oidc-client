# Plan 49: Hiqlite cache in the examples

## Goal

The examples can run `www-server` with the Hiqlite session cache
(`oidc-session-hiqlite-cache`), like every other backend:

- locally: `make -C www-server run-hiqlite` / `run-l1-hiqlite` (and `dev-*`,
  `build-*`), or `FEATURES=cache-l1-hiqlite make run` from `examples/`;
- in Docker: `make hiqlite-up` / `hiqlite-down` / `hiqlite-destroy` /
  `hiqlite-logs` / `hiqlite-ps` from `examples/` (and the same in
  `www-server/Makefile`, which mirrors the stack targets).

## Decisions

- **Two features**, following the SQLite pattern: `cache-hiqlite` (Hiqlite only) and
  `cache-l1-hiqlite` (Moka L1 + Hiqlite L2, the Docker default).
- **A single Hiqlite node.** That's enough to show the backend: persistent, no
  database server. A multi-node cluster (Raft replication, several `www-server`
  replicas behind a load balancer) is a bigger example and could be a later plan.
  The node settings are plain arguments, so a cluster only needs more of them.
- **`www-server` arguments** (clap, with env vars), only with a Hiqlite feature:
  - `--hiqlite-data-dir` / `HIQLITE_DATA_DIR`: default `/tmp/oidc_hiqlite` (Docker:
    `/data/hiqlite` on a named volume).
  - `--hiqlite-node-id` / `HIQLITE_NODE_ID`: default `1`.
  - `--hiqlite-api-addr` / `HIQLITE_API_ADDR`: default `127.0.0.1:8210`.
  - `--hiqlite-raft-addr` / `HIQLITE_RAFT_ADDR`: default `127.0.0.1:8211`.
    (8080 and 8181 are taken by the two servers.)
  - `--hiqlite-secret-api` / `HIQLITE_SECRET_API` and `--hiqlite-secret-raft` /
    `HIQLITE_SECRET_RAFT`: **required**, at least 16 characters (Hiqlite's rule),
    like `PRIVATE_COOKIE_KEY`. `.env.hiqlite.example` has placeholders.
  - `--hiqlite-session-ttl-sec`, `--hiqlite-cleanup-interval-sec`: map to
    `HiqliteCacheConfig`, with its defaults (3600, 300).
  - `--hiqlite-l1-ttl-sec`: L1 TTL in front of Hiqlite, like `--sqlite-l1-ttl-sec`.
- **Graceful shutdown.** The application owns the Hiqlite node and should shut it
  down cleanly (`client.shutdown()`), or the next start has to recover. So:
  - `cache::build_cache` returns a small `BuiltCache { cache, shutdown }` instead of
    the bare `Arc<dyn AuthCache>`. `shutdown` is a no-op for every other backend.
  - `main.rs` serves with `with_graceful_shutdown` (Ctrl-C and SIGTERM, which is what
    `make stop` and `docker stop` send), then runs the cache shutdown.
- **Dependencies.** `hiqlite` is now used by two members, so it moves to
  `[workspace.dependencies]` as `{ version = "0.17", default-features = false }`
  (plan 48 rule). Both members ask for `["sqlite", "ring"]`.
  `oidc-session-hiqlite-cache` goes back into `[workspace.dependencies]`, because
  `www-server` depends on it. Both are optional in `www-server` and enabled only by
  the Hiqlite features.
- **`auto-heal`** (found in step 3, 2026-12-11): without this Hiqlite feature (a
  Hiqlite default, but the cache crate turns defaults off), a node that was killed
  (`kill -9`, a crash) panics on the next start ("Lock file already exists … needs
  manual interaction"). First enabled in `www-server`; then (on request) made a
  default feature of `oidc-session-hiqlite-cache` (`default = ["auto-heal"]`, no extra
  dependencies, opt out with `default-features = false`), so `www-server` gets it
  without asking. The node rebuilds its SQLite from the snapshot + Raft log. Verified:
  after `kill -9` the server is healthy at once, and a stored verifier survives; the
  crate test `tests/unclean_shutdown.rs` passes with the feature and fails without it.
- **Docker builder on Rust 1.95** (found in step 2): `hiqlite` 0.17's minimum.
- **No maintenance sidecar and no shell target.** The crate README explains that the
  file doesn't shrink and a full `VACUUM` through Raft isn't advisable. Opening the
  live database with `sqlite3` beside a running node isn't safe either.
- **Docker data directory.** `www-server` runs as `appuser`, and a fresh named volume
  is owned by root. The Dockerfile creates `/data` owned by `appuser`, so the volume
  starts out writable. (While doing this, check whether the existing SQLite stack has
  the same problem, and report it; it is not fixed in this plan.)

## Steps

### Step 1: Hiqlite backend in `www-server`

- Workspace: `hiqlite` and `oidc-session-hiqlite-cache` in `[workspace.dependencies]`;
  `oidc-session-hiqlite-cache/Cargo.toml` inherits `hiqlite`.
- `www-server/Cargo.toml`: optional `oidc-session-hiqlite-cache`, `hiqlite`;
  features `cache-hiqlite` and `cache-l1-hiqlite = ["cache-l1", "cache-hiqlite"]`.
- `config.rs`: the arguments above, plus the feature table in the module docs.
- `cache.rs`: `BuiltCache`; two new `build_cache` variants (node config from the
  arguments → `hiqlite::start_node` → `wait_until_healthy_db` → `HiqliteAuthCache`, plus
  a `TwoTierAuthCache` in front for `cache-l1-hiqlite`). Add `not(feature =
  "cache-hiqlite")` to the existing variants' `cfg`s, and the new features to the
  `compile_error!` guard and the doc table.
- `main.rs`: graceful shutdown, then `BuiltCache::shutdown`; update the doc list.

Tests:

- unit test: the Hiqlite `NodeConfig` built from the arguments (node id, addresses,
  data dir, secrets);
- `#[tokio::test]` for each feature: `build_cache` against a temp data dir and free
  ports, then set / get / invalidate a session through the returned cache, then
  `shutdown`.

Verification: `cargo clippy -p axum-www-server --no-default-features --features
<f> --all-targets -- -D warnings` and `cargo test` for `cache-hiqlite` and
`cache-l1-hiqlite`. Every existing feature still builds (the `cfg` guards), and so do
the workspace build and `cargo publish --workspace --dry-run`.

### Step 2: Makefiles, Docker

- `docker/docker-compose.hiqlite.yml`: `api-server` + `www-server` (build arg
  `FEATURES=${WWW_FEATURES:-cache-l1-hiqlite}`), the `HIQLITE_*` variables, named
  volume `hiqlite_data` at `/data`, on its own network. Header comment in the same
  style as the other compose files.
- `www-server/Dockerfile`: `/data` owned by `appuser`; the two features in the
  header list.
- `examples/Makefile`: `COMPOSE_HIQLITE`, the `hiqlite-up` / `-down` / `-destroy` /
  `-logs` / `-ps` targets, the help section and header usage lines, and the
  `FEATURES=cache-l1-hiqlite make run` example.
- `www-server/Makefile`: `dev-hiqlite`, `dev-l1-hiqlite`, `run-hiqlite`,
  `run-l1-hiqlite`, `build-hiqlite`, `build-l1-hiqlite`, the mirrored `hiqlite-*`
  stack targets, and help.

Verification: `make -n` for each new target; `make hiqlite-up` with Docker, then
`curl localhost:8080/health`, `make hiqlite-down` / `hiqlite-up` (sessions kept on
the volume; the logs show a clean node start, without recovery), `make
hiqlite-destroy`. Locally: `make -C www-server run-l1-hiqlite`, `/health`, then `make
stop`; the log shows the graceful Hiqlite shutdown.

### Step 3: documentation

- `examples/.env.hiqlite.example` (new), `examples/ENV_FILES_GUIDE.md`,
  `examples/README.md` (feature table, `cargo run` lines, a "Hiqlite Quick Start"
  section, the argument / env table).
- `crates/axum-oidc-client/CHANGELOG.md`: the 0.8.0 Examples bullet mentions the
  Hiqlite features and the `make hiqlite-*` targets.

Verification: every new argument and env var in the docs matches `--help` (`cargo
run -p axum-www-server --no-default-features --features cache-l1-hiqlite -- --help`).
