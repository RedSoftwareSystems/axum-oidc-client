# Plan 46 — `oidc-session-hiqlite-cache`: a Hiqlite `AuthCache` backend

Status: DONE (steps 1-6 complete). Branch: `feature/v0.8.0`. Follows plan 42 (core + `oidc-session-*` crates).

## Goal

A new workspace crate `crates/oidc-session-hiqlite-cache` implementing
`oidc_session_core::cache::AuthCache` on top of [Hiqlite](https://crates.io/crates/hiqlite)
(embeddable, Raft-replicated SQLite + distributed in-memory cache; latest 0.17.0). It lets an app
get shared sessions across several instances with no external Redis/SQL server.

**Role: L2.** It is the shared, authoritative tier, used behind `TwoTierAuthCache` (Moka L1 in
front of any `AuthCache`), like the Redis and SQL crates. It is also usable alone. L1 absorbs the
hot reads, so the Hiqlite cache is hit on L1 misses and on writes; the crate must therefore keep
`reload_auth_session` / `extend_auth_session` correct for the L1 refresh path (plans 26, 36).

**L2 as overflow, not only as shared store.** L1 is bounded (Moka capacity/LRU, plans 14, 30, 36),
so L2 must hold every live session, not just the ones L1 misses on a restart: an entry evicted
from L1 is served from L2 and re-promoted. Consequences: reads must be cheap (primary-key lookup,
served from the local node's SQLite without a Raft round-trip where Hiqlite allows it, with the
consistency level documented); `expires_at` is enforced by L2 itself, independent of L1 TTL;
`extend_auth_session` and `reload_auth_session` must work on an L1 miss (plans 10, 26); and the
table size is bounded only by live sessions, which is what the cleanup and vacuum steps manage.

Non-goals: changing the `AuthCache` trait or any existing crate's behaviour; publishing to
crates.io; wiring it into `axum-oidc-client` features (separate follow-up, as for the other
backends, if wanted).

## Design (recommended; confirm before starting)

1. **Storage: Hiqlite's persisted SQLite database, not its in-memory cache.** Sessions survive
   restarts and are replicated by Raft. Two tables (`oidc_sessions`, `oidc_code_verifiers`):
   key, JSON/text value, `expires_at` (unix seconds). Reads filter `expires_at > now`; writes are
   upserts; `take_code_verifier` is a single `DELETE ... RETURNING` (atomic, one Raft write).
   Schema is created idempotently at construction (Hiqlite migrations or `CREATE TABLE IF NOT
   EXISTS`, whichever 0.17 supports). Mirrors `oidc-session-sqlx-cache` (see its `queries.rs`).
   Rejected alternative: Hiqlite's in-memory cache layer (TTL built in, but lost on restart).
   **Expiry cleanup:** a background task deletes expired rows periodically (as sqlx
   `cleanup.rs`), cancellable via `tokio-util`, with a configurable interval.
   **Vacuum:** every delete goes through Raft and frees pages without shrinking the file; SQLite
   reuses them, so the file plateaus at peak size. Strategy: no timed full `VACUUM` (locks the DB,
   rewrites the file, bad under Raft). If Hiqlite exposes it, create the DB with
   `auto_vacuum = INCREMENTAL` and run `PRAGMA incremental_vacuum(N)` after each cleanup pass,
   behind a config flag; otherwise document that the file plateaus. Decided in step 1 from the docs.
2. **Constructor takes a started `hiqlite::Client`** (the app owns node config/cluster start),
   plus a small config (TTL defaults, key prefix). The crate never starts a node itself.
3. **Atomic `take_code_verifier`.** Override the default trait method (get+invalidate is racy
   across nodes) if Hiqlite offers an atomic get-and-delete; otherwise document the limit and
   verify behaviour in a two-client test.
4. **Semantics match the other backends**: `update_auth_session` returns `false` when the key
   is missing; `extend_auth_session` returns `false` on a missing key and rejects non-positive
   TTLs like the redis/sql crates; sessions stored as JSON; `Debug` never prints secrets.
5. Same layout/lints/metadata as `oidc-session-redis-cache` (`[lints] workspace = true`,
   MIT, README, LICENSE).

## Open point to verify first (documentation-first)

The exact Hiqlite 0.17 cache API (cache-enum requirements, `put`/`get`/`delete` signatures,
TTL unit, atomic ops, start-up needs for tests) must be read from the crate docs before step 1;
the design above is adjusted to what it actually offers.

## Steps (each with tests; stop for approval + commit after each)

1. **Skeleton + API spike.** Add the crate to the workspace members and the Dockerfile
   manifest-stub lists; `Cargo.toml`, empty `HiqliteAuthCache`, constructor + config; a test
   that starts a single-node Hiqlite in a temp dir. `cargo check --workspace`, `cargo deny`.
2. **Code verifiers + schema.** Tables, `get/set/invalidate/take_code_verifier`; tests incl. expiry
   and atomic take (two concurrent takers → one winner).
3. **Auth sessions.** `get/reload/set/update/invalidate/extend_auth_session`; round-trip,
   missing-key, TTL-extension, non-positive-TTL tests.
4. **Two-tier (L2) + multi-node test.** Include an L1-eviction test (tiny L1 capacity, more
   sessions than fit: all still readable via L2, extend works on an L1 miss). Verify it wraps in `TwoTierAuthCache` (moka dev-dep), and a
   2-node cluster test (ignored by default if it needs ports) shows a session set on node A is
   readable on node B.
5. **Cleanup task + vacuum.** Expiry-delete loop, shutdown handling, optional incremental vacuum;
   tests with expired rows and a persistence-across-restart test.
6. **Docs + release gate.** Crate README (usage, cluster notes, persistence, cleanup and vacuum notes), mention in the
   root README and `crates/axum-oidc-client` docs backend lists, CHANGELOG entry, publish
   dry-run, full `cargo test --workspace`, clippy, fmt.

## Step 1 findings (Hiqlite 0.17 docs/source)

* Features: `default-features = false, features = ["sqlite", "aws_lc_rs"]` is enough; `params!` needs
  the `macros` feature (not used; plain `Vec<Param>` instead).
* Persistence: SQLite is on disk by default (`NodeConfig::filename_db = "hiqlite.db"` under
  `data_dir`); an empty `filename_db` would make it in-memory. The app owns this; documented in the README.
* Single table `oidc_cache(cache_key, cache_value, expires_at)` with key prefixes, like
  `oidc-session-sqlx-cache`, instead of two tables (simpler, shared cleanup query).
* Vacuum: Hiqlite never sets `auto_vacuum` and owns DB creation, so incremental vacuum is not
  available. Decision: no vacuum; the file plateaus at peak size (documented in step 6).
* Its K/V cache layer is also disk-backed but memory-resident, so it does not fit the
  "overflow when L1 is not enough" role; SQL tables stay.
* Pre-existing, unrelated: `cargo deny` advisories flags the yanked `ecdsa 0.17.0` (same in HEAD).
