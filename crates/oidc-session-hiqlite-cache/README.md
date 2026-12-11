# oidc-session-hiqlite-cache

An `AuthCache` for OIDC sessions and PKCE verifiers stored in [Hiqlite](https://crates.io/crates/hiqlite): an embeddable, Raft-replicated SQLite database. No separate database server is needed, and sessions are **persisted on disk** and replicated across the nodes of a cluster.

It is meant as the shared **L2** tier behind `oidc_session_moka_cache::TwoTierAuthCache` (a bounded Moka L1 in front), but it also works on its own. It holds every live session, so an entry evicted from L1 is served from here.

This crate is a building block of [`axum-oidc-client`](https://crates.io/crates/axum-oidc-client), the OAuth2/OIDC client middleware for Axum. It is not behind an `axum-oidc-client` feature: depend on it directly and pass the cache to `AuthenticationLayer`.

Part of the `oidc-session-*` crates: `oidc-session-core` (types and the `AuthCache` trait), `oidc-session-moka-cache`, `oidc-session-redis-cache`, `oidc-session-sqlx-cache`, `oidc-session-hiqlite-cache`.

## Usage

The application owns the Hiqlite node: it configures and starts it, then hands the client to the cache.

```rust,ignore
use std::sync::Arc;
use oidc_session_hiqlite_cache::{HiqliteAuthCache, HiqliteCacheConfig};
use oidc_session_moka_cache::{TwoTierAuthCache, config::TwoTierCacheConfig};

// `NodeConfig` keeps the SQLite file on disk by default (`filename_db = "hiqlite.db"`
// under `data_dir`). Do not set `filename_db` to an empty string: that makes it in-memory.
let client = hiqlite::start_node(node_config).await?;
client.wait_until_healthy_db().await;

let l2 = HiqliteAuthCache::new(client, HiqliteCacheConfig::default()).await?;
let cache = TwoTierAuthCache::new(Some(Arc::new(l2)), TwoTierCacheConfig::default())?;
```

`HiqliteAuthCache::new` creates the table (`oidc_cache` by default) if it does not exist.

## Configuration (`HiqliteCacheConfig`)

| Field | Default | Meaning |
|---|---|---|
| `table_name` | `oidc_cache` | Table name; plain identifiers only. |
| `session_ttl_sec` | `3600` | Lifetime of a newly stored session; the authentication layer extends it on activity. Must be `> 0`. |
| `code_verifier_ttl_sec` | `60` | Lifetime of a PKCE verifier. Must be `> 0`. |
| `cleanup_interval_sec` | `300` | Seconds between expired-row sweeps. Must be `>= 1`. |

Invalid values make `new` return `Error::InvalidConfiguration`.

## Behaviour

* **Storage.** One table `oidc_cache(cache_key, cache_value, expires_at)`, keys prefixed `cv:` (verifiers) and `session:` (sessions), values as JSON. Hiqlite's separate in-memory K/V cache layer is not used.
* **Expiry.** Reads ignore rows with `expires_at <= now`, so correctness does not depend on cleanup. `update_auth_session` and `extend_auth_session` only touch live rows and never revive an expired one; `update_auth_session` keeps the expiry; `extend_auth_session` rejects a TTL `<= 0`.
* **Single-use verifiers.** `take_code_verifier` is one `DELETE ... RETURNING` through Raft, so two concurrent callbacks (on any node) cannot both get the verifier.
* **Cleanup.** A background task deletes expired rows in batches. In a cluster only the current Raft leader sweeps. Call `cleanup_expired()` to sweep on demand and `shutdown()` to stop the task (the Hiqlite client stays running; you own it).
* **Cluster reads.** Writes go through Raft. Reads are served from the local node's SQLite and replicate asynchronously, so a read on another node right after a write can briefly miss it. A load balancer without session affinity should tolerate that, or sit behind a Moka L1 that is filled on the writing node.
* **File size.** Deleted rows free SQLite pages that are reused, but the file does not shrink: Hiqlite owns database creation and never enables `auto_vacuum`, and a full `VACUUM` would lock the database and rewrite it through Raft. Expect the file to stay at its peak size.

## Dependencies

Hiqlite is built on SQLite, which is C code (`rusqlite`), so this crate is not pure Rust. It uses Hiqlite with `default-features = false, features = ["sqlite", "ring"]`.

## Features

* **`auto-heal`** (default): turns on Hiqlite's `auto-heal`. After an unclean stop (`kill -9`, a crash, a power loss) the node finds the lock file it left behind and rebuilds its SQLite database from the latest snapshot and the Raft log. Without it, the next start panics with "Lock file already exists … needs manual interaction" until you delete the lock file yourself. It adds no dependencies. To opt out, depend on the crate with `default-features = false`.

Recovery covers data the Raft log already holds; a clean shutdown (`client().shutdown().await`) is still the normal way to stop a node.

## Tests

```bash
cargo test -p oidc-session-hiqlite-cache
# `unclean_shutdown` leaves the lock file of a killed node behind and checks that
# auto-heal recovers the data (compiled only with the `auto-heal` feature).
# The two-node replication test takes about 30 s:
cargo test -p oidc-session-hiqlite-cache --test two_tier -- --ignored
```

See the [repository](https://github.com/RedSoftwareSystems/axum-oidc-client) for documentation, the changelog and examples.

Licensed under the MIT license.
