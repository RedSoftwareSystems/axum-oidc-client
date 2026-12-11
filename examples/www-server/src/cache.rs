//! Cache construction module.
//!
//! This module exposes a single [`build_cache`] function. The cache it builds is
//! selected at compile time by the active cache feature flag:
//!
//! | Feature          | Cache type                                | External dependency  |
//! |------------------|-------------------------------------------|----------------------|
//! | `cache-l2`       | Redis (L2-only)                           | Redis server         |
//! | `cache-l1`       | Moka (L1-only)                            | None                 |
//! | `cache-l1-l2`    | Moka L1 + Redis L2 (two-tier)             | Redis server         |
//! | `cache-pg`       | PostgreSQL (L2-only)                      | PostgreSQL server    |
//! | `cache-l1-pg`    | Moka L1 + PostgreSQL L2 (two-tier)        | PostgreSQL server    |
//! | `cache-mysql`    | MySQL / MariaDB (L2-only)                 | MySQL/MariaDB server |
//! | `cache-l1-mysql` | Moka L1 + MySQL L2 (two-tier)             | MySQL/MariaDB server |
//! | `cache-sqlite`   | SQLite (L2-only)                          | None (file-based)    |
//! | `cache-l1-sqlite`| Moka L1 + SQLite L2 (two-tier)            | None (file-based)    |
//! | `cache-hiqlite`  | Hiqlite (L2-only)                         | None (embedded node) |
//! | `cache-l1-hiqlite`| Moka L1 + Hiqlite L2 (two-tier)          | None (embedded node) |
//!
//! Enabling both `cache-l1` and `cache-l2` individually produces the same
//! binary as enabling `cache-l1-l2`.  Likewise, enabling both `cache-l1` and
//! `cache-pg` is equivalent to `cache-l1-pg`, enabling both `cache-l1` and
//! `cache-mysql` is equivalent to `cache-l1-mysql`, and enabling both
//! `cache-l1` and `cache-sqlite` is equivalent to `cache-l1-sqlite`, and
//! enabling both `cache-l1` and `cache-hiqlite` is equivalent to
//! `cache-l1-hiqlite`.
//!
//! ## Shutdown
//!
//! [`build_cache`] returns a [`BuiltCache`]: the cache plus whatever must be
//! stopped when the server exits. Only the Hiqlite features need that: the
//! server owns the embedded Hiqlite node and shuts it down cleanly (otherwise
//! the next start has to recover). For every other backend
//! [`BuiltCache::shutdown`] does nothing.
//!
//! ## Compile-time guard
//!
//! If no cache feature is active the crate will fail to compile with a clear
//! error message pointing to the required feature flags.

// ─── Guard: fail fast when no cache feature is selected ───────────────────────

#[cfg(not(any(
    feature = "cache-l1",
    feature = "cache-l2",
    feature = "cache-pg",
    feature = "cache-mysql",
    feature = "cache-sqlite",
    feature = "cache-hiqlite",
)))]
compile_error!(
    "At least one cache feature must be enabled. Choose one of:\n\
     --features cache-l1        (Moka in-process only - default)\n\
     --features cache-l2        (Redis only)\n\
     --features cache-l1-l2     (Moka L1 + Redis L2)\n\
     --features cache-pg        (PostgreSQL only)\n\
     --features cache-l1-pg     (Moka L1 + PostgreSQL L2)\n\
     --features cache-mysql     (MySQL / MariaDB only)\n\
     --features cache-l1-mysql  (Moka L1 + MySQL L2)\n\
     --features cache-sqlite    (SQLite only)\n\
     --features cache-l1-sqlite (Moka L1 + SQLite L2)\n\
     --features cache-hiqlite    (Hiqlite only)\n\
     --features cache-l1-hiqlite (Moka L1 + Hiqlite L2)"
);

// ─── Imports ──────────────────────────────────────────────────────────────────

use std::sync::Arc;

use axum_oidc_client::auth_cache::AuthCache;

use crate::config::Args;

// ─── Result: the cache and what to stop at exit ──────────────────────────────

/// The cache for [`AuthenticationLayer`](axum_oidc_client::authentication::AuthenticationLayer),
/// plus the resources [`BuiltCache::shutdown`] stops when the server exits.
pub struct BuiltCache {
    /// The cache to hand to the authentication layer.
    pub cache: Arc<dyn AuthCache + Send + Sync>,
    /// The Hiqlite cache (also inside `cache`), kept to stop its cleanup task
    /// and the node it runs on.
    #[cfg(feature = "cache-hiqlite")]
    hiqlite: Arc<oidc_session_hiqlite_cache::HiqliteAuthCache>,
}

impl BuiltCache {
    /// Stop what the cache needs stopped. With Hiqlite: the cleanup task, then
    /// the node (it waits for the Raft log to be flushed). Nothing otherwise.
    pub async fn shutdown(self) {
        #[cfg(feature = "cache-hiqlite")]
        {
            self.hiqlite.shutdown().await;
            match self.hiqlite.client().shutdown().await {
                Ok(()) => println!("🗄️  Hiqlite node shut down"),
                Err(err) => eprintln!("Hiqlite node shutdown failed: {err}"),
            }
        }
    }
}

/// Build the cache selected by the active cache feature.
#[cfg(not(feature = "cache-hiqlite"))]
pub async fn build_cache(args: &Args) -> BuiltCache {
    BuiltCache {
        cache: build_auth_cache(args).await,
    }
}

// ─── Two-tier: Moka L1 + Redis L2 ────────────────────────────────────────────

/// Build a **two-tier** [`AuthCache`] (Moka L1 in front of Redis L2).
///
/// Active when both `cache-l1` **and** `cache-l2` features are enabled
/// (i.e. when `cache-l1-l2` is selected) but neither `cache-pg` nor
/// `cache-mysql` is enabled.
///
/// Read path: L1 → on miss → L2 → populate L1.
/// Write path: L2 first (source of truth), then L1.
#[cfg(all(
    not(feature = "cache-hiqlite"),
    feature = "cache-l1",
    feature = "cache-l2",
    not(feature = "cache-pg"),
    not(feature = "cache-mysql"),
))]
async fn build_auth_cache(args: &Args) -> Arc<dyn AuthCache + Send + Sync> {
    use axum_oidc_client::authentication::moka::{TwoTierAuthCache, config::TwoTierCacheConfig};
    use axum_oidc_client::authentication::redis;

    let redis_l2: Arc<dyn AuthCache + Send + Sync> = Arc::new(
        redis::AuthCache::new(&args.redis_url, args.cache_ttl).expect("invalid REDIS_URL"),
    );

    let config = TwoTierCacheConfig {
        l1_max_capacity: args.l1_max_capacity,
        l1_ttl_sec: args.l1_ttl_sec,
        l1_time_to_idle_sec: args.l1_time_to_idle_sec,
        enable_l1: true,
    };

    Arc::new(
        TwoTierAuthCache::new(Some(redis_l2), config)
            .expect("failed to build two-tier cache (Moka L1 + Redis L2)"),
    )
}

// ─── L1-only: Moka in-process cache ──────────────────────────────────────────

/// Build an **L1-only** [`AuthCache`] backed exclusively by Moka.
///
/// Active when `cache-l1` is enabled **without** `cache-l2`, `cache-pg`, or
/// `cache-mysql`.  No external backend is required.
///
/// > **Note:** each session is kept for its `session_max_age` (renewed by
/// > every request) and bounded by `l1_ttl_sec`; keep `l1_ttl_sec` at or
/// > above `session_max_age`, or idle sessions end earlier.
#[cfg(all(
    not(feature = "cache-hiqlite"),
    feature = "cache-l1",
    not(feature = "cache-l2"),
    not(feature = "cache-pg"),
    not(feature = "cache-mysql"),
    not(feature = "cache-sqlite"),
))]
async fn build_auth_cache(args: &Args) -> Arc<dyn AuthCache + Send + Sync> {
    use axum_oidc_client::authentication::moka::{TwoTierAuthCache, config::TwoTierCacheConfig};

    let config = TwoTierCacheConfig {
        l1_max_capacity: args.l1_max_capacity,
        l1_ttl_sec: args.l1_ttl_sec,
        l1_time_to_idle_sec: args.l1_time_to_idle_sec,
        enable_l1: true,
    };

    Arc::new(TwoTierAuthCache::new(None, config).expect("failed to build L1-only cache (Moka)"))
}

// ─── L2-only: Redis ───────────────────────────────────────────────────────────

/// Build an **L2-only** [`AuthCache`] backed by Redis.
///
/// Active when `cache-l2` is enabled **without** `cache-l1`, `cache-pg`, or
/// `cache-mysql`.  Requires an external Redis server.
#[cfg(all(
    not(feature = "cache-hiqlite"),
    feature = "cache-l2",
    not(feature = "cache-l1"),
    not(feature = "cache-pg"),
    not(feature = "cache-mysql"),
))]
async fn build_auth_cache(args: &Args) -> Arc<dyn AuthCache + Send + Sync> {
    use axum_oidc_client::authentication::redis;

    Arc::new(redis::AuthCache::new(&args.redis_url, args.cache_ttl).expect("invalid REDIS_URL"))
}

// ─── PostgreSQL-only: SQL cache ───────────────────────────────────────────────

/// Build a **PostgreSQL-only** [`AuthCache`] backed by a `SqlAuthCache`.
///
/// Active when `cache-pg` is enabled **without** `cache-l1` or `cache-mysql`.
/// Requires a running PostgreSQL server (≥ 12, tested with 18).
///
/// Schema initialisation (`CREATE TABLE IF NOT EXISTS`) is performed
/// immediately after the pool is created so the table is always present on
/// startup without a separate migration step.
#[cfg(all(
    not(feature = "cache-hiqlite"),
    feature = "cache-pg",
    not(feature = "cache-l1"),
    not(feature = "cache-mysql"),
))]
async fn build_auth_cache(args: &Args) -> Arc<dyn AuthCache + Send + Sync> {
    use axum_oidc_client::authentication::sql_cache::{SqlAuthCache, SqlCacheConfig};

    let mut config = SqlCacheConfig::default();
    config.connection_string = args.pg_url.clone();
    config.max_connections = args.pg_max_connections;
    config.cleanup_interval_sec = args.pg_cleanup_interval_sec;

    let cache = SqlAuthCache::new(config)
        .await
        .expect("failed to connect to PostgreSQL for cache");
    cache
        .init_schema()
        .await
        .expect("failed to initialise PostgreSQL cache schema");

    Arc::new(cache)
}

// ─── Two-tier: Moka L1 + PostgreSQL L2 ───────────────────────────────────────

/// Build a **two-tier** [`AuthCache`] (Moka L1 in front of PostgreSQL L2).
///
/// Active when both `cache-l1` **and** `cache-pg` features are enabled
/// (i.e. when `cache-l1-pg` is selected) and `cache-mysql` is **not** enabled.
///
/// Read path:  L1 → on miss → PostgreSQL → populate L1.
/// Write path: PostgreSQL first (source of truth), then L1.
///
/// This is the recommended production configuration when you want
/// low-latency reads (served from the in-process Moka cache) with
/// durable, crash-safe storage in PostgreSQL.
#[cfg(all(
    not(feature = "cache-hiqlite"),
    feature = "cache-l1",
    feature = "cache-pg",
    not(feature = "cache-mysql"),
))]
async fn build_auth_cache(args: &Args) -> Arc<dyn AuthCache + Send + Sync> {
    use axum_oidc_client::authentication::moka::{TwoTierAuthCache, config::TwoTierCacheConfig};
    use axum_oidc_client::authentication::sql_cache::{SqlAuthCache, SqlCacheConfig};

    let mut pg_config = SqlCacheConfig::default();
    pg_config.connection_string = args.pg_url.clone();
    pg_config.max_connections = args.pg_max_connections;
    pg_config.cleanup_interval_sec = args.pg_cleanup_interval_sec;

    let pg = SqlAuthCache::new(pg_config)
        .await
        .expect("failed to connect to PostgreSQL for two-tier cache");
    pg.init_schema()
        .await
        .expect("failed to initialise PostgreSQL cache schema");

    let pg_l2: Arc<dyn AuthCache + Send + Sync> = Arc::new(pg);

    let l1_config = TwoTierCacheConfig {
        l1_max_capacity: args.l1_max_capacity,
        l1_ttl_sec: args.pg_l1_ttl_sec,
        l1_time_to_idle_sec: args.l1_time_to_idle_sec,
        enable_l1: true,
    };

    Arc::new(
        TwoTierAuthCache::new(Some(pg_l2), l1_config)
            .expect("failed to build two-tier cache (Moka L1 + PostgreSQL L2)"),
    )
}

// ─── MySQL-only: SQL cache ────────────────────────────────────────────────────

/// Build a **MySQL-only** [`AuthCache`] backed by a `SqlAuthCache`.
///
/// Active when `cache-mysql` is enabled **without** `cache-l1` or `cache-pg`.
/// Requires a running MySQL (≥ 8.0) or MariaDB (≥ 10.6) server.
///
/// Schema initialisation (`CREATE TABLE IF NOT EXISTS`) is performed
/// immediately after the pool is created.  The `oidc_cache` table uses
/// `ENGINE=InnoDB` with `utf8mb4` charset and a `BIGINT expires_at` column
/// for Unix-timestamp-based TTL management.
///
/// Unlike PostgreSQL's MVCC dead-tuple model, InnoDB reclaims deleted row
/// space via its background **purge thread** automatically, so no scheduled
/// maintenance is needed; `make mysql-optimize` runs `OPTIMIZE TABLE` and
/// `ANALYZE TABLE` on demand.
#[cfg(all(
    not(feature = "cache-hiqlite"),
    feature = "cache-mysql",
    not(feature = "cache-l1"),
    not(feature = "cache-pg"),
))]
async fn build_auth_cache(args: &Args) -> Arc<dyn AuthCache + Send + Sync> {
    use axum_oidc_client::authentication::sql_cache::{SqlAuthCache, SqlCacheConfig};

    let mut config = SqlCacheConfig::default();
    config.connection_string = args.mysql_url.clone();
    config.max_connections = args.mysql_max_connections;
    config.cleanup_interval_sec = args.mysql_cleanup_interval_sec;

    let cache = SqlAuthCache::new(config)
        .await
        .expect("failed to connect to MySQL for cache");
    cache
        .init_schema()
        .await
        .expect("failed to initialise MySQL cache schema");

    Arc::new(cache)
}

// ─── Two-tier: Moka L1 + MySQL L2 ────────────────────────────────────────────

/// Build a **two-tier** [`AuthCache`] (Moka L1 in front of MySQL L2).
///
/// Active when both `cache-l1` **and** `cache-mysql` features are enabled
/// (i.e. when `cache-l1-mysql` is selected) and `cache-pg` is **not** enabled.
///
/// Read path:  L1 → on miss → MySQL → populate L1.
/// Write path: MySQL first (source of truth), then L1.
///
/// The Moka L1 layer absorbs the majority of repeated session reads so that
/// MySQL sees only cold-miss and write traffic.  This significantly reduces
/// connection pool pressure on the database while retaining shared,
/// persistent state across application restarts.
#[cfg(all(
    not(feature = "cache-hiqlite"),
    feature = "cache-l1",
    feature = "cache-mysql",
    not(feature = "cache-pg"),
))]
async fn build_auth_cache(args: &Args) -> Arc<dyn AuthCache + Send + Sync> {
    use axum_oidc_client::authentication::moka::{TwoTierAuthCache, config::TwoTierCacheConfig};
    use axum_oidc_client::authentication::sql_cache::{SqlAuthCache, SqlCacheConfig};

    let mut mysql_config = SqlCacheConfig::default();
    mysql_config.connection_string = args.mysql_url.clone();
    mysql_config.max_connections = args.mysql_max_connections;
    mysql_config.cleanup_interval_sec = args.mysql_cleanup_interval_sec;

    let mysql = SqlAuthCache::new(mysql_config)
        .await
        .expect("failed to connect to MySQL for two-tier cache");
    mysql
        .init_schema()
        .await
        .expect("failed to initialise MySQL cache schema");

    let mysql_l2: Arc<dyn AuthCache + Send + Sync> = Arc::new(mysql);

    let l1_config = TwoTierCacheConfig {
        l1_max_capacity: args.l1_max_capacity,
        l1_ttl_sec: args.mysql_l1_ttl_sec,
        l1_time_to_idle_sec: args.l1_time_to_idle_sec,
        enable_l1: true,
    };

    Arc::new(
        TwoTierAuthCache::new(Some(mysql_l2), l1_config)
            .expect("failed to build two-tier cache (Moka L1 + MySQL L2)"),
    )
}

// ─── SQLite-only: SQL cache ───────────────────────────────────────────────────

/// Build a **SQLite-only** [`AuthCache`] backed by a `SqlAuthCache`.
///
/// Active when `cache-sqlite` is enabled **without** `cache-l1`, `cache-pg`,
/// or `cache-mysql`.  No external server is required — SQLite stores data in a
/// local file (or in `:memory:` for testing).
///
/// Schema initialisation (`CREATE TABLE IF NOT EXISTS`) is performed
/// immediately after the pool is created.
///
/// SQLite supports only one writer at a time (WAL mode allows concurrent
/// reads), so keep `sqlite_max_connections` low (≤ 5).  The connection URL
/// can point to a file path (`sqlite:///path/to/cache.db`) or use the special
/// `:memory:` database (`sqlite://:memory:`).
#[cfg(all(
    not(feature = "cache-hiqlite"),
    feature = "cache-sqlite",
    not(feature = "cache-l1"),
    not(feature = "cache-pg"),
    not(feature = "cache-mysql"),
))]
async fn build_auth_cache(args: &Args) -> Arc<dyn AuthCache + Send + Sync> {
    use axum_oidc_client::authentication::sql_cache::{SqlAuthCache, SqlCacheConfig};

    let mut config = SqlCacheConfig::default();
    config.connection_string = args.sqlite_url.clone();
    config.max_connections = args.sqlite_max_connections;
    config.cleanup_interval_sec = args.sqlite_cleanup_interval_sec;

    let cache = SqlAuthCache::new(config)
        .await
        .expect("failed to connect to SQLite for cache");
    cache
        .init_schema()
        .await
        .expect("failed to initialise SQLite cache schema");

    Arc::new(cache)
}

// ─── Two-tier: Moka L1 + SQLite L2 ───────────────────────────────────────────

/// Build a **two-tier** [`AuthCache`] (Moka L1 in front of SQLite L2).
///
/// Active when both `cache-l1` **and** `cache-sqlite` features are enabled
/// (i.e. when `cache-l1-sqlite` is selected) and neither `cache-pg` nor
/// `cache-mysql` is enabled.
///
/// Read path:  L1 → on miss → SQLite → populate L1.
/// Write path: SQLite first (source of truth), then L1.
///
/// The Moka L1 layer is particularly valuable in front of SQLite because
/// SQLite serialises concurrent writes; absorbing reads in L1 prevents
/// contention on the single writer lock.
#[cfg(all(
    not(feature = "cache-hiqlite"),
    feature = "cache-l1",
    feature = "cache-sqlite",
    not(feature = "cache-pg"),
    not(feature = "cache-mysql"),
))]
async fn build_auth_cache(args: &Args) -> Arc<dyn AuthCache + Send + Sync> {
    use axum_oidc_client::authentication::moka::{TwoTierAuthCache, config::TwoTierCacheConfig};
    use axum_oidc_client::authentication::sql_cache::{SqlAuthCache, SqlCacheConfig};

    let mut sqlite_config = SqlCacheConfig::default();
    sqlite_config.connection_string = args.sqlite_url.clone();
    sqlite_config.max_connections = args.sqlite_max_connections;
    sqlite_config.cleanup_interval_sec = args.sqlite_cleanup_interval_sec;

    let sqlite = SqlAuthCache::new(sqlite_config)
        .await
        .expect("failed to connect to SQLite for two-tier cache");
    sqlite
        .init_schema()
        .await
        .expect("failed to initialise SQLite cache schema");

    let sqlite_l2: Arc<dyn AuthCache + Send + Sync> = Arc::new(sqlite);

    let l1_config = TwoTierCacheConfig {
        l1_max_capacity: args.l1_max_capacity,
        l1_ttl_sec: args.sqlite_l1_ttl_sec,
        l1_time_to_idle_sec: args.l1_time_to_idle_sec,
        enable_l1: true,
    };

    Arc::new(
        TwoTierAuthCache::new(Some(sqlite_l2), l1_config)
            .expect("failed to build two-tier cache (Moka L1 + SQLite L2)"),
    )
}

// ─── Hiqlite (L2-only, or two-tier with Moka L1) ─────────────────────────────

/// The configuration of the embedded, single Hiqlite node.
///
/// The node listens on the host part of each address (loopback by default:
/// a single node only talks to itself). `shutdown_delay` is zero because there
/// is no load balancer to drain, so Ctrl-C / `make stop` / `docker stop` don't
/// wait for the 9.5 s default.
#[cfg(feature = "cache-hiqlite")]
pub fn hiqlite_node_config(args: &Args) -> hiqlite::NodeConfig {
    fn host(addr: &str) -> String {
        addr.rsplit_once(':')
            .map_or(addr, |(host, _)| host)
            .to_string()
    }

    hiqlite::NodeConfig {
        node_id: args.hiqlite_node_id,
        nodes: vec![hiqlite::Node {
            id: args.hiqlite_node_id,
            addr_api: args.hiqlite_api_addr.clone(),
            addr_raft: args.hiqlite_raft_addr.clone(),
        }],
        listen_addr_api: host(&args.hiqlite_api_addr).into(),
        listen_addr_raft: host(&args.hiqlite_raft_addr).into(),
        data_dir: args.hiqlite_data_dir.clone().into(),
        secret_api: args.hiqlite_secret_api.clone(),
        secret_raft: args.hiqlite_secret_raft.clone(),
        shutdown_delay: std::time::Duration::ZERO,
        ..Default::default()
    }
}

/// Build a cache on an embedded Hiqlite node: Hiqlite only (`cache-hiqlite`),
/// or with a Moka L1 in front (`cache-l1-hiqlite`).
///
/// The server starts the node itself (creating the data directory), waits until
/// its database is ready, and hands the client to `HiqliteAuthCache`, which
/// creates the cache table if it doesn't exist. Sessions are kept on disk, so
/// they survive a restart.
#[cfg(feature = "cache-hiqlite")]
pub async fn build_cache(args: &Args) -> BuiltCache {
    use oidc_session_hiqlite_cache::{HiqliteAuthCache, HiqliteCacheConfig};

    std::fs::create_dir_all(&args.hiqlite_data_dir).expect("failed to create HIQLITE_DATA_DIR");
    let client = hiqlite::start_node(hiqlite_node_config(args))
        .await
        .expect("failed to start the Hiqlite node");
    client.wait_until_healthy_db().await;

    let config = HiqliteCacheConfig {
        session_ttl_sec: args.hiqlite_session_ttl_sec,
        cleanup_interval_sec: args.hiqlite_cleanup_interval_sec,
        ..HiqliteCacheConfig::default()
    };
    let hiqlite = Arc::new(
        HiqliteAuthCache::new(client, config)
            .await
            .expect("failed to set up the Hiqlite cache"),
    );

    #[cfg(not(feature = "cache-l1"))]
    let cache: Arc<dyn AuthCache + Send + Sync> = hiqlite.clone();

    #[cfg(feature = "cache-l1")]
    let cache: Arc<dyn AuthCache + Send + Sync> = {
        use axum_oidc_client::authentication::moka::{TwoTierAuthCache, config::TwoTierCacheConfig};

        let l1_config = TwoTierCacheConfig {
            l1_max_capacity: args.l1_max_capacity,
            l1_ttl_sec: args.hiqlite_l1_ttl_sec,
            l1_time_to_idle_sec: args.l1_time_to_idle_sec,
            enable_l1: true,
        };
        Arc::new(
            TwoTierAuthCache::new(Some(hiqlite.clone()), l1_config)
                .expect("failed to build two-tier cache (Moka L1 + Hiqlite L2)"),
        )
    };

    BuiltCache { cache, hiqlite }
}

#[cfg(all(test, feature = "cache-hiqlite"))]
mod hiqlite_tests {
    use super::*;
    use axum_oidc_client::auth_session::AuthSession;
    use clap::Parser;
    use time::OffsetDateTime;

    const SECRET: &str = "www-server-test-hiqlite-secret";

    /// Two free local ports (bound once to let the OS pick, then released).
    fn free_ports() -> (u16, u16) {
        let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        (a.local_addr().unwrap().port(), b.local_addr().unwrap().port())
    }

    fn args(data_dir: &std::path::Path, api_port: u16, raft_port: u16) -> Args {
        let data_dir = data_dir.to_string_lossy().into_owned();
        let api = format!("127.0.0.1:{api_port}");
        let raft = format!("127.0.0.1:{raft_port}");
        Args::try_parse_from([
            "www-server",
            "--client-id",
            "client",
            "--client-secret",
            "secret",
            "--authorization-endpoint",
            "https://idp.example.com/authorize",
            "--token-endpoint",
            "https://idp.example.com/token",
            "--private-cookie-key",
            "www-server-test-cookie-key-at-least-32-bytes",
            "--hiqlite-data-dir",
            &data_dir,
            "--hiqlite-node-id",
            "1",
            "--hiqlite-api-addr",
            &api,
            "--hiqlite-raft-addr",
            &raft,
            "--hiqlite-secret-api",
            SECRET,
            "--hiqlite-secret-raft",
            SECRET,
        ])
        .expect("valid arguments")
    }

    fn session(token: &str) -> AuthSession {
        AuthSession {
            id_token: Some("id".to_string()),
            access_token: token.to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: Some("refresh".to_string()),
            scope: Some("openid".to_string()),
            expires: Some(OffsetDateTime::from_unix_timestamp(2_000_000_000).unwrap()),
        }
    }

    #[test]
    fn the_node_config_comes_from_the_arguments() {
        let dir = tempfile::tempdir().unwrap();
        let config = hiqlite_node_config(&args(dir.path(), 18210, 18211));

        assert_eq!(config.node_id, 1);
        assert_eq!(config.nodes.len(), 1);
        assert_eq!(config.nodes[0].id, 1);
        assert_eq!(config.nodes[0].addr_api, "127.0.0.1:18210");
        assert_eq!(config.nodes[0].addr_raft, "127.0.0.1:18211");
        // The node listens on the host part only; Hiqlite adds the port.
        assert_eq!(config.listen_addr_api, "127.0.0.1");
        assert_eq!(config.listen_addr_raft, "127.0.0.1");
        assert_eq!(config.data_dir, dir.path().to_string_lossy());
        assert_eq!(config.secret_api, SECRET);
        assert_eq!(config.secret_raft, SECRET);
        assert_eq!(config.shutdown_delay, std::time::Duration::ZERO);
    }

    /// Store, read and remove through the built cache; a session written before
    /// a clean shutdown is still there after the node restarts on the same data.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_cache_works_and_keeps_sessions_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("hiqlite"); // created by build_cache
        let (api_port, raft_port) = free_ports();
        let args = args(&data_dir, api_port, raft_port);

        let built = build_cache(&args).await;
        let cache = built.cache.clone();

        cache.set_code_verifier("state", "verifier").await.unwrap();
        assert_eq!(
            cache.take_code_verifier("state").await.unwrap().as_deref(),
            Some("verifier")
        );
        assert_eq!(cache.take_code_verifier("state").await.unwrap(), None);

        cache.set_auth_session("gone", session("a")).await.unwrap();
        cache.invalidate_auth_session("gone").await.unwrap();
        assert!(cache.get_auth_session("gone").await.unwrap().is_none());

        cache.set_auth_session("kept", session("b")).await.unwrap();
        drop(cache);
        built.shutdown().await;

        let built = build_cache(&args).await;
        let kept = built.cache.get_auth_session("kept").await.unwrap();
        assert_eq!(kept.map(|s| s.access_token).as_deref(), Some("b"));
        built.shutdown().await;
    }
}
