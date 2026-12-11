//! SQL database cache backend (PostgreSQL, MySQL/MariaDB, SQLite) for OIDC sessions.
//!
//! This crate provides [`SqlAuthCache`], an [`AuthCache`]
//! implementation backed by a SQL database via [`sqlx`].  Three database engines
//! are supported, each selected via a Cargo feature flag:
//!
//! | Feature                | Database              |
//! |------------------------|-----------------------|
//! | `postgres`             | PostgreSQL            |
//! | `mysql`                | MySQL / MariaDB       |
//! | `sqlite`               | SQLite                |
//!
//! Exactly one of these features must be enabled at a time.  Enabling more than
//! one is allowed (e.g. for tests) but only one pool type can be used per
//! [`SqlAuthCache`] instance.
//!
//! # Quick start
//!
//! ```rust,no_run
//! # #[cfg(feature = "sqlite")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use std::sync::Arc;
//! use oidc_session_sqlx_cache::{SqlAuthCache, SqlCacheConfig};
//!
//! // `SqlCacheConfig` is `#[non_exhaustive]`: start from `default()` and assign.
//! let mut config = SqlCacheConfig::default();
//! config.connection_string = "sqlite://cache.db".to_string();
//!
//! let cache = Arc::new(SqlAuthCache::new(config).await?);
//! cache.init_schema().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Schema
//!
//! [`SqlAuthCache::init_schema`] creates the following table (name is
//! configurable via [`SqlCacheConfig::table_name`]):
//!
//! ```sql
//! -- PostgreSQL
//! CREATE UNLOGGED TABLE IF NOT EXISTS oidc_cache (
//!     cache_key   VARCHAR(255) PRIMARY KEY,
//!     cache_value TEXT         NOT NULL,
//!     expires_at  BIGINT       NOT NULL
//! );
//! CREATE INDEX IF NOT EXISTS idx_oidc_cache_expires ON oidc_cache (expires_at);
//!
//! -- MySQL / MariaDB
//! CREATE TABLE IF NOT EXISTS oidc_cache (
//!     cache_key   VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
//!     cache_value MEDIUMTEXT NOT NULL,
//!     expires_at  BIGINT     NOT NULL,
//!     PRIMARY KEY (cache_key)
//! ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
//! CREATE INDEX idx_oidc_cache_expires ON oidc_cache (expires_at);
//!
//! -- SQLite
//! CREATE TABLE IF NOT EXISTS oidc_cache (
//!     cache_key   TEXT    NOT NULL PRIMARY KEY,
//!     cache_value TEXT    NOT NULL,
//!     expires_at  INTEGER NOT NULL
//! );
//! CREATE INDEX IF NOT EXISTS idx_oidc_cache_expires ON oidc_cache (expires_at);
//! ```
//!
//! `cache_key` uses the binary `utf8mb4_bin` collation on MySQL/MariaDB so
//! keys differing only in case do not collide; see
//! [`SqlAuthCache::init_schema`] for the `ALTER TABLE` to run on existing
//! deployments.
//!
//! The PostgreSQL table is declared `UNLOGGED` because it holds ephemeral
//! cache data (PKCE code verifiers and auth sessions) that does not need to
//! survive a crash.  `UNLOGGED` tables bypass WAL writes, giving higher write
//! throughput and lower I/O at the cost of the table being truncated on crash
//! recovery — an acceptable trade-off for a cache.
//!
//! # Key prefixes
//!
//! | Prefix       | Entry type              |
//! |--------------|-------------------------|
//! | `cv:`        | PKCE code verifiers     |
//! | `session:`   | Auth sessions (JSON)    |
//!
//! # TTL management
//!
//! Rows carry an `expires_at` Unix timestamp (seconds since the epoch).
//! Reads filter out expired entries with `AND expires_at > <now>` so stale
//! data is never returned even before the background cleanup task removes it
//! (lazy deletion).  A background Tokio task spawned by [`SqlAuthCache::new`]
//! periodically deletes expired rows in bounded batches to reclaim storage.
//!
//! # PostgreSQL: VACUUM after bulk deletes
//!
//! PostgreSQL uses MVCC (Multi-Version Concurrency Control): a `DELETE`
//! statement does not immediately free disk pages — it marks rows as "dead"
//! tuples that are reclaimed only when a `VACUUM` pass runs over the table.
//! On a high-churn cache table this can cause the table to bloat if dead
//! tuples accumulate faster than `autovacuum` reclaims them.
//!
//! **Autovacuum** (enabled by default in all modern PostgreSQL installations)
//! will eventually reclaim dead tuples automatically, but for a dedicated
//! cache table with high write/delete throughput it is good practice to:
//!
//! 1. **Tune `autovacuum` aggressively** for the cache table so it triggers
//!    more often than on regular tables.  Let [`SqlAuthCache::init_schema`]
//!    do it by setting the optional
//!    [`SqlCacheConfig::postgres_autovacuum`] (see [`PostgresAutovacuum`]):
//!
//!    ```rust
//!    # // The crate is empty without a driver feature (`cargo test --workspace`).
//!    # #[cfg(not(any(feature = "postgres", feature = "mysql", feature = "sqlite")))]
//!    # fn main() {}
//!    # #[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
//!    # fn main() {
//!    use oidc_session_sqlx_cache::{PostgresAutovacuum, SqlCacheConfig};
//!
//!    let mut config = SqlCacheConfig::default();
//!    config.connection_string = "postgresql://user:pass@localhost/mydb".to_string();
//!    // Vacuum / analyze after 1 % of the rows change, 2 ms cost delay.
//!    config.postgres_autovacuum = Some(PostgresAutovacuum::aggressive());
//!    # assert!(config.postgres_autovacuum.is_some());
//!    # }
//!    ```
//!
//!    `init_schema` then runs an idempotent `ALTER TABLE ... SET (...)`
//!    (also on a table that already exists).  The setting is optional and
//!    PostgreSQL-only; without it the table keeps the server defaults.  The
//!    equivalent by hand, if you prefer to manage it outside the application:
//!
//!    ```sql
//!    -- Run once after creating the table (idempotent — safe to re-apply).
//!    ALTER TABLE oidc_cache SET (
//!        autovacuum_vacuum_scale_factor  = 0.01,  -- vacuum after 1 % of rows change (default 20 %)
//!        autovacuum_analyze_scale_factor = 0.01,  -- analyze after 1 % of rows change
//!        autovacuum_vacuum_cost_delay    = 2       -- ms; lower = faster vacuum, more I/O
//!    );
//!    ```
//!
//! 2. **Schedule a manual `VACUUM`** outside peak hours to keep the table
//!    lean, especially after large expiry waves (e.g. after a mass logout):
//!
//!    ```sql
//!    -- Reclaim dead tuples without locking the table (safe for production).
//!    VACUUM oidc_cache;
//!
//!    -- Also update planner statistics in the same pass.
//!    VACUUM ANALYZE oidc_cache;
//!
//!    -- Full rewrite — reclaims the most space but takes an exclusive lock.
//!    -- Only use during a maintenance window with no live traffic.
//!    VACUUM FULL oidc_cache;
//!    ```
//!
//!    A typical cron entry (runs `VACUUM ANALYZE` every night at 03:00):
//!
//!    ```text
//!    0 3 * * *  psql -U myuser -d mydb -c "VACUUM ANALYZE oidc_cache;"
//!    ```
//!
//!    Or using `pg_cron` (the PostgreSQL scheduler extension) entirely inside
//!    the database — no external cron job required:
//!
//!    ```sql
//!    -- Install pg_cron once per database cluster (superuser required).
//!    CREATE EXTENSION IF NOT EXISTS pg_cron;
//!
//!    -- Schedule VACUUM ANALYZE every night at 03:00 server time.
//!    SELECT cron.schedule(
//!        'vacuum-oidc-cache',          -- job name (unique)
//!        '0 3 * * *',                  -- cron expression
//!        'VACUUM ANALYZE oidc_cache'   -- SQL to run
//!    );
//!
//!    -- List scheduled jobs.
//!    SELECT * FROM cron.job;
//!
//!    -- Remove the job if no longer needed.
//!    SELECT cron.unschedule('vacuum-oidc-cache');
//!    ```
//!
//! > **Note:** Because the cache table is declared `UNLOGGED`, PostgreSQL
//! > already skips WAL writes for all DML.  `VACUUM` itself is not WAL-logged
//! > either, so the combination of `UNLOGGED` + regular `VACUUM` gives the
//! > best trade-off between write performance, storage efficiency, and query
//! > planner accuracy.
//!
//! # MySQL / MariaDB: no `VACUUM` equivalent needed
//!
//! InnoDB removes deleted row versions in the background (purge threads), so
//! there is nothing to schedule and no per-table setting to tune.  Space freed
//! by deleted rows is reused by later inserts, so the table file settles at
//! about the size of the peak number of live rows and stops growing.  What it
//! does not do is shrink after an unusual spike (for example a mass login
//! followed by mass expiry).  If disk usage after such a spike matters, run
//! `OPTIMIZE TABLE oidc_cache` occasionally, from a maintenance window or a
//! cron job.  For InnoDB it is mapped to `ALTER TABLE ... FORCE`, which
//! rebuilds the table (online, with only brief exclusive locks) and, with
//! `innodb_file_per_table` enabled, returns space to the operating system.
//! This crate never runs it for you: a rebuild is extra I/O that belongs in
//! the operator's schedule.  See the MySQL manual's `OPTIMIZE TABLE` page
//! (MariaDB behaves similarly; check its documentation for your version).

// Without a database feature there is nothing to build; the crate is empty
// instead of failing, so `cargo check --workspace` still works.
#![cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]

pub mod autovacuum;
pub mod cleanup;
pub mod queries;

pub use autovacuum::PostgresAutovacuum;

use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use tokio_util::sync::CancellationToken;

use oidc_session_core::cache::AuthCache;
use oidc_session_core::errors::Error;
use oidc_session_core::session::AuthSession;

/// Marks a dynamically built SQL string as safe to execute.
///
/// The only interpolated value is the table name from [`SqlCacheConfig`], which
/// is application configuration rather than request input.
fn safe_sql(sql: &str) -> sqlx::AssertSqlSafe<String> {
    sqlx::AssertSqlSafe(sql.to_owned())
}

// ─── Key helpers ──────────────────────────────────────────────────────────────

#[inline]
fn cv_key(challenge_state: &str) -> String {
    format!("cv:{challenge_state}")
}

#[inline]
fn session_key(session_id: &str) -> String {
    format!("session:{session_id}")
}

// ─── Configuration ────────────────────────────────────────────────────────────

/// Configuration for [`SqlAuthCache`].
///
/// Build with `Default::default()` and then customise fields as needed.
///
/// The struct is `#[non_exhaustive]` so that new optional fields can be added
/// without breaking callers. Outside this crate it therefore cannot be built
/// with a struct expression (`SqlCacheConfig { .., ..Default::default() }` does
/// not compile): assign the fields on a `default()` value instead.
///
/// # Example
///
/// ```rust
/// use oidc_session_sqlx_cache::SqlCacheConfig;
///
/// let mut config = SqlCacheConfig::default();
/// config.connection_string = "sqlite://:memory:".to_string();
/// config.max_connections = 5;
/// config.cleanup_interval_sec = 60;
/// ```
///
/// A struct expression does not compile outside this crate (this doctest pins
/// that, so the type cannot silently stop being `#[non_exhaustive]`):
///
/// ```rust,compile_fail,E0639
/// use oidc_session_sqlx_cache::SqlCacheConfig;
///
/// let _config = SqlCacheConfig {
///     connection_string: "sqlite://:memory:".to_string(),
///     ..Default::default()
/// };
/// ```
///
/// `connection_string` (which usually holds the database password) is redacted
/// in the `Debug` output.
#[derive(Clone)]
#[non_exhaustive]
pub struct SqlCacheConfig {
    /// Database connection URL.
    ///
    /// - PostgreSQL: `postgresql://user:pass@host/dbname`
    /// - MySQL:      `mysql://user:pass@host/dbname`
    /// - SQLite:     `sqlite://path/to/file.db` or `sqlite://:memory:`
    ///
    /// **Required** – there is no default value; `Default::default()` leaves
    /// this as an empty string which will cause [`SqlAuthCache::new`] to fail.
    pub connection_string: String,

    /// Maximum number of connections in the pool.
    ///
    /// For SQLite, keep this low (≤ 5) because SQLite supports only one writer
    /// at a time.  Default: `20`.
    pub max_connections: u32,

    /// Minimum number of idle connections kept alive in the pool.
    ///
    /// Default: `2`.
    pub min_connections: u32,

    /// How long (in seconds) the background cleanup task sleeps between
    /// sweeps.  Default: `300` (5 minutes).
    pub cleanup_interval_sec: u64,

    /// Name of the cache table.  Change this if `oidc_cache` conflicts with an
    /// existing table in your database.  Default: `"oidc_cache"`.
    pub table_name: String,

    /// Maximum time (in seconds) to wait when acquiring a connection from the
    /// pool before returning an error.  Default: `30`.
    pub acquire_timeout_sec: u64,

    /// Default TTL (in seconds) applied when storing a code verifier.
    ///
    /// Code verifiers are short-lived single-use values; the default of 60 s
    /// matches the typical OAuth PKCE round-trip window.  Default: `60`.
    pub code_verifier_ttl_sec: i64,

    /// TTL (in seconds) of a newly stored auth session, the SQL equivalent of
    /// Redis' `ttl_sec`. The authentication layer sets the session's lifetime
    /// to `session_max_age` at login and slides it forward on every request, so
    /// this value only applies until then. Default: `3600`.
    pub session_ttl_sec: i64,

    /// Per-table autovacuum storage parameters for the PostgreSQL cache table
    /// (see [`PostgresAutovacuum`]).
    ///
    /// Optional: `None` (the default) leaves the table's autovacuum settings
    /// untouched. When set, [`SqlAuthCache::init_schema`] applies them with an
    /// idempotent `ALTER TABLE ... SET (...)`, which needs ownership of the
    /// table (the role that creates it has it). Ignored on MySQL and SQLite.
    /// Default: `None`.
    pub postgres_autovacuum: Option<PostgresAutovacuum>,
}

impl Default for SqlCacheConfig {
    fn default() -> Self {
        Self {
            connection_string: String::new(),
            max_connections: 20,
            min_connections: 2,
            cleanup_interval_sec: 300,
            table_name: "oidc_cache".to_string(),
            acquire_timeout_sec: 30,
            code_verifier_ttl_sec: 60,
            session_ttl_sec: 3600,
            postgres_autovacuum: None,
        }
    }
}

// ─── Internal pool enum ───────────────────────────────────────────────────────

/// Wraps the database-specific `sqlx` pool in a single enum so `SqlAuthCache`
/// can be generic over the three supported backends without generics pollution
/// in the public API.
enum Pool {
    #[cfg(feature = "postgres")]
    Postgres(sqlx::Pool<sqlx::Postgres>),

    #[cfg(feature = "mysql")]
    MySql(sqlx::Pool<sqlx::MySql>),

    #[cfg(feature = "sqlite")]
    Sqlite(sqlx::Pool<sqlx::Sqlite>),
}

// ─── SqlAuthCache ─────────────────────────────────────────────────────────────

/// SQL-backed [`AuthCache`] implementation.
///
/// Supports PostgreSQL, MySQL/MariaDB, and SQLite via `sqlx`.  Select the
/// backend by enabling exactly one of the `postgres`, `mysql` or `sqlite` Cargo features.
///
/// Use [`SqlAuthCache::new`] to construct the cache and
/// [`SqlAuthCache::init_schema`] to create the cache table and index.
///
/// The background cleanup task is started automatically in [`SqlAuthCache::new`]
/// and can be gracefully stopped by calling [`SqlAuthCache::shutdown`]. It is
/// also stopped when the cache is dropped.
pub struct SqlAuthCache {
    pool: Arc<Pool>,
    config: SqlCacheConfig,
    /// Token used to signal the background cleanup task to stop.
    shutdown_token: CancellationToken,
    /// Handle to the background cleanup task, joined by `shutdown`.
    cleanup_handle: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for SqlAuthCache {
    fn drop(&mut self) {
        // Stop the cleanup task so it does not outlive the cache (and keep its
        // pool connections open).
        self.shutdown_token.cancel();
    }
}

/// Check that `table_name` is a plain SQL identifier, optionally qualified by
/// a schema (`schema.table`). It is interpolated into SQL statements, so
/// anything else is rejected.
fn validate_table_name(table_name: &str) -> Result<(), Error> {
    let is_identifier = |part: &str| {
        let mut chars = part.chars();
        matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
            && part.len() <= 63
    };
    let parts: Vec<&str> = table_name.split('.').collect();
    if parts.len() > 2 || !parts.iter().all(|part| is_identifier(part)) {
        return Err(Error::CacheError(format!(
            "invalid SqlCacheConfig.table_name '{table_name}': expected an identifier \
             ([A-Za-z_][A-Za-z0-9_]*), optionally schema-qualified"
        )));
    }
    Ok(())
}

/// Name of the `expires_at` index for `table_name` (dots replaced so that a
/// schema-qualified table yields a valid identifier).
fn index_name(table_name: &str) -> String {
    format!("idx_{}_expires", table_name.replace('.', "_"))
}

/// Maximum length of a SQL identifier (MySQL/MariaDB limit).
const MAX_IDENTIFIER_LEN: usize = 64;

/// Check that `table_name` and the index name derived from it fit within the
/// SQL identifier length limit.
///
/// `validate_table_name` bounds each part to 63 bytes, but a schema-qualified
/// name can still produce an index name longer than 64 bytes, which makes
/// schema setup fail with an opaque error.
fn validate_identifiers(table_name: &str) -> Result<(), Error> {
    if table_name.len() > MAX_IDENTIFIER_LEN {
        return Err(Error::InvalidConfiguration(format!(
            "SqlCacheConfig.table_name '{table_name}' is {} bytes; the maximum is {MAX_IDENTIFIER_LEN}",
            table_name.len()
        )));
    }

    let index = index_name(table_name);
    if index.len() > MAX_IDENTIFIER_LEN {
        return Err(Error::InvalidConfiguration(format!(
            "index name '{index}' derived from SqlCacheConfig.table_name '{table_name}' is {} bytes; the maximum is {MAX_IDENTIFIER_LEN}",
            index.len()
        )));
    }

    Ok(())
}

/// `CREATE TABLE` statement for the MySQL/MariaDB backend.
///
/// `cache_key` uses the binary `utf8mb4_bin` collation so that keys differing
/// only in case (`session.ABC` vs `session.abc`) do not collide.  The table
/// default charset stays `utf8mb4`.
#[cfg(feature = "mysql")]
fn mysql_create_table(table: &str) -> String {
    format!(
        "CREATE TABLE IF NOT EXISTS {table} (\
            cache_key   VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, \
            cache_value MEDIUMTEXT                                            NOT NULL, \
            expires_at  BIGINT                                                NOT NULL, \
            PRIMARY KEY (cache_key)\
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
    )
}

impl std::fmt::Debug for SqlCacheConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlCacheConfig")
            .field("connection_string", &oidc_session_core::redact::Redacted)
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("cleanup_interval_sec", &self.cleanup_interval_sec)
            .field("table_name", &self.table_name)
            .field("acquire_timeout_sec", &self.acquire_timeout_sec)
            .field("code_verifier_ttl_sec", &self.code_verifier_ttl_sec)
            .field("session_ttl_sec", &self.session_ttl_sec)
            .field("postgres_autovacuum", &self.postgres_autovacuum)
            .finish()
    }
}

impl std::fmt::Debug for SqlAuthCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlAuthCache")
            .field("table_name", &self.config.table_name)
            .field("max_connections", &self.config.max_connections)
            .field("cleanup_interval_sec", &self.config.cleanup_interval_sec)
            .finish_non_exhaustive()
    }
}

impl SqlAuthCache {
    /// Creates a new [`SqlAuthCache`] and starts the background cleanup task.
    ///
    /// The database feature flag determines which pool type is created:
    /// - `postgres` → `sqlx::PgPool`
    /// - `mysql`    → `sqlx::MySqlPool`
    /// - `sqlite`   → `sqlx::SqlitePool`
    ///
    /// # Errors
    ///
    /// Returns [`Error::CacheError`] if:
    /// - The connection string is empty or invalid.
    /// - The pool cannot be established within `acquire_timeout_sec`.
    /// - No SQL cache feature flag is enabled.
    ///
    /// Returns [`Error::InvalidConfiguration`] when `table_name` is not a valid
    /// identifier, the derived index name exceeds 64 bytes,
    /// `code_verifier_ttl_sec` / `session_ttl_sec` is not positive, or
    /// `postgres_autovacuum` holds a value PostgreSQL would reject (checked on
    /// every backend, so a config is valid or not regardless of the database).
    pub async fn new(config: SqlCacheConfig) -> Result<Self, Error> {
        if config.connection_string.is_empty() {
            return Err(Error::CacheError(
                "SqlCacheConfig.connection_string must not be empty".to_string(),
            ));
        }
        if config.cleanup_interval_sec == 0 {
            return Err(Error::CacheError(
                "SqlCacheConfig.cleanup_interval_sec must be at least 1".to_string(),
            ));
        }
        validate_table_name(&config.table_name)?;
        validate_identifiers(&config.table_name)?;
        if config.code_verifier_ttl_sec <= 0 {
            return Err(Error::InvalidConfiguration(
                "SqlCacheConfig.code_verifier_ttl_sec must be greater than zero".to_string(),
            ));
        }
        if config.session_ttl_sec <= 0 {
            return Err(Error::InvalidConfiguration(
                "SqlCacheConfig.session_ttl_sec must be greater than zero".to_string(),
            ));
        }
        if let Some(autovacuum) = &config.postgres_autovacuum {
            autovacuum.validate()?;
        }

        let shutdown_token = CancellationToken::new();

        let (pool, cleanup_handle) =
            Self::build_pool_and_cleanup(&config, shutdown_token.clone()).await?;

        Ok(Self {
            pool: Arc::new(pool),
            config,
            shutdown_token,
            cleanup_handle: tokio::sync::Mutex::new(Some(cleanup_handle)),
        })
    }

    /// Creates the cache table and index in the database.
    ///
    /// This is idempotent — it uses `CREATE UNLOGGED TABLE IF NOT EXISTS` (PostgreSQL)
    /// or `CREATE TABLE IF NOT EXISTS` (MySQL/MariaDB, SQLite) and
    /// `CREATE INDEX IF NOT EXISTS`, so it is safe to call on every startup.
    ///
    /// On PostgreSQL the table is declared `UNLOGGED` because the cache data
    /// (PKCE code verifiers and auth sessions) is ephemeral and does not need
    /// to survive a crash or unclean shutdown.  `UNLOGGED` tables bypass WAL
    /// writes, giving higher write throughput and lower I/O at the cost of the
    /// table being truncated on crash recovery — an acceptable trade-off for a
    /// cache.
    ///
    /// The table name is taken from [`SqlCacheConfig::table_name`], so custom
    /// names are respected correctly.
    ///
    /// PostgreSQL: when [`SqlCacheConfig::postgres_autovacuum`] is set, the
    /// per-table autovacuum parameters are applied afterwards with
    /// `ALTER TABLE ... SET (...)` (also on a table created earlier).
    ///
    /// MySQL/MariaDB: `cache_key` uses the binary `utf8mb4_bin` collation so
    /// keys differing only in case do not collide. `CREATE TABLE IF NOT EXISTS`
    /// does not alter an existing table, so run
    /// `ALTER TABLE <table> MODIFY cache_key VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;`
    /// on existing deployments.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CacheError`] if the DDL statements fail.
    pub async fn init_schema(&self) -> Result<(), Error> {
        let table = &self.config.table_name;
        let index = index_name(table);

        match self.pool.as_ref() {
            #[cfg(feature = "postgres")]
            Pool::Postgres(pool) => {
                let create_table = format!(
                    "CREATE UNLOGGED TABLE IF NOT EXISTS {table} (\
                        cache_key   VARCHAR(255) PRIMARY KEY, \
                        cache_value TEXT         NOT NULL, \
                        expires_at  BIGINT       NOT NULL\
                    )"
                );
                let create_index =
                    format!("CREATE INDEX IF NOT EXISTS {index} ON {table} (expires_at)");
                sqlx::query(safe_sql(&create_table))
                    .execute(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?;
                sqlx::query(safe_sql(&create_index))
                    .execute(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?;

                // `ALTER TABLE ... SET` is idempotent and, unlike a `WITH (...)`
                // clause on `CREATE TABLE IF NOT EXISTS`, also reaches a table
                // that already exists.
                let alter_table = self
                    .config
                    .postgres_autovacuum
                    .as_ref()
                    .and_then(|autovacuum| autovacuum.alter_table_sql(table));
                if let Some(alter_table) = alter_table {
                    sqlx::query(safe_sql(&alter_table))
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }
            }

            #[cfg(feature = "mysql")]
            Pool::MySql(pool) => {
                let create_table = mysql_create_table(table);
                let create_index = format!("CREATE INDEX {index} ON {table} (expires_at)");
                sqlx::query(safe_sql(&create_table))
                    .execute(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?;
                // MySQL has no `CREATE INDEX IF NOT EXISTS`: ignore only the
                // "duplicate key name" error (1061), report anything else.
                if let Err(err) = sqlx::query(safe_sql(&create_index)).execute(pool).await {
                    let duplicate_index = err
                        .as_database_error()
                        .and_then(|db| db.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>())
                        .is_some_and(|db| db.number() == 1061);
                    if !duplicate_index {
                        return Err(Error::CacheError(err.to_string()));
                    }
                }
            }

            #[cfg(feature = "sqlite")]
            Pool::Sqlite(pool) => {
                let create_table = format!(
                    "CREATE TABLE IF NOT EXISTS {table} (\
                        cache_key   TEXT    NOT NULL PRIMARY KEY, \
                        cache_value TEXT    NOT NULL, \
                        expires_at  INTEGER NOT NULL\
                    )"
                );
                // SQLite qualifies the index name, not the table, with the schema.
                let create_index = match table.split_once('.') {
                    Some((schema, bare_table)) => format!(
                        "CREATE INDEX IF NOT EXISTS {schema}.{index} ON {bare_table} (expires_at)"
                    ),
                    None => format!("CREATE INDEX IF NOT EXISTS {index} ON {table} (expires_at)"),
                };
                sqlx::query(safe_sql(&create_table))
                    .execute(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?;
                sqlx::query(safe_sql(&create_index))
                    .execute(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?;
            }
        }
        Ok(())
    }

    /// Signals the background cleanup task to stop and awaits its completion.
    ///
    /// After calling this method the cache is still usable for reads and
    /// writes; only the periodic cleanup of expired rows stops.
    pub async fn shutdown(&self) {
        self.shutdown_token.cancel();
        if let Some(handle) = self.cleanup_handle.lock().await.take() {
            if let Err(err) = handle.await {
                tracing::warn!(error = %err, "SQL cache cleanup task ended abnormally");
            }
        }
    }

    /// Returns a reference to the configuration used to build this cache.
    pub fn config(&self) -> &SqlCacheConfig {
        &self.config
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    /// Returns the current Unix timestamp in seconds.
    #[inline]
    fn now_timestamp() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    /// Returns `now + ttl_sec` as a Unix timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfiguration`] when `ttl_sec` is not positive
    /// or the sum would overflow `i64`.
    #[inline]
    fn expires_at(ttl_sec: i64) -> Result<i64, Error> {
        if ttl_sec <= 0 {
            return Err(Error::InvalidConfiguration(format!(
                "ttl_sec must be greater than zero, got {ttl_sec}"
            )));
        }

        Self::now_timestamp().checked_add(ttl_sec).ok_or_else(|| {
            Error::InvalidConfiguration(format!("ttl_sec {ttl_sec} overflows the expiry timestamp"))
        })
    }

    /// Builds the database-specific connection pool and spawns the background
    /// cleanup task, returning both.
    async fn build_pool_and_cleanup(
        config: &SqlCacheConfig,
        token: CancellationToken,
    ) -> Result<(Pool, tokio::task::JoinHandle<()>), Error> {
        let timeout = Duration::from_secs(config.acquire_timeout_sec);

        #[cfg(feature = "postgres")]
        {
            if config.connection_string.starts_with("postgres") {
                let pool = sqlx::postgres::PgPoolOptions::new()
                    .max_connections(config.max_connections)
                    .min_connections(config.min_connections)
                    .acquire_timeout(timeout)
                    .connect(&config.connection_string)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?;

                let handle = cleanup::spawn_postgres(
                    pool.clone(),
                    config.table_name.clone(),
                    config.cleanup_interval_sec,
                    token,
                );

                return Ok((Pool::Postgres(pool), handle));
            }
        }

        #[cfg(feature = "mysql")]
        {
            if config.connection_string.starts_with("mysql") {
                let pool = sqlx::mysql::MySqlPoolOptions::new()
                    .max_connections(config.max_connections)
                    .min_connections(config.min_connections)
                    .acquire_timeout(timeout)
                    .connect(&config.connection_string)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?;

                let handle = cleanup::spawn_mysql(
                    pool.clone(),
                    config.table_name.clone(),
                    config.cleanup_interval_sec,
                    token,
                );

                return Ok((Pool::MySql(pool), handle));
            }
        }

        #[cfg(feature = "sqlite")]
        {
            if config.connection_string.starts_with("sqlite") {
                let connect_options = config
                    .connection_string
                    .parse::<sqlx::sqlite::SqliteConnectOptions>()
                    .map_err(|e| Error::CacheError(e.to_string()))?
                    .create_if_missing(true);

                let pool = sqlx::sqlite::SqlitePoolOptions::new()
                    .max_connections(config.max_connections)
                    .min_connections(config.min_connections)
                    .acquire_timeout(timeout)
                    .connect_with(connect_options)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?;

                let handle = cleanup::spawn_sqlite(
                    pool.clone(),
                    config.table_name.clone(),
                    config.cleanup_interval_sec,
                    token,
                );

                return Ok((Pool::Sqlite(pool), handle));
            }
        }

        Err(Error::CacheError(format!(
            "unsupported or unrecognised connection string scheme: '{}'. \
             Enable the matching Cargo feature (postgres, mysql or sqlite).",
            config
                .connection_string
                .split("://")
                .next()
                .unwrap_or(&config.connection_string)
        )))
    }
}

// ─── AuthCache implementation ─────────────────────────────────────────────────

impl AuthCache for SqlAuthCache {
    // ── code_verifier ─────────────────────────────────────────────────────────

    fn get_code_verifier(
        &self,
        challenge_state: &str,
    ) -> BoxFuture<'_, Result<Option<String>, Error>> {
        let key = cv_key(challenge_state);
        let table = self.config.table_name.clone();
        let pool = Arc::clone(&self.pool);

        Box::pin(async move {
            let now = SqlAuthCache::now_timestamp();

            match pool.as_ref() {
                #[cfg(feature = "postgres")]
                Pool::Postgres(pool) => {
                    let row: Option<(String,)> =
                        sqlx::query_as(safe_sql(&queries::select_query(&table)))
                            .bind(&key)
                            .bind(now)
                            .fetch_optional(pool)
                            .await
                            .map_err(|e| Error::CacheError(e.to_string()))?;
                    Ok(row.map(|(v,)| v))
                }

                #[cfg(feature = "mysql")]
                Pool::MySql(pool) => {
                    let row: Option<(String,)> =
                        sqlx::query_as(safe_sql(&queries::mysql_select_query(&table)))
                            .bind(&key)
                            .bind(now)
                            .fetch_optional(pool)
                            .await
                            .map_err(|e| Error::CacheError(e.to_string()))?;
                    Ok(row.map(|(v,)| v))
                }

                #[cfg(feature = "sqlite")]
                Pool::Sqlite(pool) => {
                    let row: Option<(String,)> =
                        sqlx::query_as(safe_sql(&queries::sqlite_select_query(&table)))
                            .bind(&key)
                            .bind(now)
                            .fetch_optional(pool)
                            .await
                            .map_err(|e| Error::CacheError(e.to_string()))?;
                    Ok(row.map(|(v,)| v))
                }
            }
        })
    }

    fn set_code_verifier(
        &self,
        challenge_state: &str,
        code_verifier: &str,
    ) -> BoxFuture<'_, Result<(), Error>> {
        let key = cv_key(challenge_state);
        let value = code_verifier.to_string();
        let table = self.config.table_name.clone();
        let ttl = self.config.code_verifier_ttl_sec;
        let pool = Arc::clone(&self.pool);

        Box::pin(async move {
            let expires_at = SqlAuthCache::expires_at(ttl)?;
            match pool.as_ref() {
                #[cfg(feature = "postgres")]
                Pool::Postgres(pool) => {
                    sqlx::query(safe_sql(&queries::postgres_upsert_query(&table)))
                        .bind(&key)
                        .bind(&value)
                        .bind(expires_at)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }

                #[cfg(feature = "mysql")]
                Pool::MySql(pool) => {
                    sqlx::query(safe_sql(&queries::mysql_upsert_query(&table)))
                        .bind(&key)
                        .bind(&value)
                        .bind(expires_at)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }

                #[cfg(feature = "sqlite")]
                Pool::Sqlite(pool) => {
                    sqlx::query(safe_sql(&queries::sqlite_upsert_query(&table)))
                        .bind(&key)
                        .bind(&value)
                        .bind(expires_at)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }
            }
            Ok(())
        })
    }

    fn take_code_verifier(
        &self,
        challenge_state: &str,
    ) -> BoxFuture<'_, Result<Option<String>, Error>> {
        let key = cv_key(challenge_state);
        let table = self.config.table_name.clone();
        let pool = Arc::clone(&self.pool);

        Box::pin(async move {
            let now = SqlAuthCache::now_timestamp();
            // The row is removed in the same atomic operation that reads it, so
            // two concurrent callbacks cannot both obtain the verifier. An
            // expired row is removed too, but not returned.
            let row: Option<(String, i64)> = match pool.as_ref() {
                #[cfg(feature = "postgres")]
                Pool::Postgres(pool) => sqlx::query_as(safe_sql(&queries::take_query(&table)))
                    .bind(&key)
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?,

                #[cfg(feature = "mysql")]
                Pool::MySql(pool) => {
                    // No `DELETE … RETURNING` in MySQL: lock the row, delete
                    // it, commit. A concurrent take waits for the lock.
                    let mut tx = pool
                        .begin()
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                    let row: Option<(String, i64)> =
                        sqlx::query_as(safe_sql(&queries::mysql_select_for_update_query(&table)))
                            .bind(&key)
                            .fetch_optional(&mut *tx)
                            .await
                            .map_err(|e| Error::CacheError(e.to_string()))?;
                    if row.is_some() {
                        sqlx::query(safe_sql(&queries::mysql_delete_query(&table)))
                            .bind(&key)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| Error::CacheError(e.to_string()))?;
                    }
                    tx.commit()
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                    row
                }

                #[cfg(feature = "sqlite")]
                Pool::Sqlite(pool) => sqlx::query_as(safe_sql(&queries::sqlite_take_query(&table)))
                    .bind(&key)
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?,
            };
            Ok(row
                .filter(|(_, expires_at)| *expires_at > now)
                .map(|(value, _)| value))
        })
    }

    fn invalidate_code_verifier(&self, challenge_state: &str) -> BoxFuture<'_, Result<(), Error>> {
        let key = cv_key(challenge_state);
        let table = self.config.table_name.clone();
        let pool = Arc::clone(&self.pool);

        Box::pin(async move {
            match pool.as_ref() {
                #[cfg(feature = "postgres")]
                Pool::Postgres(pool) => {
                    sqlx::query(safe_sql(&queries::delete_query(&table)))
                        .bind(&key)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }

                #[cfg(feature = "mysql")]
                Pool::MySql(pool) => {
                    sqlx::query(safe_sql(&queries::mysql_delete_query(&table)))
                        .bind(&key)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }

                #[cfg(feature = "sqlite")]
                Pool::Sqlite(pool) => {
                    sqlx::query(safe_sql(&queries::sqlite_delete_query(&table)))
                        .bind(&key)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }
            }
            Ok(())
        })
    }

    // ── auth_session ──────────────────────────────────────────────────────────

    fn get_auth_session(
        &self,
        session_id: &str,
    ) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
        let key = session_key(session_id);
        let table = self.config.table_name.clone();
        let pool = Arc::clone(&self.pool);

        Box::pin(async move {
            let now = SqlAuthCache::now_timestamp();

            let json: Option<String> = match pool.as_ref() {
                #[cfg(feature = "postgres")]
                Pool::Postgres(pool) => {
                    let row: Option<(String,)> =
                        sqlx::query_as(safe_sql(&queries::select_query(&table)))
                            .bind(&key)
                            .bind(now)
                            .fetch_optional(pool)
                            .await
                            .map_err(|e| Error::CacheError(e.to_string()))?;
                    row.map(|(v,)| v)
                }

                #[cfg(feature = "mysql")]
                Pool::MySql(pool) => {
                    let row: Option<(String,)> =
                        sqlx::query_as(safe_sql(&queries::mysql_select_query(&table)))
                            .bind(&key)
                            .bind(now)
                            .fetch_optional(pool)
                            .await
                            .map_err(|e| Error::CacheError(e.to_string()))?;
                    row.map(|(v,)| v)
                }

                #[cfg(feature = "sqlite")]
                Pool::Sqlite(pool) => {
                    let row: Option<(String,)> =
                        sqlx::query_as(safe_sql(&queries::sqlite_select_query(&table)))
                            .bind(&key)
                            .bind(now)
                            .fetch_optional(pool)
                            .await
                            .map_err(|e| Error::CacheError(e.to_string()))?;
                    row.map(|(v,)| v)
                }
            };

            match json {
                None => Ok(None),
                Some(raw) => {
                    let session = serde_json::from_str::<AuthSession>(&raw)
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                    Ok(Some(session))
                }
            }
        })
    }

    fn set_auth_session(
        &self,
        session_id: &str,
        session: AuthSession,
    ) -> BoxFuture<'_, Result<(), Error>> {
        let key = session_key(session_id);
        let table = self.config.table_name.clone();
        // The row lives for the session TTL, independently of the access
        // token's expiry (an expired token is refreshed, not a dead session).
        let ttl = self.config.session_ttl_sec;
        let pool = Arc::clone(&self.pool);

        Box::pin(async move {
            let expires_at = SqlAuthCache::expires_at(ttl)?;
            let value =
                serde_json::to_string(&session).map_err(|e| Error::CacheError(e.to_string()))?;

            match pool.as_ref() {
                #[cfg(feature = "postgres")]
                Pool::Postgres(pool) => {
                    sqlx::query(safe_sql(&queries::postgres_upsert_query(&table)))
                        .bind(&key)
                        .bind(&value)
                        .bind(expires_at)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }

                #[cfg(feature = "mysql")]
                Pool::MySql(pool) => {
                    sqlx::query(safe_sql(&queries::mysql_upsert_query(&table)))
                        .bind(&key)
                        .bind(&value)
                        .bind(expires_at)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }

                #[cfg(feature = "sqlite")]
                Pool::Sqlite(pool) => {
                    sqlx::query(safe_sql(&queries::sqlite_upsert_query(&table)))
                        .bind(&key)
                        .bind(&value)
                        .bind(expires_at)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }
            }
            Ok(())
        })
    }

    fn update_auth_session(
        &self,
        session_id: &str,
        session: AuthSession,
    ) -> BoxFuture<'_, Result<bool, Error>> {
        let key = session_key(session_id);
        let table = self.config.table_name.clone();
        let now = SqlAuthCache::now_timestamp();
        let pool = Arc::clone(&self.pool);

        Box::pin(async move {
            let value =
                serde_json::to_string(&session).map_err(|e| Error::CacheError(e.to_string()))?;

            // Only unexpired rows are updated; `expires_at` is left unchanged.
            let rows_affected = match pool.as_ref() {
                #[cfg(feature = "postgres")]
                Pool::Postgres(pool) => sqlx::query(safe_sql(&queries::update_query(&table)))
                    .bind(&value)
                    .bind(&key)
                    .bind(now)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?
                    .rows_affected(),

                #[cfg(feature = "mysql")]
                Pool::MySql(pool) => sqlx::query(safe_sql(&queries::mysql_update_query(&table)))
                    .bind(&value)
                    .bind(&key)
                    .bind(now)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?
                    .rows_affected(),

                #[cfg(feature = "sqlite")]
                Pool::Sqlite(pool) => sqlx::query(safe_sql(&queries::sqlite_update_query(&table)))
                    .bind(&value)
                    .bind(&key)
                    .bind(now)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?
                    .rows_affected(),
            };
            Ok(rows_affected > 0)
        })
    }

    fn invalidate_auth_session(&self, session_id: &str) -> BoxFuture<'_, Result<(), Error>> {
        let key = session_key(session_id);
        let table = self.config.table_name.clone();
        let pool = Arc::clone(&self.pool);

        Box::pin(async move {
            match pool.as_ref() {
                #[cfg(feature = "postgres")]
                Pool::Postgres(pool) => {
                    sqlx::query(safe_sql(&queries::delete_query(&table)))
                        .bind(&key)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }

                #[cfg(feature = "mysql")]
                Pool::MySql(pool) => {
                    sqlx::query(safe_sql(&queries::mysql_delete_query(&table)))
                        .bind(&key)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }

                #[cfg(feature = "sqlite")]
                Pool::Sqlite(pool) => {
                    sqlx::query(safe_sql(&queries::sqlite_delete_query(&table)))
                        .bind(&key)
                        .execute(pool)
                        .await
                        .map_err(|e| Error::CacheError(e.to_string()))?;
                }
            }
            Ok(())
        })
    }

    fn extend_auth_session(
        &self,
        session_id: &str,
        ttl: i64,
    ) -> BoxFuture<'_, Result<bool, Error>> {
        let key = session_key(session_id);
        let table = self.config.table_name.clone();
        let now = SqlAuthCache::now_timestamp();
        let pool = Arc::clone(&self.pool);

        Box::pin(async move {
            let new_expires_at = SqlAuthCache::expires_at(ttl)?;
            // Only unexpired rows are extended. MySQL reports matched (not
            // changed) rows because sqlx enables CLIENT_FOUND_ROWS by default.
            let rows_affected = match pool.as_ref() {
                #[cfg(feature = "postgres")]
                Pool::Postgres(pool) => sqlx::query(safe_sql(&queries::extend_query(&table)))
                    .bind(new_expires_at)
                    .bind(&key)
                    .bind(now)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?
                    .rows_affected(),

                #[cfg(feature = "mysql")]
                Pool::MySql(pool) => sqlx::query(safe_sql(&queries::mysql_extend_query(&table)))
                    .bind(new_expires_at)
                    .bind(&key)
                    .bind(now)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?
                    .rows_affected(),

                #[cfg(feature = "sqlite")]
                Pool::Sqlite(pool) => sqlx::query(safe_sql(&queries::sqlite_extend_query(&table)))
                    .bind(new_expires_at)
                    .bind(&key)
                    .bind(now)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::CacheError(e.to_string()))?
                    .rows_affected(),
            };
            Ok(rows_affected > 0)
        })
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_of_the_config_redacts_the_connection_string() {
        let config = SqlCacheConfig {
            connection_string: "postgresql://user:SECRET-PASSWORD@db/oidc".to_string(),
            table_name: "visible_table".to_string(),
            ..Default::default()
        };
        for output in [format!("{config:?}"), format!("{config:#?}")] {
            assert!(!output.contains("SECRET"), "{output}");
            assert!(!output.contains("user:"), "{output}");
            assert!(output.contains("visible_table"), "{output}");
        }
    }

    // Integration tests that require a real database are in `tests/sql_cache.rs`
    // (shared suite in `tests/sql_cache/suite.rs`). SQLite runs by default;
    // Postgres and MySQL are ignored testcontainers suites. The unit tests
    // below cover logic that needs no live database.

    #[test]
    fn table_names_are_validated() {
        for valid in ["oidc_cache", "_cache2", "public.oidc_cache"] {
            assert!(validate_table_name(valid).is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "1cache",
            "a.b.c",
            "cache; DROP TABLE users",
            "cache-name",
            "schema.",
        ] {
            assert!(validate_table_name(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn index_name_is_an_identifier_for_qualified_tables() {
        assert_eq!(index_name("oidc_cache"), "idx_oidc_cache_expires");
        assert_eq!(
            index_name("public.oidc_cache"),
            "idx_public_oidc_cache_expires"
        );
    }

    #[test]
    fn init_schema_rejects_long_table_names() {
        // `idx_` + 60 + `_expires` = 72 bytes, over the 64-byte limit.
        let table = "a".repeat(60);

        let result = validate_identifiers(&table);

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }

    #[test]
    fn validate_identifiers_accepts_the_maximum_index_name() {
        // `idx_` + 52 + `_expires` = 64 bytes.
        assert!(validate_identifiers(&"a".repeat(52)).is_ok());
        assert!(validate_identifiers(&"a".repeat(53)).is_err());
    }

    #[cfg(feature = "mysql")]
    #[test]
    fn mysql_schema_uses_binary_collation() {
        let ddl = mysql_create_table("oidc_cache");

        assert!(
            ddl.contains("COLLATE utf8mb4_bin"),
            "cache_key must use a binary collation: {ddl}"
        );
    }

    #[cfg(feature = "sqlite")]
    fn sqlite_config() -> SqlCacheConfig {
        SqlCacheConfig {
            connection_string: "sqlite://:memory:".to_string(),
            max_connections: 1,
            min_connections: 1,
            ..Default::default()
        }
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn dropping_the_cache_stops_the_cleanup_task() {
        let cache = SqlAuthCache::new(sqlite_config()).await.unwrap();
        let token = cache.shutdown_token.clone();
        assert!(!token.is_cancelled());
        drop(cache);
        assert!(token.is_cancelled());
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn shutdown_waits_for_the_cleanup_task() {
        let cache = SqlAuthCache::new(sqlite_config()).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), cache.shutdown())
            .await
            .expect("shutdown must complete");
        assert!(
            cache.cleanup_handle.lock().await.is_none(),
            "the task handle is joined"
        );
        // A second call is a no-op.
        cache.shutdown().await;
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn new_rejects_non_positive_ttls() {
        let zero_code_verifier = SqlCacheConfig {
            code_verifier_ttl_sec: 0,
            ..sqlite_config()
        };
        assert!(matches!(
            SqlAuthCache::new(zero_code_verifier).await,
            Err(Error::InvalidConfiguration(_))
        ));

        let negative_session = SqlCacheConfig {
            session_ttl_sec: -1,
            ..sqlite_config()
        };
        assert!(matches!(
            SqlAuthCache::new(negative_session).await,
            Err(Error::InvalidConfiguration(_))
        ));
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn zero_cleanup_interval_and_bad_table_names_are_rejected() {
        let zero = SqlCacheConfig {
            cleanup_interval_sec: 0,
            ..sqlite_config()
        };
        assert!(SqlAuthCache::new(zero).await.is_err());
        let bad = SqlCacheConfig {
            table_name: "oidc_cache; --".to_string(),
            ..sqlite_config()
        };
        assert!(SqlAuthCache::new(bad).await.is_err());
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn schema_qualified_tables_work_on_sqlite() {
        let cache = SqlAuthCache::new(SqlCacheConfig {
            table_name: "main.oidc_cache".to_string(),
            ..sqlite_config()
        })
        .await
        .unwrap();
        cache
            .init_schema()
            .await
            .expect("schema with qualified name");
        cache.init_schema().await.expect("idempotent");
        cache.set_code_verifier("s", "v").await.unwrap();
        assert_eq!(
            cache.get_code_verifier("s").await.unwrap().as_deref(),
            Some("v")
        );
    }

    #[test]
    fn default_config_has_expected_values() {
        let cfg = SqlCacheConfig::default();
        assert!(cfg.connection_string.is_empty());
        assert_eq!(cfg.max_connections, 20);
        assert_eq!(cfg.min_connections, 2);
        assert_eq!(cfg.cleanup_interval_sec, 300);
        assert_eq!(cfg.table_name, "oidc_cache");
        assert_eq!(cfg.acquire_timeout_sec, 30);
        assert_eq!(cfg.code_verifier_ttl_sec, 60);
        assert_eq!(cfg.session_ttl_sec, 3600);
        assert_eq!(cfg.postgres_autovacuum, None);
    }

    #[test]
    fn cv_key_has_correct_prefix() {
        assert_eq!(cv_key("abc123"), "cv:abc123");
    }

    #[test]
    fn session_key_has_correct_prefix() {
        assert_eq!(session_key("xyz789"), "session:xyz789");
    }

    #[test]
    fn now_timestamp_is_positive() {
        assert!(SqlAuthCache::now_timestamp() > 0);
    }

    #[test]
    fn expires_at_is_in_the_future() {
        let future = SqlAuthCache::expires_at(60).expect("valid ttl");
        assert!(future > SqlAuthCache::now_timestamp());
    }

    #[test]
    fn expires_at_rejects_overflow() {
        let result = SqlAuthCache::expires_at(i64::MAX);

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }

    #[test]
    fn expires_at_rejects_non_positive_ttls() {
        for ttl in [0, -1, i64::MIN] {
            let result = SqlAuthCache::expires_at(ttl);

            assert!(
                matches!(result, Err(Error::InvalidConfiguration(_))),
                "ttl {ttl} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn new_returns_error_on_empty_connection_string() {
        let cfg = SqlCacheConfig::default(); // connection_string is empty
        let result = SqlAuthCache::new(cfg).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            Error::CacheError(msg) => assert!(msg.contains("connection_string")),
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[tokio::test]
    async fn new_returns_error_on_unrecognised_scheme() {
        let cfg = SqlCacheConfig {
            connection_string: "memcached://localhost".to_string(),
            ..Default::default()
        };
        let result = SqlAuthCache::new(cfg).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            Error::CacheError(msg) => assert!(msg.contains("memcached")),
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn config_clone_preserves_values() {
        let cfg = SqlCacheConfig {
            connection_string: "sqlite://:memory:".to_string(),
            max_connections: 5,
            min_connections: 1,
            cleanup_interval_sec: 120,
            table_name: "my_cache".to_string(),
            acquire_timeout_sec: 10,
            code_verifier_ttl_sec: 30,
            session_ttl_sec: 900,
            postgres_autovacuum: Some(PostgresAutovacuum::aggressive()),
        };
        let cloned = cfg.clone();
        assert_eq!(cloned.connection_string, cfg.connection_string);
        assert_eq!(cloned.max_connections, cfg.max_connections);
        assert_eq!(cloned.min_connections, cfg.min_connections);
        assert_eq!(cloned.cleanup_interval_sec, cfg.cleanup_interval_sec);
        assert_eq!(cloned.table_name, cfg.table_name);
        assert_eq!(cloned.acquire_timeout_sec, cfg.acquire_timeout_sec);
        assert_eq!(cloned.code_verifier_ttl_sec, cfg.code_verifier_ttl_sec);
        assert_eq!(cloned.session_ttl_sec, cfg.session_ttl_sec);
        assert_eq!(cloned.postgres_autovacuum, cfg.postgres_autovacuum);
    }

    #[test]
    fn debug_output_shows_the_autovacuum_setting() {
        let config = SqlCacheConfig {
            postgres_autovacuum: Some(PostgresAutovacuum::aggressive()),
            ..Default::default()
        };
        assert!(format!("{config:?}").contains("vacuum_scale_factor: Some(0.01)"));
    }

    #[tokio::test]
    async fn new_rejects_an_invalid_autovacuum_setting_on_any_backend() {
        let config = SqlCacheConfig {
            connection_string: "sqlite://:memory:".to_string(),
            postgres_autovacuum: Some(PostgresAutovacuum {
                vacuum_scale_factor: Some(101.0),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            SqlAuthCache::new(config).await,
            Err(Error::InvalidConfiguration(_))
        ));
    }

    /// The setting only affects PostgreSQL: SQLite must neither fail nor try
    /// to run the `ALTER TABLE ... SET (...)`.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn autovacuum_setting_is_ignored_on_sqlite() {
        let cache = SqlAuthCache::new(SqlCacheConfig {
            postgres_autovacuum: Some(PostgresAutovacuum::aggressive()),
            ..sqlite_config()
        })
        .await
        .unwrap();
        cache.init_schema().await.expect("init_schema on SQLite");
        cache.init_schema().await.expect("idempotent");
        cache.set_code_verifier("s", "v").await.unwrap();
        assert_eq!(
            cache.get_code_verifier("s").await.unwrap().as_deref(),
            Some("v")
        );
    }
}
