//! Shared fixtures for the SQL cache integration suite.
//!
//! SQLite runs against a temporary file database. Postgres and MySQL run
//! against disposable containers started by [`testcontainers`]; the container
//! is removed by [`TestContext::cleanup`] and, as a panic-safe fallback, by
//! `ContainerAsync`'s `Drop` implementation.

use oidc_session_core::session::AuthSession;
use oidc_session_sqlx_cache::{PostgresAutovacuum, SqlAuthCache, SqlCacheConfig};

#[cfg(any(feature = "postgres", feature = "mysql"))]
use testcontainers::ContainerAsync;
#[cfg(any(feature = "postgres", feature = "mysql"))]
use testcontainers::ImageExt;
#[cfg(any(feature = "postgres", feature = "mysql"))]
use testcontainers::runners::AsyncRunner;
#[cfg(feature = "mysql")]
use testcontainers_modules::mysql::Mysql;
#[cfg(feature = "postgres")]
use testcontainers_modules::postgres::Postgres;

/// The database backend a [`TestContext`] is running against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    #[cfg(feature = "sqlite")]
    Sqlite,
    #[cfg(feature = "postgres")]
    Postgres,
    #[cfg(feature = "mysql")]
    MySql,
}

impl Backend {
    /// Schema used by the schema-qualified table test.
    pub fn schema(self) -> &'static str {
        match self {
            #[cfg(feature = "sqlite")]
            Backend::Sqlite => "main",
            #[cfg(feature = "postgres")]
            Backend::Postgres => "public",
            #[cfg(feature = "mysql")]
            Backend::MySql => "test",
        }
    }
}

/// Owns a disposable container so it can be removed explicitly at the end of a
/// suite (and by `Drop` if a test panics).
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub enum ContainerGuard {
    #[cfg(feature = "postgres")]
    Postgres(ContainerAsync<Postgres>),
    #[cfg(feature = "mysql")]
    MySql(ContainerAsync<Mysql>),
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
impl ContainerGuard {
    async fn remove(self) {
        match self {
            #[cfg(feature = "postgres")]
            ContainerGuard::Postgres(container) => {
                container
                    .rm()
                    .await
                    .expect("failed to remove the Postgres container");
            }
            #[cfg(feature = "mysql")]
            ContainerGuard::MySql(container) => {
                container
                    .rm()
                    .await
                    .expect("failed to remove the MySQL container");
            }
        }
    }
}

/// A cache plus the information needed to inspect its rows through a second
/// connection.
pub struct TestContext {
    pub backend: Backend,
    pub db_url: String,
    pub table_name: String,
    pub cache: SqlAuthCache,
    // Held only to keep the temporary directory alive for the test's duration.
    #[cfg(feature = "sqlite")]
    _temp_dir: Option<tempfile::TempDir>,
    #[cfg(any(feature = "postgres", feature = "mysql"))]
    container: Option<ContainerGuard>,
}

impl TestContext {
    /// SQLite backed by a temporary file, so a second connection can inspect
    /// the same database.
    #[cfg(feature = "sqlite")]
    pub async fn sqlite() -> Self {
        let dir = tempfile::tempdir().expect("failed to create a temp dir");
        let db_url = format!("sqlite://{}", dir.path().join("cache.db").display());
        let table_name = "oidc_cache".to_string();
        let cache = build_cache(&db_url, &table_name).await;

        Self {
            backend: Backend::Sqlite,
            db_url,
            table_name,
            cache,
            _temp_dir: Some(dir),
            #[cfg(any(feature = "postgres", feature = "mysql"))]
            container: None,
        }
    }

    /// Postgres 16 in a disposable container.
    #[cfg(feature = "postgres")]
    pub async fn postgres() -> Self {
        let container = Postgres::default()
            .with_tag("16-alpine")
            .start()
            .await
            .expect("failed to start the Postgres container");
        let host = container.get_host().await.expect("Postgres host");
        let port = container
            .get_host_port_ipv4(5432)
            .await
            .expect("Postgres port");
        let db_url = format!("postgres://postgres:postgres@{host}:{port}/postgres");
        let table_name = "oidc_cache".to_string();
        let cache = build_cache(&db_url, &table_name).await;

        Self {
            backend: Backend::Postgres,
            db_url,
            table_name,
            cache,
            #[cfg(feature = "sqlite")]
            _temp_dir: None,
            container: Some(ContainerGuard::Postgres(container)),
        }
    }

    /// MySQL 8 in a disposable container.
    #[cfg(feature = "mysql")]
    pub async fn mysql() -> Self {
        let container = Mysql::default()
            .with_tag("8.0")
            .start()
            .await
            .expect("failed to start the MySQL container");
        let host = container.get_host().await.expect("MySQL host");
        let port = container
            .get_host_port_ipv4(3306)
            .await
            .expect("MySQL port");
        let db_url = format!("mysql://root@{host}:{port}/test");
        let table_name = "oidc_cache".to_string();
        let cache = build_cache(&db_url, &table_name).await;

        Self {
            backend: Backend::MySql,
            db_url,
            table_name,
            cache,
            #[cfg(feature = "sqlite")]
            _temp_dir: None,
            container: Some(ContainerGuard::MySql(container)),
        }
    }

    /// Builds a second cache against the same database but a different table.
    pub async fn new_cache_with_table(&self, table_name: &str) -> SqlAuthCache {
        build_cache(&self.db_url, table_name).await
    }

    /// Like [`Self::new_cache_with_table`], with `postgres_autovacuum` set
    /// before `init_schema` runs.
    pub async fn new_cache_with_autovacuum(
        &self,
        table_name: &str,
        postgres_autovacuum: Option<PostgresAutovacuum>,
    ) -> SqlAuthCache {
        build_cache_with_autovacuum(&self.db_url, table_name, postgres_autovacuum).await
    }

    /// The table's `pg_class.reloptions` (its storage parameters), sorted, read
    /// through a separate connection; `None` when the table has none.
    #[cfg(feature = "postgres")]
    pub async fn reloptions(&self, table_name: &str) -> Option<Vec<String>> {
        use sqlx::Connection;

        let mut conn = sqlx::PgConnection::connect(&self.db_url)
            .await
            .expect("failed to open a second Postgres connection");
        let (options,): (Option<Vec<String>>,) =
            sqlx::query_as("SELECT reloptions FROM pg_class WHERE oid = $1::regclass")
                .bind(table_name)
                .fetch_one(&mut conn)
                .await
                .expect("failed to read reloptions");
        options.map(|mut options| {
            options.sort();
            options
        })
    }

    /// Moves the row stored under `cache_key` into the past through a separate
    /// connection. Panics unless exactly one row was updated.
    pub async fn expire_row(&self, cache_key: &str) {
        let now = now_secs() - 10;
        let updated = match self.backend {
            #[cfg(feature = "sqlite")]
            Backend::Sqlite => {
                use sqlx::Connection;

                let mut conn = sqlx::SqliteConnection::connect(&self.db_url)
                    .await
                    .expect("failed to open a second SQLite connection");
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE {} SET expires_at = ? WHERE cache_key = ?",
                    self.table_name
                )))
                .bind(now)
                .bind(cache_key)
                .execute(&mut conn)
                .await
                .expect("failed to expire the row")
                .rows_affected()
            }

            #[cfg(feature = "postgres")]
            Backend::Postgres => {
                use sqlx::Connection;

                let mut conn = sqlx::PgConnection::connect(&self.db_url)
                    .await
                    .expect("failed to open a second Postgres connection");
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE {} SET expires_at = $1 WHERE cache_key = $2",
                    self.table_name
                )))
                .bind(now)
                .bind(cache_key)
                .execute(&mut conn)
                .await
                .expect("failed to expire the row")
                .rows_affected()
            }

            #[cfg(feature = "mysql")]
            Backend::MySql => {
                use sqlx::Connection;

                let mut conn = sqlx::MySqlConnection::connect(&self.db_url)
                    .await
                    .expect("failed to open a second MySQL connection");
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE {} SET expires_at = ? WHERE cache_key = ?",
                    self.table_name
                )))
                .bind(now)
                .bind(cache_key)
                .execute(&mut conn)
                .await
                .expect("failed to expire the row")
                .rows_affected()
            }
        };

        assert_eq!(updated, 1, "expected to expire exactly one row");
    }

    /// Number of rows stored under `cache_key`, read through a separate
    /// connection (expired rows included).
    pub async fn count_rows(&self, cache_key: &str) -> i64 {
        match self.backend {
            #[cfg(feature = "sqlite")]
            Backend::Sqlite => {
                use sqlx::Connection;

                let mut conn = sqlx::SqliteConnection::connect(&self.db_url)
                    .await
                    .expect("failed to open a second SQLite connection");
                let (count,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT COUNT(*) FROM {} WHERE cache_key = ?",
                    self.table_name
                )))
                .bind(cache_key)
                .fetch_one(&mut conn)
                .await
                .expect("failed to count rows");
                count
            }

            #[cfg(feature = "postgres")]
            Backend::Postgres => {
                use sqlx::Connection;

                let mut conn = sqlx::PgConnection::connect(&self.db_url)
                    .await
                    .expect("failed to open a second Postgres connection");
                let (count,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT COUNT(*) FROM {} WHERE cache_key = $1",
                    self.table_name
                )))
                .bind(cache_key)
                .fetch_one(&mut conn)
                .await
                .expect("failed to count rows");
                count
            }

            #[cfg(feature = "mysql")]
            Backend::MySql => {
                use sqlx::Connection;

                let mut conn = sqlx::MySqlConnection::connect(&self.db_url)
                    .await
                    .expect("failed to open a second MySQL connection");
                let (count,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT COUNT(*) FROM {} WHERE cache_key = ?",
                    self.table_name
                )))
                .bind(cache_key)
                .fetch_one(&mut conn)
                .await
                .expect("failed to count rows");
                count
            }
        }
    }

    /// Reads `expires_at` for `cache_key` through a separate connection.
    pub async fn expires_at(&self, cache_key: &str) -> i64 {
        match self.backend {
            #[cfg(feature = "sqlite")]
            Backend::Sqlite => {
                use sqlx::Connection;

                let mut conn = sqlx::SqliteConnection::connect(&self.db_url)
                    .await
                    .expect("failed to open a second SQLite connection");
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT expires_at FROM {} WHERE cache_key = ?",
                    self.table_name
                )))
                .bind(cache_key)
                .fetch_one(&mut conn)
                .await
                .expect("failed to read expires_at")
            }

            #[cfg(feature = "postgres")]
            Backend::Postgres => {
                use sqlx::Connection;

                let mut conn = sqlx::PgConnection::connect(&self.db_url)
                    .await
                    .expect("failed to open a second Postgres connection");
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT expires_at FROM {} WHERE cache_key = $1",
                    self.table_name
                )))
                .bind(cache_key)
                .fetch_one(&mut conn)
                .await
                .expect("failed to read expires_at")
            }

            #[cfg(feature = "mysql")]
            Backend::MySql => {
                use sqlx::Connection;

                let mut conn = sqlx::MySqlConnection::connect(&self.db_url)
                    .await
                    .expect("failed to open a second MySQL connection");
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT expires_at FROM {} WHERE cache_key = ?",
                    self.table_name
                )))
                .bind(cache_key)
                .fetch_one(&mut conn)
                .await
                .expect("failed to read expires_at")
            }
        }
    }

    /// Drops the cache (closing its pool) and removes the container, if any.
    pub async fn cleanup(self) {
        #[cfg(any(feature = "postgres", feature = "mysql"))]
        let Self {
            cache, container, ..
        } = self;
        #[cfg(not(any(feature = "postgres", feature = "mysql")))]
        let Self { cache, .. } = self;

        drop(cache);

        #[cfg(any(feature = "postgres", feature = "mysql"))]
        if let Some(container) = container {
            container.remove().await;
        }
    }
}

async fn build_cache(db_url: &str, table_name: &str) -> SqlAuthCache {
    build_cache_with_autovacuum(db_url, table_name, None).await
}

async fn build_cache_with_autovacuum(
    db_url: &str,
    table_name: &str,
    postgres_autovacuum: Option<PostgresAutovacuum>,
) -> SqlAuthCache {
    // `SqlCacheConfig` is `#[non_exhaustive]`: integration tests are an
    // external crate, so assign the fields on a default value.
    let mut config = SqlCacheConfig::default();
    config.connection_string = db_url.to_string();
    config.table_name = table_name.to_string();
    config.max_connections = 4;
    config.min_connections = 1;
    config.cleanup_interval_sec = 3600;
    config.postgres_autovacuum = postgres_autovacuum;

    let cache = SqlAuthCache::new(config)
        .await
        .expect("failed to create SqlAuthCache");
    cache.init_schema().await.expect("failed to init schema");
    cache
}

/// Current Unix timestamp in seconds.
pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs() as i64
}

/// Returns a minimal [`AuthSession`] suitable for insertion into the cache.
pub fn make_session(id_token: &str) -> AuthSession {
    AuthSession {
        id_token: Some(id_token.to_string()),
        access_token: format!("access_{id_token}"),
        token_type: "Bearer".to_string(),
        refresh_token: Some(format!("refresh_{id_token}")),
        scope: Some("openid email".to_string()),
        expires: None, // access-token expiry; the row lifetime is session_ttl_sec
    }
}
