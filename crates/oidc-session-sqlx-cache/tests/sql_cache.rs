//! Integration tests for [`SqlAuthCache`].
//!
//! SQLite runs unconditionally. Postgres and MySQL run in disposable
//! `testcontainers` containers and are ignored by default:
//!
//! ```bash
//! cargo test -p oidc-session-sqlx-cache --features sqlite --test sql_cache
//! cargo test -p oidc-session-sqlx-cache --features postgres,mysql,sqlite --test sql_cache -- --ignored
//! ```
//!
//! The ignored suites remove their containers when they finish; if a test
//! panics, `ContainerAsync`'s `Drop` removes the container instead.

#![cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]

#[path = "sql_cache/suite.rs"]
mod suite;
#[path = "sql_cache/support.rs"]
mod support;

use oidc_session_sqlx_cache::{SqlAuthCache, SqlCacheConfig};

#[tokio::test]
async fn new_returns_error_for_empty_connection_string() {
    let config = SqlCacheConfig::default(); // connection_string is ""
    let result = SqlAuthCache::new(config).await;
    assert!(
        result.is_err(),
        "expected error for empty connection string"
    );
}

#[tokio::test]
async fn new_returns_error_for_unrecognised_scheme() {
    let mut config = SqlCacheConfig::default();
    config.connection_string = "memcached://localhost:11211".to_string();
    let result = SqlAuthCache::new(config).await;
    assert!(
        result.is_err(),
        "expected error for unrecognised connection scheme"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn sqlite_suite() {
    let ctx = support::TestContext::sqlite().await;
    suite::run_suite(&ctx).await;
    ctx.cleanup().await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires Docker (testcontainers)"]
async fn postgres_suite() {
    let ctx = support::TestContext::postgres().await;
    suite::run_suite(&ctx).await;
    ctx.cleanup().await;
}

#[cfg(feature = "mysql")]
#[tokio::test]
#[ignore = "requires Docker (testcontainers)"]
async fn mysql_suite() {
    let ctx = support::TestContext::mysql().await;
    suite::run_suite(&ctx).await;
    ctx.cleanup().await;
}

/// The optional `postgres_autovacuum` setting reaches `pg_class.reloptions`.
#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires Docker (testcontainers)"]
async fn postgres_autovacuum_is_applied_to_the_table() {
    use oidc_session_sqlx_cache::PostgresAutovacuum;

    let ctx = support::TestContext::postgres().await;

    // Not configured (the default): the table keeps the server defaults.
    assert_eq!(ctx.reloptions("oidc_cache").await, None);

    // A fresh table.
    let aggressive = ctx
        .new_cache_with_autovacuum("av_fresh", Some(PostgresAutovacuum::aggressive()))
        .await;
    let expected = vec![
        "autovacuum_analyze_scale_factor=0.01".to_string(),
        "autovacuum_analyze_threshold=50".to_string(),
        "autovacuum_vacuum_cost_delay=2".to_string(),
        "autovacuum_vacuum_scale_factor=0.01".to_string(),
        "autovacuum_vacuum_threshold=50".to_string(),
    ];
    assert_eq!(ctx.reloptions("av_fresh").await, Some(expected.clone()));
    // Re-running init_schema is idempotent.
    aggressive.init_schema().await.expect("idempotent");
    assert_eq!(ctx.reloptions("av_fresh").await, Some(expected));

    // A table that already exists without the setting gets it afterwards.
    ctx.new_cache_with_autovacuum("av_existing", None).await;
    assert_eq!(ctx.reloptions("av_existing").await, None);
    let mut partial = PostgresAutovacuum::default();
    partial.vacuum_scale_factor = Some(0.05);
    partial.vacuum_cost_delay_ms = Some(0.5);
    ctx.new_cache_with_autovacuum("av_existing", Some(partial))
        .await;
    assert_eq!(
        ctx.reloptions("av_existing").await,
        Some(vec![
            "autovacuum_vacuum_cost_delay=0.5".to_string(),
            "autovacuum_vacuum_scale_factor=0.05".to_string(),
        ])
    );

    // Only the set fields change; the others are kept, and a later start
    // without the setting does not undo it.
    let mut threshold = PostgresAutovacuum::default();
    threshold.vacuum_threshold = Some(1000);
    ctx.new_cache_with_autovacuum("av_existing", Some(threshold))
        .await;
    ctx.new_cache_with_autovacuum("av_existing", None).await;
    assert_eq!(
        ctx.reloptions("av_existing").await,
        Some(vec![
            "autovacuum_vacuum_cost_delay=0.5".to_string(),
            "autovacuum_vacuum_scale_factor=0.05".to_string(),
            "autovacuum_vacuum_threshold=1000".to_string(),
        ])
    );

    // A schema-qualified table.
    ctx.new_cache_with_autovacuum(
        "public.av_qualified",
        Some(PostgresAutovacuum::aggressive()),
    )
    .await;
    assert_eq!(
        ctx.reloptions("public.av_qualified").await.map(|o| o.len()),
        Some(5)
    );

    // The cache still works.
    aggressive_roundtrip(&ctx).await;

    ctx.cleanup().await;
}

#[cfg(feature = "postgres")]
async fn aggressive_roundtrip(ctx: &support::TestContext) {
    use oidc_session_core::cache::AuthCache;

    let cache = ctx
        .new_cache_with_autovacuum(
            "av_roundtrip",
            Some(oidc_session_sqlx_cache::PostgresAutovacuum::aggressive()),
        )
        .await;
    cache.set_code_verifier("s", "v").await.unwrap();
    assert_eq!(
        cache.get_code_verifier("s").await.unwrap().as_deref(),
        Some("v")
    );
}
