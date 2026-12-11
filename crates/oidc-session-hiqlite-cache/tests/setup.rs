mod common;

use oidc_session_hiqlite_cache::{HiqliteAuthCache, HiqliteCacheConfig};

#[tokio::test(flavor = "multi_thread")]
async fn new_creates_the_table_idempotently() {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), 18210).await;
    let cache = HiqliteAuthCache::new(client.clone(), HiqliteCacheConfig::default())
        .await
        .unwrap();
    // A second construction on the same database must not fail.
    HiqliteAuthCache::new(client.clone(), HiqliteCacheConfig::default())
        .await
        .unwrap();
    let rows = cache
        .client()
        .query_raw(
            "SELECT name FROM sqlite_master WHERE name = 'oidc_cache'",
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    client.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_table_name_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), 18220).await;
    let config = HiqliteCacheConfig {
        table_name: "x; DROP TABLE y".to_string(),
        ..Default::default()
    };
    assert!(HiqliteAuthCache::new(client.clone(), config).await.is_err());
    client.shutdown().await.unwrap();
}
