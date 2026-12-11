mod common;

use std::time::Duration;

use oidc_session_core::cache::AuthCache;
use oidc_session_core::errors::Error;
use oidc_session_core::session::AuthSession;
use oidc_session_hiqlite_cache::{HiqliteAuthCache, HiqliteCacheConfig};

fn session() -> AuthSession {
    AuthSession {
        id_token: None,
        access_token: "t".to_string(),
        token_type: "Bearer".to_string(),
        refresh_token: None,
        scope: None,
        expires: None,
    }
}

async fn count_rows(cache: &HiqliteAuthCache) -> i64 {
    let mut rows = cache
        .client()
        .query_raw("SELECT COUNT(*) AS n FROM oidc_cache", Vec::new())
        .await
        .unwrap();
    rows.first_mut().unwrap().try_get("n").unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn cleanup_expired_removes_only_expired_rows() {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), 18610).await;
    let config = HiqliteCacheConfig {
        session_ttl_sec: 1,
        ..Default::default()
    };
    let cache = HiqliteAuthCache::new(client.clone(), config).await.unwrap();
    for i in 0..5 {
        cache
            .set_auth_session(&format!("old{i}"), session())
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(2100)).await;
    cache.set_code_verifier("fresh", "v").await.unwrap();
    assert_eq!(count_rows(&cache).await, 6);

    assert_eq!(cache.cleanup_expired().await.unwrap(), 5);
    assert_eq!(count_rows(&cache).await, 1);
    assert_eq!(
        cache.get_code_verifier("fresh").await.unwrap().as_deref(),
        Some("v")
    );
    // Nothing left to remove.
    assert_eq!(cache.cleanup_expired().await.unwrap(), 0);
    cache.shutdown().await;
    client.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn background_task_sweeps_and_shutdown_stops_it() {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), 18620).await;
    let config = HiqliteCacheConfig {
        session_ttl_sec: 1,
        cleanup_interval_sec: 1,
        ..Default::default()
    };
    let cache = HiqliteAuthCache::new(client.clone(), config).await.unwrap();
    cache.set_auth_session("a", session()).await.unwrap();
    let mut rows = 1;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        rows = count_rows(&cache).await;
        if rows == 0 {
            break;
        }
    }
    assert_eq!(rows, 0, "the background task removed the expired row");

    cache.shutdown().await;
    // After shutdown no further sweeps run: an expired row stays until removed explicitly.
    cache.set_auth_session("b", session()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert_eq!(count_rows(&cache).await, 1);
    client.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn zero_cleanup_interval_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), 18630).await;
    let config = HiqliteCacheConfig {
        cleanup_interval_sec: 0,
        ..Default::default()
    };
    assert!(matches!(
        HiqliteAuthCache::new(client.clone(), config).await,
        Err(Error::InvalidConfiguration(_))
    ));
    client.shutdown().await.unwrap();
}

/// Sessions are on disk: they survive a full restart of the node.
#[tokio::test(flavor = "multi_thread")]
async fn sessions_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), 18640).await;
    let cache = HiqliteAuthCache::new(client.clone(), HiqliteCacheConfig::default())
        .await
        .unwrap();
    cache.set_auth_session("persist", session()).await.unwrap();
    cache.shutdown().await;
    client.shutdown().await.unwrap();
    drop(cache);
    tokio::time::sleep(Duration::from_millis(500)).await;

    let client = common::start_node(dir.path(), 18640).await;
    let cache = HiqliteAuthCache::new(client.clone(), HiqliteCacheConfig::default())
        .await
        .unwrap();
    assert!(cache.get_auth_session("persist").await.unwrap().is_some());
    cache.shutdown().await;
    client.shutdown().await.unwrap();
}
