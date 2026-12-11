mod common;

use std::sync::Arc;
use std::time::Duration;

use oidc_session_core::cache::AuthCache;
use oidc_session_hiqlite_cache::{HiqliteAuthCache, HiqliteCacheConfig};

async fn cache(port: u16, ttl: i64) -> (tempfile::TempDir, HiqliteAuthCache) {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), port).await;
    let config = HiqliteCacheConfig {
        code_verifier_ttl_sec: ttl,
        ..Default::default()
    };
    (dir, HiqliteAuthCache::new(client, config).await.unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn set_get_invalidate_roundtrip() {
    let (_dir, cache) = cache(18230, 60).await;
    assert_eq!(cache.get_code_verifier("s1").await.unwrap(), None);
    cache.set_code_verifier("s1", "v1").await.unwrap();
    assert_eq!(
        cache.get_code_verifier("s1").await.unwrap().as_deref(),
        Some("v1")
    );
    // Overwrite replaces the value.
    cache.set_code_verifier("s1", "v2").await.unwrap();
    assert_eq!(
        cache.get_code_verifier("s1").await.unwrap().as_deref(),
        Some("v2")
    );
    cache.invalidate_code_verifier("s1").await.unwrap();
    assert_eq!(cache.get_code_verifier("s1").await.unwrap(), None);
    // Invalidating a missing key is not an error.
    cache.invalidate_code_verifier("s1").await.unwrap();
    cache.client().shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn verifier_expires() {
    let (_dir, cache) = cache(18240, 1).await;
    cache.set_code_verifier("s", "v").await.unwrap();
    assert!(cache.get_code_verifier("s").await.unwrap().is_some());
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(cache.get_code_verifier("s").await.unwrap(), None);
    // An expired row is neither returned by take nor left behind.
    assert_eq!(cache.take_code_verifier("s").await.unwrap(), None);
    cache.client().shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn take_consumes_once() {
    let (_dir, cache) = cache(18250, 60).await;
    cache.set_code_verifier("s", "v").await.unwrap();
    assert_eq!(
        cache.take_code_verifier("s").await.unwrap().as_deref(),
        Some("v")
    );
    assert_eq!(cache.take_code_verifier("s").await.unwrap(), None);
    assert_eq!(cache.get_code_verifier("s").await.unwrap(), None);
    cache.client().shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_takes_have_one_winner() {
    let (_dir, cache) = cache(18260, 60).await;
    let cache = Arc::new(cache);
    cache.set_code_verifier("s", "v").await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let cache = Arc::clone(&cache);
        tasks.push(tokio::spawn(async move {
            cache.take_code_verifier("s").await.unwrap()
        }));
    }
    let mut winners = 0;
    for task in tasks {
        if task.await.unwrap().is_some() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1);
    cache.client().shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn non_positive_ttl_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), 18270).await;
    let config = HiqliteCacheConfig {
        code_verifier_ttl_sec: 0,
        ..Default::default()
    };
    assert!(HiqliteAuthCache::new(client.clone(), config).await.is_err());
    client.shutdown().await.unwrap();
}
