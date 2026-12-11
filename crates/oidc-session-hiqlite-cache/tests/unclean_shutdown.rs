//! The default `auto-heal` feature: a node that was not shut down cleanly
//! (`kill -9`, a crash) starts again and keeps its data.
#![cfg(feature = "auto-heal")]

mod common;

use oidc_session_core::cache::AuthCache;
use oidc_session_hiqlite_cache::{HiqliteAuthCache, HiqliteCacheConfig};

#[tokio::test(flavor = "multi_thread")]
async fn a_node_left_with_its_lock_file_heals_and_keeps_the_data() {
    let dir = tempfile::tempdir().unwrap();

    let client = common::start_node(dir.path(), 18710).await;
    let cache = HiqliteAuthCache::new(client.clone(), HiqliteCacheConfig::default())
        .await
        .unwrap();
    cache.set_code_verifier("state", "verifier").await.unwrap();
    cache.shutdown().await;
    client.shutdown().await.unwrap();

    // What an unclean stop leaves behind: Hiqlite creates this lock file at
    // start and removes it only on a clean shutdown. Without `auto-heal` the next
    // start panics ("Lock file already exists ... needs manual interaction").
    let lock = dir.path().join("state_machine").join("lock");
    std::fs::write(&lock, b"").unwrap();

    let client = common::start_node(dir.path(), 18710).await;
    let cache = HiqliteAuthCache::new(client.clone(), HiqliteCacheConfig::default())
        .await
        .unwrap();
    // The SQLite file was rebuilt from the snapshot + Raft log.
    assert_eq!(
        cache.take_code_verifier("state").await.unwrap().as_deref(),
        Some("verifier")
    );
    cache.shutdown().await;
    client.shutdown().await.unwrap();
}
