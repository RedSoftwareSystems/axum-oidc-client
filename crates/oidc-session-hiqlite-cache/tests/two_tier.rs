//! The Hiqlite cache as L2 behind `TwoTierAuthCache` (Moka L1), including L1 overflow.

mod common;

use std::sync::Arc;
use std::time::Duration;

use oidc_session_core::cache::AuthCache;
use oidc_session_core::session::AuthSession;
use oidc_session_hiqlite_cache::{HiqliteAuthCache, HiqliteCacheConfig};
use oidc_session_moka_cache::TwoTierAuthCache;
use oidc_session_moka_cache::config::TwoTierCacheConfig;

fn session(token: &str) -> AuthSession {
    AuthSession {
        id_token: Some("id".to_string()),
        access_token: token.to_string(),
        token_type: "Bearer".to_string(),
        refresh_token: None,
        scope: None,
        expires: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_evicted_from_l1_are_served_from_l2() {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), 18410).await;
    let l2 = Arc::new(
        HiqliteAuthCache::new(client.clone(), HiqliteCacheConfig::default())
            .await
            .unwrap(),
    );
    // L1 holds 2 entries; 20 sessions are stored, so most live only in L2.
    let two_tier = TwoTierAuthCache::new(
        Some(l2.clone()),
        TwoTierCacheConfig {
            l1_max_capacity: 2,
            l1_ttl_sec: 3600,
            l1_time_to_idle_sec: None,
            enable_l1: true,
        },
    )
    .unwrap();

    for i in 0..20 {
        two_tier
            .set_auth_session(&format!("s{i}"), session(&format!("t{i}")))
            .await
            .unwrap();
    }
    for i in 0..20 {
        let got = two_tier
            .get_auth_session(&format!("s{i}"))
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("session s{i} lost"));
        assert_eq!(got.access_token, format!("t{i}"));
    }
    // Extend and update work for sessions that are not in L1 (L1 miss path).
    assert!(two_tier.extend_auth_session("s0", 7200).await.unwrap());
    assert!(
        two_tier
            .update_auth_session("s1", session("updated"))
            .await
            .unwrap()
    );
    assert_eq!(
        l2.get_auth_session("s1")
            .await
            .unwrap()
            .unwrap()
            .access_token,
        "updated"
    );
    // Invalidation reaches L2.
    two_tier.invalidate_auth_session("s2").await.unwrap();
    assert!(l2.get_auth_session("s2").await.unwrap().is_none());
    client.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn verifier_taken_once_through_two_tier() {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), 18420).await;
    let l2 = Arc::new(
        HiqliteAuthCache::new(client.clone(), HiqliteCacheConfig::default())
            .await
            .unwrap(),
    );
    let two_tier = TwoTierAuthCache::new(Some(l2), TwoTierCacheConfig::default()).unwrap();
    two_tier.set_code_verifier("s", "v").await.unwrap();
    assert_eq!(
        two_tier.take_code_verifier("s").await.unwrap().as_deref(),
        Some("v")
    );
    assert_eq!(two_tier.take_code_verifier("s").await.unwrap(), None);
    client.shutdown().await.unwrap();
}

/// A session written through node 1 is readable through node 2 (local reads replicate
/// asynchronously, so the read polls briefly), and a verifier can be taken on only one node.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow (~30 s cluster start); run with `cargo test -- --ignored`"]
async fn two_node_cluster_shares_sessions() {
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = common::start_two_nodes(dir_a.path(), dir_b.path(), 18500).await;
    let cache_a = HiqliteAuthCache::new(a.clone(), HiqliteCacheConfig::default())
        .await
        .unwrap();
    let cache_b = HiqliteAuthCache::new(b.clone(), HiqliteCacheConfig::default())
        .await
        .unwrap();

    cache_a
        .set_auth_session("shared", session("t"))
        .await
        .unwrap();
    cache_a
        .set_code_verifier("state", "verifier")
        .await
        .unwrap();

    let mut got = None;
    for _ in 0..50 {
        got = cache_b.get_auth_session("shared").await.unwrap();
        if got.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(got.expect("replicated to node 2").access_token, "t");

    // Take on node 2, then node 1 must not obtain it again.
    for _ in 0..50 {
        if cache_b.get_code_verifier("state").await.unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        cache_b
            .take_code_verifier("state")
            .await
            .unwrap()
            .as_deref(),
        Some("verifier")
    );
    assert_eq!(cache_a.take_code_verifier("state").await.unwrap(), None);

    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
}
