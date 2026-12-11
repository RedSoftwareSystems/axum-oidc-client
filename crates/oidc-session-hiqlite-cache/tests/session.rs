mod common;

use std::time::Duration;

use oidc_session_core::cache::AuthCache;
use oidc_session_core::errors::Error;
use oidc_session_core::session::AuthSession;
use oidc_session_hiqlite_cache::{HiqliteAuthCache, HiqliteCacheConfig};
use time::OffsetDateTime;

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

async fn cache(port: u16, session_ttl_sec: i64) -> (tempfile::TempDir, HiqliteAuthCache) {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), port).await;
    let config = HiqliteCacheConfig {
        session_ttl_sec,
        ..Default::default()
    };
    (dir, HiqliteAuthCache::new(client, config).await.unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn set_get_reload_invalidate_roundtrip() {
    let (_dir, cache) = cache(18310, 3600).await;
    assert!(cache.get_auth_session("a").await.unwrap().is_none());
    cache.set_auth_session("a", session("t1")).await.unwrap();
    let got = cache.get_auth_session("a").await.unwrap().unwrap();
    assert_eq!(got.access_token, "t1");
    assert_eq!(got.refresh_token.as_deref(), Some("refresh"));
    assert_eq!(got.expires, session("t1").expires);
    let reloaded = cache.reload_auth_session("a").await.unwrap().unwrap();
    assert_eq!(reloaded.access_token, "t1");
    cache.invalidate_auth_session("a").await.unwrap();
    assert!(cache.get_auth_session("a").await.unwrap().is_none());
    cache.invalidate_auth_session("a").await.unwrap();
    cache.client().shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_and_verifiers_do_not_collide() {
    let (_dir, cache) = cache(18320, 3600).await;
    cache.set_code_verifier("x", "verifier").await.unwrap();
    cache.set_auth_session("x", session("t")).await.unwrap();
    assert_eq!(
        cache.get_code_verifier("x").await.unwrap().as_deref(),
        Some("verifier")
    );
    assert_eq!(
        cache
            .get_auth_session("x")
            .await
            .unwrap()
            .unwrap()
            .access_token,
        "t"
    );
    cache.client().shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn update_only_touches_live_sessions_and_keeps_expiry() {
    let (_dir, cache) = cache(18330, 2).await;
    assert!(
        !cache
            .update_auth_session("a", session("new"))
            .await
            .unwrap()
    );
    assert!(cache.get_auth_session("a").await.unwrap().is_none());

    cache.set_auth_session("a", session("old")).await.unwrap();
    assert!(
        cache
            .update_auth_session("a", session("new"))
            .await
            .unwrap()
    );
    assert_eq!(
        cache
            .get_auth_session("a")
            .await
            .unwrap()
            .unwrap()
            .access_token,
        "new"
    );

    // The update did not extend the lifetime: the session still expires on schedule.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(cache.get_auth_session("a").await.unwrap().is_none());
    // An expired session is not revived by update.
    assert!(
        !cache
            .update_auth_session("a", session("zombie"))
            .await
            .unwrap()
    );
    cache.client().shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn extend_moves_expiry_but_never_revives() {
    let (_dir, cache) = cache(18340, 1).await;
    assert!(!cache.extend_auth_session("missing", 60).await.unwrap());

    cache.set_auth_session("a", session("t")).await.unwrap();
    assert!(cache.extend_auth_session("a", 60).await.unwrap());
    tokio::time::sleep(Duration::from_millis(2100)).await;
    // Past the original 1 s TTL, but extended to 60 s.
    assert!(cache.get_auth_session("a").await.unwrap().is_some());

    cache.set_auth_session("b", session("t")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(!cache.extend_auth_session("b", 60).await.unwrap());
    assert!(cache.get_auth_session("b").await.unwrap().is_none());
    cache.client().shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn extend_rejects_non_positive_ttl() {
    let (_dir, cache) = cache(18350, 3600).await;
    cache.set_auth_session("a", session("t")).await.unwrap();
    for ttl in [0, -5] {
        assert!(matches!(
            cache.extend_auth_session("a", ttl).await,
            Err(Error::InvalidConfiguration(_))
        ));
    }
    assert!(cache.get_auth_session("a").await.unwrap().is_some());
    cache.client().shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn non_positive_session_ttl_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let client = common::start_node(dir.path(), 18360).await;
    let config = HiqliteCacheConfig {
        session_ttl_sec: 0,
        ..Default::default()
    };
    assert!(matches!(
        HiqliteAuthCache::new(client.clone(), config).await,
        Err(Error::InvalidConfiguration(_))
    ));
    client.shutdown().await.unwrap();
}
