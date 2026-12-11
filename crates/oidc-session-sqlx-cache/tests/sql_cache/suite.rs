//! Backend-independent `SqlAuthCache` test suite.
//!
//! Every function takes a [`TestContext`] and exercises the public
//! [`AuthCache`] API. The same functions run against SQLite, Postgres and
//! MySQL; backend-specific helpers live in [`super::support`].

use std::sync::Arc;

use oidc_session_core::cache::AuthCache;
use oidc_session_core::errors::Error;
use oidc_session_sqlx_cache::{SqlAuthCache, SqlCacheConfig};

use super::support::{self, TestContext};

/// Runs every case in order against `ctx`.
pub async fn run_suite(ctx: &TestContext) {
    init_schema_is_idempotent(ctx).await;

    set_and_get_code_verifier(ctx).await;
    get_code_verifier_missing_key_returns_none(ctx).await;
    invalidate_code_verifier_removes_entry(ctx).await;
    invalidate_code_verifier_on_missing_key_is_noop(ctx).await;
    take_code_verifier_returns_it_once(ctx).await;
    take_code_verifier_missing_key_returns_none(ctx).await;
    take_code_verifier_removes_but_ignores_an_expired_row(ctx).await;
    concurrent_takes_return_the_verifier_once(ctx).await;
    upsert_code_verifier_overwrites_existing_value(ctx).await;
    code_verifier_keys_do_not_clash_with_session_keys(ctx).await;
    cache_keys_are_case_sensitive(ctx).await;

    set_and_get_auth_session(ctx).await;
    get_auth_session_missing_key_returns_none(ctx).await;
    invalidate_auth_session_removes_entry(ctx).await;
    invalidate_auth_session_on_missing_key_is_noop(ctx).await;
    upsert_auth_session_overwrites_existing_value(ctx).await;
    update_auth_session_replaces_an_existing_session(ctx).await;
    update_auth_session_on_missing_key_returns_false(ctx).await;
    update_auth_session_does_not_revive_an_expired_session(ctx).await;
    update_auth_session_keeps_the_ttl(ctx).await;
    extend_auth_session_keeps_entry_accessible(ctx).await;
    extend_auth_session_on_missing_key_is_noop(ctx).await;
    extend_auth_session_can_shorten_the_ttl(ctx).await;
    extend_auth_session_does_not_revive_an_expired_session(ctx).await;
    set_auth_session_ignores_the_access_token_expiry(ctx).await;
    large_session_values_round_trip(ctx).await;

    multiple_sessions_are_stored_independently(ctx).await;
    invalidating_one_session_does_not_affect_others(ctx).await;
    custom_table_name_is_used(ctx).await;
    schema_qualified_table_works(ctx).await;
    table_names_with_long_index_names_are_rejected(ctx).await;

    concurrent_writes_do_not_corrupt_data(ctx).await;
    concurrent_reads_return_consistent_values(ctx).await;

    two_tier_cache_with_sql_l2(ctx).await;
    two_tier_code_verifier_stored_in_l2(ctx).await;

    shutdown_does_not_prevent_reads(ctx).await;
}

// ─── Schema ───────────────────────────────────────────────────────────────────

async fn init_schema_is_idempotent(ctx: &TestContext) {
    // Calling init_schema a second time must not return an error.
    ctx.cache
        .init_schema()
        .await
        .expect("second call to init_schema should succeed");
}

// ─── Code verifier ────────────────────────────────────────────────────────────

async fn set_and_get_code_verifier(ctx: &TestContext) {
    ctx.cache
        .set_code_verifier("state-abc", "verifier-xyz")
        .await
        .expect("set_code_verifier failed");

    let result = ctx
        .cache
        .get_code_verifier("state-abc")
        .await
        .expect("get_code_verifier failed");

    assert_eq!(result, Some("verifier-xyz".to_string()));
}

async fn get_code_verifier_missing_key_returns_none(ctx: &TestContext) {
    let result = ctx
        .cache
        .get_code_verifier("nonexistent-state")
        .await
        .expect("get_code_verifier should not error on missing key");

    assert_eq!(result, None);
}

async fn invalidate_code_verifier_removes_entry(ctx: &TestContext) {
    ctx.cache
        .set_code_verifier("state-del", "verifier-del")
        .await
        .expect("set_code_verifier failed");

    assert!(
        ctx.cache
            .get_code_verifier("state-del")
            .await
            .unwrap()
            .is_some()
    );

    ctx.cache
        .invalidate_code_verifier("state-del")
        .await
        .expect("invalidate_code_verifier failed");

    let result = ctx
        .cache
        .get_code_verifier("state-del")
        .await
        .expect("get_code_verifier after invalidation failed");

    assert_eq!(result, None);
}

async fn invalidate_code_verifier_on_missing_key_is_noop(ctx: &TestContext) {
    // Must not return an error even when the key does not exist.
    ctx.cache
        .invalidate_code_verifier("never-set-state")
        .await
        .expect("invalidate on missing key should be a no-op");
}

async fn take_code_verifier_returns_it_once(ctx: &TestContext) {
    ctx.cache
        .set_code_verifier("take-state", "verifier-value")
        .await
        .expect("set_code_verifier failed");

    let first = ctx
        .cache
        .take_code_verifier("take-state")
        .await
        .expect("take");
    let second = ctx
        .cache
        .take_code_verifier("take-state")
        .await
        .expect("take");

    assert_eq!(first.as_deref(), Some("verifier-value"));
    assert_eq!(second, None, "a verifier is single-use");
    assert_eq!(
        ctx.cache
            .get_code_verifier("take-state")
            .await
            .expect("get"),
        None
    );
}

async fn take_code_verifier_missing_key_returns_none(ctx: &TestContext) {
    let result = ctx
        .cache
        .take_code_verifier("never-set")
        .await
        .expect("take");

    assert_eq!(result, None);
}

async fn take_code_verifier_removes_but_ignores_an_expired_row(ctx: &TestContext) {
    ctx.cache
        .set_code_verifier("old-state", "stale-verifier")
        .await
        .expect("set_code_verifier failed");
    ctx.expire_row("cv:old-state").await;

    let result = ctx
        .cache
        .take_code_verifier("old-state")
        .await
        .expect("take");

    assert_eq!(result, None, "an expired verifier must not be returned");
    assert_eq!(
        ctx.count_rows("cv:old-state").await,
        0,
        "the expired row is removed by the take"
    );
}

async fn concurrent_takes_return_the_verifier_once(ctx: &TestContext) {
    let cache = Arc::new(ctx.new_cache_with_table("concurrent_takes").await);
    cache
        .set_code_verifier("race-state", "verifier-value")
        .await
        .expect("set_code_verifier failed");

    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move { cache.take_code_verifier("race-state").await })
        })
        .collect();
    let mut taken = 0;
    for task in tasks {
        if task.await.unwrap().expect("take").is_some() {
            taken += 1;
        }
    }

    assert_eq!(
        taken, 1,
        "exactly one concurrent callback obtains the verifier"
    );
}

async fn upsert_code_verifier_overwrites_existing_value(ctx: &TestContext) {
    ctx.cache
        .set_code_verifier("state-upsert", "first-verifier")
        .await
        .expect("first set_code_verifier failed");

    ctx.cache
        .set_code_verifier("state-upsert", "second-verifier")
        .await
        .expect("second set_code_verifier (upsert) failed");

    let result = ctx
        .cache
        .get_code_verifier("state-upsert")
        .await
        .expect("get_code_verifier after upsert failed");

    assert_eq!(result, Some("second-verifier".to_string()));
}

async fn code_verifier_keys_do_not_clash_with_session_keys(ctx: &TestContext) {
    // Insert a code verifier and a session with the same logical identifier.
    let id = "shared-id";
    ctx.cache
        .set_code_verifier(id, "my-verifier")
        .await
        .expect("set_code_verifier failed");

    let session = support::make_session(id);
    ctx.cache
        .set_auth_session(id, session.clone())
        .await
        .expect("set_auth_session failed");

    // Both must coexist and return their respective values.
    let cv = ctx
        .cache
        .get_code_verifier(id)
        .await
        .expect("get_code_verifier failed");
    assert_eq!(cv, Some("my-verifier".to_string()));

    let sess = ctx
        .cache
        .get_auth_session(id)
        .await
        .expect("get_auth_session failed");
    assert_eq!(sess.unwrap().id_token, session.id_token);
}

/// MySQL stores `cache_key` with the binary `utf8mb4_bin` collation; the other
/// backends compare keys case-sensitively by default.
async fn cache_keys_are_case_sensitive(ctx: &TestContext) {
    ctx.cache
        .set_code_verifier("Case", "upper")
        .await
        .expect("set upper-case verifier");
    ctx.cache
        .set_code_verifier("case", "lower")
        .await
        .expect("set lower-case verifier");

    assert_eq!(
        ctx.cache
            .get_code_verifier("Case")
            .await
            .expect("get upper"),
        Some("upper".to_string())
    );
    assert_eq!(
        ctx.cache
            .get_code_verifier("case")
            .await
            .expect("get lower"),
        Some("lower".to_string())
    );
}

// ─── Auth session ─────────────────────────────────────────────────────────────

async fn set_and_get_auth_session(ctx: &TestContext) {
    let session = support::make_session("tok-set-get");

    ctx.cache
        .set_auth_session("sess-1", session.clone())
        .await
        .expect("set_auth_session failed");

    let retrieved = ctx
        .cache
        .get_auth_session("sess-1")
        .await
        .expect("get_auth_session failed");

    let retrieved = retrieved.expect("expected Some(AuthSession), got None");
    assert_eq!(retrieved.id_token, session.id_token);
    assert_eq!(retrieved.access_token, session.access_token);
    assert_eq!(retrieved.token_type, session.token_type);
    assert_eq!(retrieved.refresh_token, session.refresh_token);
    assert_eq!(retrieved.scope, session.scope);
}

async fn get_auth_session_missing_key_returns_none(ctx: &TestContext) {
    let result = ctx
        .cache
        .get_auth_session("does-not-exist")
        .await
        .expect("get_auth_session should not error on missing key");

    assert_eq!(result, None);
}

async fn invalidate_auth_session_removes_entry(ctx: &TestContext) {
    let session = support::make_session("tok-invalidate");

    ctx.cache
        .set_auth_session("sess-inv", session)
        .await
        .expect("set_auth_session failed");

    assert!(
        ctx.cache
            .get_auth_session("sess-inv")
            .await
            .unwrap()
            .is_some()
    );

    ctx.cache
        .invalidate_auth_session("sess-inv")
        .await
        .expect("invalidate_auth_session failed");

    let result = ctx
        .cache
        .get_auth_session("sess-inv")
        .await
        .expect("get_auth_session after invalidation failed");

    assert_eq!(result, None);
}

async fn invalidate_auth_session_on_missing_key_is_noop(ctx: &TestContext) {
    ctx.cache
        .invalidate_auth_session("never-inserted")
        .await
        .expect("invalidate on missing key should be a no-op");
}

async fn upsert_auth_session_overwrites_existing_value(ctx: &TestContext) {
    let session_v1 = support::make_session("token-v1");
    let session_v2 = support::make_session("token-v2");

    ctx.cache
        .set_auth_session("sess-upsert", session_v1)
        .await
        .expect("first set_auth_session failed");

    ctx.cache
        .set_auth_session("sess-upsert", session_v2.clone())
        .await
        .expect("second set_auth_session (upsert) failed");

    let result = ctx
        .cache
        .get_auth_session("sess-upsert")
        .await
        .expect("get_auth_session after upsert failed")
        .expect("expected Some(AuthSession)");

    assert_eq!(result.id_token, session_v2.id_token);
}

async fn update_auth_session_replaces_an_existing_session(ctx: &TestContext) {
    let session = support::make_session("tok-update");

    ctx.cache
        .set_auth_session("sess-update", session.clone())
        .await
        .expect("set_auth_session failed");

    let mut updated = session.clone();
    updated.access_token = "new-access".to_string();

    assert!(
        ctx.cache
            .update_auth_session("sess-update", updated.clone())
            .await
            .expect("update_auth_session failed"),
        "an existing session must be updated"
    );

    let result = ctx
        .cache
        .get_auth_session("sess-update")
        .await
        .expect("get_auth_session failed")
        .expect("expected Some(AuthSession)");
    assert_eq!(result.access_token, "new-access");
}

async fn update_auth_session_on_missing_key_returns_false(ctx: &TestContext) {
    assert!(
        !ctx.cache
            .update_auth_session("missing", support::make_session("tok-missing"))
            .await
            .expect("update_auth_session should not error on a missing key"),
        "a missing session must not be created"
    );
    assert_eq!(ctx.cache.get_auth_session("missing").await.unwrap(), None);
}

async fn update_auth_session_does_not_revive_an_expired_session(ctx: &TestContext) {
    ctx.cache
        .set_auth_session("sess-expired-update", support::make_session("tok-expired"))
        .await
        .expect("set_auth_session failed");
    ctx.expire_row("session:sess-expired-update").await;

    assert!(
        !ctx.cache
            .update_auth_session("sess-expired-update", support::make_session("tok-new"))
            .await
            .expect("update_auth_session failed"),
        "an expired session must not be updated"
    );
    assert_eq!(
        ctx.cache
            .get_auth_session("sess-expired-update")
            .await
            .unwrap(),
        None,
        "an expired session must stay expired"
    );
}

/// `update_auth_session` replaces the value but leaves `expires_at` untouched.
async fn update_auth_session_keeps_the_ttl(ctx: &TestContext) {
    let id = "sess-update-ttl";
    ctx.cache
        .set_auth_session(id, support::make_session("tok-ttl"))
        .await
        .expect("set_auth_session failed");

    let before = ctx.expires_at(&format!("session:{id}")).await;

    let mut updated = support::make_session("tok-ttl");
    updated.access_token = "new-access".to_string();
    assert!(
        ctx.cache
            .update_auth_session(id, updated)
            .await
            .expect("update_auth_session failed"),
        "an existing session must be updated"
    );

    let after = ctx.expires_at(&format!("session:{id}")).await;
    assert_eq!(
        before, after,
        "update_auth_session must keep the existing TTL"
    );
}

async fn extend_auth_session_keeps_entry_accessible(ctx: &TestContext) {
    let session = support::make_session("tok-extend");

    ctx.cache
        .set_auth_session("sess-extend", session)
        .await
        .expect("set_auth_session failed");

    let extended = ctx
        .cache
        .extend_auth_session("sess-extend", 3600)
        .await
        .expect("extend_auth_session failed");
    assert!(extended, "a live session must report it was extended");

    let result = ctx
        .cache
        .get_auth_session("sess-extend")
        .await
        .expect("get_auth_session after extend failed");

    assert!(
        result.is_some(),
        "session should still be present after TTL extension"
    );
}

async fn extend_auth_session_on_missing_key_is_noop(ctx: &TestContext) {
    let extended = ctx
        .cache
        .extend_auth_session("ghost-session", 3600)
        .await
        .expect("extend on missing session should be a no-op");
    assert!(
        !extended,
        "a missing session must not report it was extended"
    );
}

async fn extend_auth_session_can_shorten_the_ttl(ctx: &TestContext) {
    let id = "sess-shorten";
    ctx.cache
        .set_auth_session(id, support::make_session("tok-shorten"))
        .await
        .expect("set_auth_session failed");

    let before = support::now_secs();
    assert!(
        ctx.cache
            .extend_auth_session(id, 60)
            .await
            .expect("extend_auth_session failed"),
        "an existing session must be extended"
    );
    let after = support::now_secs();

    let expires_at = ctx.expires_at(&format!("session:{id}")).await;

    assert!(
        expires_at >= before + 60 && expires_at <= after + 60,
        "expires_at should be about now + 60, got {expires_at} (before={before}, after={after})"
    );
    assert!(
        expires_at < before + 3600,
        "extend must shorten the TTL, not only lengthen it"
    );
}

async fn extend_auth_session_does_not_revive_an_expired_session(ctx: &TestContext) {
    ctx.cache
        .set_auth_session("sess-expired", support::make_session("tok-expired"))
        .await
        .expect("set_auth_session failed");
    ctx.expire_row("session:sess-expired").await;

    let extended = ctx
        .cache
        .extend_auth_session("sess-expired", 3600)
        .await
        .expect("extend_auth_session failed");
    assert!(!extended, "an expired session must not be extended");
    assert!(
        ctx.cache
            .get_auth_session("sess-expired")
            .await
            .expect("get_auth_session failed")
            .is_none(),
        "an expired session must stay expired"
    );
}

/// The row lifetime comes from `session_ttl_sec`, not from the access token.
async fn set_auth_session_ignores_the_access_token_expiry(ctx: &TestContext) {
    let mut session = support::make_session("tok-old-token");
    // Access token already expired: the session itself is still alive and
    // will be refreshed.
    session.expires = Some(time::OffsetDateTime::now_utc() - time::Duration::hours(1));

    ctx.cache
        .set_auth_session("sess-old-token", session)
        .await
        .expect("set_auth_session failed");

    assert!(
        ctx.cache
            .get_auth_session("sess-old-token")
            .await
            .expect("get_auth_session failed")
            .is_some(),
        "the session row must live for session_ttl_sec"
    );
}

/// MySQL uses `MEDIUMTEXT` for `cache_value`; a value larger than `TEXT`'s
/// 64 KiB limit must round-trip.
async fn large_session_values_round_trip(ctx: &TestContext) {
    let id = "sess-large";
    let mut session = support::make_session("tok-large");
    session.access_token = "x".repeat(100 * 1024);

    ctx.cache
        .set_auth_session(id, session.clone())
        .await
        .expect("set_auth_session failed");

    let stored = ctx
        .cache
        .get_auth_session(id)
        .await
        .expect("get_auth_session failed")
        .expect("expected Some(AuthSession)");
    assert_eq!(stored.access_token, session.access_token);
}

// ─── Multiple independent sessions ───────────────────────────────────────────

async fn multiple_sessions_are_stored_independently(ctx: &TestContext) {
    for i in 0..10u32 {
        let session = support::make_session(&format!("token-{i}"));
        ctx.cache
            .set_auth_session(&format!("multi-sess-{i}"), session)
            .await
            .unwrap_or_else(|e| panic!("set_auth_session {i} failed: {e}"));
    }

    for i in 0..10u32 {
        let result = ctx
            .cache
            .get_auth_session(&format!("multi-sess-{i}"))
            .await
            .unwrap_or_else(|e| panic!("get_auth_session {i} failed: {e}"))
            .unwrap_or_else(|| panic!("session {i} not found"));

        assert_eq!(result.id_token, Some(format!("token-{i}")));
    }
}

async fn invalidating_one_session_does_not_affect_others(ctx: &TestContext) {
    ctx.cache
        .set_auth_session("sess-a", support::make_session("tok-a"))
        .await
        .unwrap();
    ctx.cache
        .set_auth_session("sess-b", support::make_session("tok-b"))
        .await
        .unwrap();

    ctx.cache.invalidate_auth_session("sess-a").await.unwrap();

    assert!(
        ctx.cache
            .get_auth_session("sess-a")
            .await
            .unwrap()
            .is_none(),
        "sess-a should be gone"
    );
    assert!(
        ctx.cache
            .get_auth_session("sess-b")
            .await
            .unwrap()
            .is_some(),
        "sess-b should still exist"
    );
}

// ─── Custom and schema-qualified table names ─────────────────────────────────

async fn custom_table_name_is_used(ctx: &TestContext) {
    let cache = ctx.new_cache_with_table("my_custom_oidc_cache").await;

    cache
        .set_code_verifier("s", "v")
        .await
        .expect("set_code_verifier into custom table failed");

    let result = cache
        .get_code_verifier("s")
        .await
        .expect("get_code_verifier from custom table failed");

    assert_eq!(result, Some("v".to_string()));
}

async fn schema_qualified_table_works(ctx: &TestContext) {
    let table = format!("{}.oidc_cache_schema", ctx.backend.schema());
    let cache = ctx.new_cache_with_table(&table).await;

    // `new_cache_with_table` already ran `init_schema`; a second call must be
    // idempotent for the schema-qualified name too.
    cache
        .init_schema()
        .await
        .expect("idempotent schema-qualified init_schema");

    cache
        .set_code_verifier("s", "v")
        .await
        .expect("set_code_verifier into schema-qualified table failed");
    assert_eq!(
        cache
            .get_code_verifier("s")
            .await
            .expect("get_code_verifier from schema-qualified table failed"),
        Some("v".to_string())
    );
}

/// The derived index name must fit MySQL's 64-byte identifier limit.
async fn table_names_with_long_index_names_are_rejected(ctx: &TestContext) {
    let mut config = SqlCacheConfig::default();
    config.connection_string = ctx.db_url.clone();
    config.table_name = "a".repeat(60);

    assert!(
        matches!(
            SqlAuthCache::new(config).await,
            Err(Error::InvalidConfiguration(_))
        ),
        "a table name whose index name exceeds 64 bytes must be rejected"
    );
}

// ─── Concurrent access ────────────────────────────────────────────────────────

async fn concurrent_writes_do_not_corrupt_data(ctx: &TestContext) {
    let cache = Arc::new(ctx.new_cache_with_table("concurrent_writes").await);
    let mut handles = Vec::new();

    for i in 0..20u32 {
        let cache = Arc::clone(&cache);
        handles.push(tokio::spawn(async move {
            let session = support::make_session(&format!("concurrent-{i}"));
            cache
                .set_auth_session(&format!("concurrent-sess-{i}"), session)
                .await
                .expect("concurrent set_auth_session failed");
        }));
    }

    for handle in handles {
        handle.await.expect("spawned task panicked");
    }

    for i in 0..20u32 {
        let result = cache
            .get_auth_session(&format!("concurrent-sess-{i}"))
            .await
            .unwrap_or_else(|e| panic!("get concurrent-sess-{i} failed: {e}"))
            .unwrap_or_else(|| panic!("concurrent-sess-{i} not found"));

        assert_eq!(result.id_token, Some(format!("concurrent-{i}")));
    }
}

async fn concurrent_reads_return_consistent_values(ctx: &TestContext) {
    let cache = Arc::new(ctx.new_cache_with_table("concurrent_reads").await);
    let session = support::make_session("shared-token");

    cache
        .set_auth_session("shared-sess", session.clone())
        .await
        .expect("initial set_auth_session failed");

    let mut handles = Vec::new();
    for _ in 0..20u32 {
        let cache = Arc::clone(&cache);
        handles.push(tokio::spawn(async move {
            cache
                .get_auth_session("shared-sess")
                .await
                .expect("concurrent get_auth_session failed")
        }));
    }

    for handle in handles {
        let result = handle
            .await
            .expect("spawned task panicked")
            .expect("expected Some(AuthSession)");
        assert_eq!(result.id_token, session.id_token);
    }
}

// ─── Two-tier integration: SQL L2 + Moka L1 ──────────────────────────────────

async fn two_tier_cache_with_sql_l2(ctx: &TestContext) {
    use oidc_session_moka_cache::{TwoTierAuthCache, config::TwoTierCacheConfig};

    let sql_cache = Arc::new(ctx.new_cache_with_table("two_tier_cache").await);

    let two_tier = Arc::new(
        TwoTierAuthCache::new(
            Some(sql_cache as Arc<dyn AuthCache + Send + Sync>),
            TwoTierCacheConfig {
                l1_max_capacity: 100,
                l1_ttl_sec: 60,
                l1_time_to_idle_sec: None,
                enable_l1: true,
            },
        )
        .expect("failed to build TwoTierAuthCache"),
    );

    let session = support::make_session("two-tier-token");

    two_tier
        .set_auth_session("tt-sess", session.clone())
        .await
        .expect("two-tier set_auth_session failed");

    // First read: L1 miss → fetched from the SQL L2 and promoted to L1.
    let result1 = two_tier
        .get_auth_session("tt-sess")
        .await
        .expect("two-tier get_auth_session (1st) failed")
        .expect("expected Some(AuthSession) on first read");

    assert_eq!(result1.id_token, session.id_token);

    // Second read: should be served from L1 (Moka).
    let result2 = two_tier
        .get_auth_session("tt-sess")
        .await
        .expect("two-tier get_auth_session (2nd) failed")
        .expect("expected Some(AuthSession) on second read");

    assert_eq!(result2.id_token, session.id_token);

    // Invalidate through the two-tier cache; both tiers must be cleared.
    two_tier
        .invalidate_auth_session("tt-sess")
        .await
        .expect("two-tier invalidate_auth_session failed");

    let after_invalidation = two_tier
        .get_auth_session("tt-sess")
        .await
        .expect("get after invalidation should not error");

    assert_eq!(
        after_invalidation, None,
        "session should be gone from both tiers"
    );
}

async fn two_tier_code_verifier_stored_in_l2(ctx: &TestContext) {
    use oidc_session_moka_cache::{TwoTierAuthCache, config::TwoTierCacheConfig};

    let sql_cache = Arc::new(ctx.new_cache_with_table("two_tier_cv").await);
    let sql_cache_ref = Arc::clone(&sql_cache);

    let two_tier = TwoTierAuthCache::new(
        Some(sql_cache as Arc<dyn AuthCache + Send + Sync>),
        TwoTierCacheConfig::default(),
    )
    .expect("failed to build TwoTierAuthCache");

    two_tier
        .set_code_verifier("pkce-state", "pkce-verifier")
        .await
        .expect("set_code_verifier via two-tier failed");

    // In two-tier mode, code verifiers are stored in L2 so that any instance
    // can complete the login.
    let in_sql = sql_cache_ref
        .get_code_verifier("pkce-state")
        .await
        .expect("direct SQL get_code_verifier failed");

    assert_eq!(
        in_sql.as_deref(),
        Some("pkce-verifier"),
        "code verifier must be written to the SQL L2 backend"
    );

    // Reading through the two-tier cache finds it as well.
    let via_cache = two_tier
        .get_code_verifier("pkce-state")
        .await
        .expect("get_code_verifier via two-tier failed");

    assert_eq!(via_cache, Some("pkce-verifier".to_string()));
}

// ─── Shutdown ─────────────────────────────────────────────────────────────────

async fn shutdown_does_not_prevent_reads(ctx: &TestContext) {
    let cache = ctx.new_cache_with_table("shutdown_cache").await;
    let session = support::make_session("post-shutdown-token");

    cache
        .set_auth_session("post-shutdown-sess", session.clone())
        .await
        .expect("set before shutdown failed");

    // Signal the background cleanup task to stop.
    cache.shutdown().await;

    // Reads and writes must still work after shutdown.
    let result = cache
        .get_auth_session("post-shutdown-sess")
        .await
        .expect("get after shutdown failed");

    assert_eq!(
        result.map(|s| s.id_token),
        Some(session.id_token),
        "session should still be readable after shutdown"
    );
}
