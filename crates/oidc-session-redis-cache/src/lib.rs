//! Redis-backed [`AuthCache`](oidc_session_core::cache::AuthCache).
//!
//! # Server requirements
//!
//! **Redis 6.2 or later** (or a compatible server implementing the same
//! commands). The cache uses `GETDEL` (6.2) to consume PKCE verifiers
//! atomically and `SET … XX KEEPTTL` (6.0) to update a session without
//! creating it or changing its TTL. On older servers logins fail at the
//! callback and token refreshes fail with a cache error.

use futures_util::future::BoxFuture;
use redis::aio::ConnectionManager;
use redis::{AsyncTypedCommands, Client, ExistenceCheck, SetExpiry, SetOptions};
use tokio::sync::OnceCell;

use oidc_session_core::cache as auth_cache;
use oidc_session_core::errors::Error;
use oidc_session_core::session::AuthSession;

#[cfg(all(feature = "native-tls", feature = "rustls"))]
compile_error!("feature \"native-tls\" and feature \"rustls\" cannot be enabled at the same time");
const CODE_TTL_SEC: u64 = 60;

fn cache_error(err: impl std::fmt::Display) -> Error {
    Error::CacheError(err.to_string())
}

/// Redis key under which a PKCE code verifier is stored.
///
/// The `code_verifier.` prefix is part of the on-disk format: changing it
/// orphans verifiers written by a previous version.
fn code_verifier_key(challenge_state: &str) -> String {
    format!("code_verifier.{challenge_state}")
}

/// Redis key under which an [`AuthSession`] is stored.
///
/// The `session.` prefix is part of the on-disk format: changing it
/// orphans sessions written by a previous version.
fn session_key(session_id: &str) -> String {
    format!("session.{session_id}")
}

pub struct AuthCache {
    client: Client,
    /// Lazily created shared connection. Cloning a [`ConnectionManager`] is
    /// cheap and multiplexes concurrent commands over the same connection.
    connection: OnceCell<ConnectionManager>,
    /// TTL (in seconds) of newly stored sessions. The authentication layer sets
    /// the session's lifetime to `session_max_age` at login and slides it
    /// forward on every request, so this value only applies until then.
    pub ttl_sec: u64,
}

impl AuthCache {
    /// Create a Redis-backed cache. `ttl_sec` is the TTL of newly stored
    /// sessions. The authentication layer sets the session's lifetime to
    /// `session_max_age` at login and slides it forward on every request, so
    /// this value only applies until then.
    ///
    /// No connection is opened here. The first cache operation opens one shared
    /// connection that is reused by every later operation and reconnected
    /// automatically after a dropped connection.
    ///
    /// # TLS
    ///
    /// Without a TLS feature this crate connects without TLS (`redis://`,
    /// `redis+unix://`). A TLS URL (`rediss://`) needs the `rustls` or `native-tls`
    /// feature (mutually exclusive; through `axum-oidc-client`: `redis-rustls` or
    /// `redis-native-tls`); without one, this constructor returns
    /// [`Error::CacheError`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::CacheError`] when `uri` is not a valid Redis URL, or is a
    /// `rediss://` URL and no Redis TLS feature is enabled.
    ///
    /// Returns [`Error::InvalidConfiguration`] when `ttl_sec` is zero, because
    /// every stored session would then expire immediately.
    pub fn new(uri: &str, ttl_sec: u64) -> Result<Self, Error> {
        let client = redis::Client::open(uri).map_err(cache_error)?;
        if ttl_sec == 0 {
            return Err(Error::InvalidConfiguration(
                "ttl_sec must be greater than zero".to_string(),
            ));
        }
        Ok(Self {
            client,
            connection: OnceCell::new(),
            ttl_sec,
        })
    }

    /// Return a clone of the shared connection, creating it on first use.
    ///
    /// The connection is opened inside the async runtime, so construction stays
    /// synchronous and does not require a live Redis server.
    async fn con(&self) -> redis::RedisResult<ConnectionManager> {
        let connection = self
            .connection
            .get_or_try_init(|| ConnectionManager::new(self.client.clone()))
            .await?;
        Ok(connection.clone())
    }
}

impl auth_cache::AuthCache for AuthCache {
    fn get_code_verifier(
        &self,
        challenge_state: &str,
    ) -> BoxFuture<'_, Result<Option<String>, Error>> {
        let code_id = code_verifier_key(challenge_state);
        Box::pin(async move {
            let mut con = self.con().await.map_err(cache_error)?;
            let cache_result = con.get(&code_id).await.map_err(cache_error)?;
            Ok(cache_result)
        })
    }

    fn set_code_verifier(
        &self,
        challenge_state: &str,
        code_verifier: &str,
    ) -> BoxFuture<'_, Result<(), Error>> {
        let code_id = code_verifier_key(challenge_state);
        let code_verifier = code_verifier.to_string();
        Box::pin(async move {
            let mut con = self.con().await.map_err(cache_error)?;
            con.set_ex(&code_id, code_verifier, CODE_TTL_SEC)
                .await
                .map_err(cache_error)?;

            Ok(())
        })
    }

    fn invalidate_code_verifier(&self, challenge_state: &str) -> BoxFuture<'_, Result<(), Error>> {
        let code_id = code_verifier_key(challenge_state);
        Box::pin(async move {
            let mut con = self.con().await.map_err(cache_error)?;
            con.del(&code_id).await.map_err(cache_error)?;
            Ok(())
        })
    }

    fn take_code_verifier(
        &self,
        challenge_state: &str,
    ) -> BoxFuture<'_, Result<Option<String>, Error>> {
        let code_id = code_verifier_key(challenge_state);
        Box::pin(async move {
            let mut con = self.con().await.map_err(cache_error)?;
            // `GETDEL` (Redis >= 6.2) returns the value and deletes the key in
            // one atomic command: two concurrent callbacks for the same state
            // cannot both obtain the verifier.
            let verifier: Option<String> = con.get_del(&code_id).await.map_err(cache_error)?;
            Ok(verifier)
        })
    }

    fn get_auth_session(
        &self,
        session_id: &str,
    ) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
        let session_id = session_key(session_id);
        Box::pin(async move {
            let mut con = self.con().await.map_err(cache_error)?;
            let cache_result = con.get(&session_id).await.map_err(cache_error)?.map(|v| {
                serde_json::from_str::<AuthSession>(&v)
                    .map_err(|e| Error::CacheError(e.to_string()))
            });

            match cache_result {
                Some(result) => {
                    let session = result?;
                    Ok(Some(session))
                }
                None => Ok(None),
            }
        })
    }

    fn set_auth_session(
        &self,
        session_id: &str,
        session: AuthSession,
    ) -> BoxFuture<'_, Result<(), Error>> {
        let session_id = session_key(session_id);
        Box::pin(async move {
            let mut con = self.con().await.map_err(cache_error)?;
            let session = serde_json::to_string(&session).map_err(cache_error)?;
            con.set_ex(&session_id, session, self.ttl_sec)
                .await
                .map_err(cache_error)?;

            Ok(())
        })
    }

    fn invalidate_auth_session(&self, session_id: &str) -> BoxFuture<'_, Result<(), Error>> {
        let session_id = session_key(session_id);
        Box::pin(async move {
            let mut con = self.con().await.map_err(cache_error)?;
            con.del(&session_id).await.map_err(cache_error)?;
            Ok(())
        })
    }

    fn update_auth_session(
        &self,
        session_id: &str,
        session: AuthSession,
    ) -> BoxFuture<'_, Result<bool, Error>> {
        let session_id = session_key(session_id);
        Box::pin(async move {
            let mut con = self.con().await.map_err(cache_error)?;
            let session = serde_json::to_string(&session).map_err(cache_error)?;
            // `XX` only writes when the key exists, and `KEEPTTL` preserves the
            // session's remaining lifetime. A `nil` reply means it was gone.
            let options = SetOptions::default()
                .conditional_set(ExistenceCheck::XX)
                .with_expiration(SetExpiry::KEEPTTL);
            let updated: Option<String> = con
                .set_options(&session_id, session, options)
                .await
                .map_err(cache_error)?;
            Ok(updated.is_some())
        })
    }

    fn extend_auth_session(
        &self,
        session_id: &str,
        ttl: i64,
    ) -> BoxFuture<'_, Result<bool, Error>> {
        let session_id = session_key(session_id);
        Box::pin(async move {
            // Redis `EXPIRE` with a timeout <= 0 deletes the key and still
            // answers 1: the session would be gone while this reports it as
            // extended. Reject it, like the SQL backend does.
            if ttl <= 0 {
                return Err(Error::InvalidConfiguration(format!(
                    "ttl must be greater than zero, got {ttl}"
                )));
            }
            let mut con = self.con().await.map_err(cache_error)?;
            // `EXPIRE` returns 1 when the key exists, 0 otherwise.
            let extended: bool = con.expire(&session_id, ttl).await.map_err(cache_error)?;
            Ok(extended)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oidc_session_core::cache::AuthCache as _;

    #[test]
    fn code_verifier_key_uses_stable_prefix() {
        assert_eq!(code_verifier_key("state-1"), "code_verifier.state-1");
    }

    #[test]
    fn session_key_uses_stable_prefix() {
        assert_eq!(session_key("abc"), "session.abc");
    }

    #[test]
    fn new_rejects_zero_ttl() {
        let result = AuthCache::new("redis://127.0.0.1/", 0);

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
        let err = match result {
            Err(err) => err,
            Ok(_) => unreachable!("expected Err but got Ok"),
        };
        assert!(err.to_string().contains("ttl_sec"), "{err}");
    }

    #[test]
    fn new_accepts_non_zero_ttl() {
        let result = AuthCache::new("redis://127.0.0.1/", 1);

        assert!(result.is_ok());
    }

    #[cfg(not(any(feature = "rustls", feature = "native-tls")))]
    #[test]
    fn a_tls_url_is_rejected_without_a_tls_feature() {
        let result = AuthCache::new("rediss://127.0.0.1/", 60);

        let err = match result {
            Err(err) => err,
            Ok(_) => unreachable!("this crate without a TLS feature has no TLS support"),
        };
        assert!(matches!(err, Error::CacheError(_)), "{err:?}");
        assert!(err.to_string().contains("TLS"), "{err}");
    }

    #[cfg(any(feature = "rustls", feature = "native-tls"))]
    #[test]
    fn a_tls_url_is_accepted_with_a_tls_feature() {
        let result = AuthCache::new("rediss://127.0.0.1/", 60);

        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[tokio::test]
    async fn extend_auth_session_rejects_a_non_positive_ttl() {
        // No Redis server is needed: the TTL is checked before connecting
        // (the cache connects lazily).
        let cache = AuthCache::new("redis://127.0.0.1:1/", 60).expect("valid URL");

        for ttl in [0, -1, i64::MIN] {
            let result = cache.extend_auth_session("session-1", ttl).await;

            assert!(
                matches!(result, Err(Error::InvalidConfiguration(_))),
                "ttl {ttl} must be rejected, got {result:?}"
            );
        }
    }

    fn sample_session() -> AuthSession {
        AuthSession {
            id_token: Some("id".to_string()),
            access_token: "access".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            scope: None,
            expires: None,
        }
    }

    /// Requires a running Redis server (>= 6.2): `REDIS_URL=redis://127.0.0.1/
    /// cargo test --features redis -- --ignored take_code_verifier`. Inside
    /// the devcontainer `REDIS_URL` already points at the bundled `redis`
    /// service.
    #[tokio::test]
    #[ignore = "requires a running Redis server (set REDIS_URL)"]
    async fn take_code_verifier_returns_it_once() {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL must be set");
        let cache = AuthCache::new(&url, 60).expect("valid Redis URL");
        let state = uuid::Uuid::new_v4().to_string();
        cache
            .set_code_verifier(&state, "verifier")
            .await
            .expect("set verifier");

        let first = cache.take_code_verifier(&state).await.expect("take");
        let second = cache.take_code_verifier(&state).await.expect("take");

        assert_eq!(first.as_deref(), Some("verifier"));
        assert_eq!(second, None, "the verifier is single-use");
        assert_eq!(cache.get_code_verifier(&state).await.expect("get"), None);
    }

    /// Requires a running Redis server: `REDIS_URL=redis://127.0.0.1/ cargo test
    /// --features redis -- --ignored extend_auth_session`. Inside the
    /// devcontainer `REDIS_URL` already points at the bundled `redis` service.
    #[tokio::test]
    #[ignore = "requires a running Redis server (set REDIS_URL)"]
    async fn extend_auth_session_extends_the_stored_session_ttl() {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL must be set");
        let cache = AuthCache::new(&url, 5).expect("valid Redis URL");
        let id = uuid::Uuid::new_v4().to_string();

        cache
            .set_auth_session(&id, sample_session())
            .await
            .expect("set session");
        let extended = cache
            .extend_auth_session(&id, 600)
            .await
            .expect("extend session");
        assert!(extended, "an existing session must report it was extended");
        assert!(
            !cache
                .extend_auth_session("missing-session", 600)
                .await
                .expect("extend missing session"),
            "a missing session must not report it was extended"
        );

        let mut con = cache.con().await.expect("redis connection");
        let ttl: i64 = redis::cmd("TTL")
            .arg(session_key(&id))
            .query_async(&mut con)
            .await
            .expect("TTL");
        cache.invalidate_auth_session(&id).await.expect("cleanup");

        assert!(ttl > 5, "session TTL should have been extended, got {ttl}");
    }

    /// Requires a running Redis server: `REDIS_URL=redis://127.0.0.1/ cargo test
    /// --features redis -- --ignored update_auth_session`. Inside the
    /// devcontainer `REDIS_URL` already points at the bundled `redis` service.
    #[tokio::test]
    #[ignore = "requires a running Redis server (set REDIS_URL)"]
    async fn update_auth_session_only_replaces_an_existing_session() {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL must be set");
        let cache = AuthCache::new(&url, 60).expect("valid Redis URL");
        let id = uuid::Uuid::new_v4().to_string();

        assert!(
            !cache
                .update_auth_session(&id, sample_session())
                .await
                .expect("update missing session"),
            "a missing session must not be created"
        );
        assert_eq!(cache.get_auth_session(&id).await.unwrap(), None);

        cache
            .set_auth_session(&id, sample_session())
            .await
            .expect("set session");
        let mut updated = sample_session();
        updated.access_token = "new-access".to_string();

        assert!(
            cache
                .update_auth_session(&id, updated.clone())
                .await
                .expect("update existing session"),
            "an existing session must be updated"
        );
        assert_eq!(cache.get_auth_session(&id).await.unwrap(), Some(updated));

        cache.invalidate_auth_session(&id).await.expect("cleanup");
    }

    /// Requires a running Redis server: `REDIS_URL=redis://127.0.0.1/ cargo test
    /// --features redis -- --ignored connection_is_reused_across_operations`.
    /// Inside the devcontainer `REDIS_URL` already points at the bundled `redis`
    /// service.
    #[tokio::test]
    #[ignore = "requires a running Redis server (set REDIS_URL)"]
    async fn connection_is_reused_across_operations() {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL must be set");
        let cache = AuthCache::new(&url, 60).expect("valid Redis URL");

        let mut first = cache.con().await.expect("first connection");
        let first_id: i64 = redis::cmd("CLIENT")
            .arg("ID")
            .query_async(&mut first)
            .await
            .expect("CLIENT ID");

        let mut second = cache.con().await.expect("second connection");
        let second_id: i64 = redis::cmd("CLIENT")
            .arg("ID")
            .query_async(&mut second)
            .await
            .expect("CLIENT ID");

        assert_eq!(
            first_id, second_id,
            "the cache must reuse one underlying Redis connection"
        );
    }

    #[test]
    fn new_rejects_invalid_url() {
        assert!(matches!(
            AuthCache::new("not a redis url", 60),
            Err(Error::CacheError(_))
        ));
    }

    #[test]
    fn new_accepts_valid_url_without_connecting() {
        assert!(AuthCache::new("redis://127.0.0.1:1/", 60).is_ok());
    }
}
