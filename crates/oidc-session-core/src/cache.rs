use futures_util::future::BoxFuture;

use crate::errors::Error;
use crate::session::AuthSession;

pub trait AuthCache {
    fn get_code_verifier(
        &self,
        challenge_state: &str,
    ) -> BoxFuture<'_, Result<Option<String>, Error>>;
    fn set_code_verifier(
        &self,
        challenge_state: &str,
        code_verifier: &str,
    ) -> BoxFuture<'_, Result<(), Error>>;
    fn invalidate_code_verifier(&self, challenge_state: &str) -> BoxFuture<'_, Result<(), Error>>;
    /// Return the code verifier stored for `challenge_state` and remove it,
    /// so it can be used only once. Returns `Ok(None)` when there is none.
    ///
    /// The default implementation is **not atomic**: it reads the verifier
    /// and then deletes it, so two concurrent callbacks for the same state can
    /// both obtain it. Custom caches should override it with an atomic
    /// take-and-delete (e.g. Redis `GETDEL`, SQL `DELETE … RETURNING`). The
    /// built-in caches do.
    fn take_code_verifier(
        &self,
        challenge_state: &str,
    ) -> BoxFuture<'_, Result<Option<String>, Error>>
    where
        Self: Sync,
    {
        let challenge_state = challenge_state.to_string();
        Box::pin(async move {
            let verifier = self.get_code_verifier(&challenge_state).await?;
            if verifier.is_some() {
                self.invalidate_code_verifier(&challenge_state).await?;
            }
            Ok(verifier)
        })
    }

    fn get_auth_session(&self, id: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>>;
    /// Read a session from the source of truth, bypassing any process-local
    /// copy, and bring that copy up to date. Returns `Ok(None)` when there is
    /// no such live session.
    ///
    /// The middleware calls this, under the per-session lock, before it
    /// spends a refresh token: with several replicas, another replica may
    /// already have refreshed the session (and, with rotating refresh tokens,
    /// consumed the one held in a local copy).
    ///
    /// The default implementation calls [`AuthCache::get_auth_session`],
    /// which is correct for caches without a local tier (Redis, SQL). Caches
    /// that keep a process-local copy in front of a shared store must
    /// override it; the built-in two-tier cache does.
    fn reload_auth_session(&self, id: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
        self.get_auth_session(id)
    }
    fn set_auth_session(&self, id: &str, session: AuthSession) -> BoxFuture<'_, Result<(), Error>>;
    fn invalidate_auth_session(&self, id: &str) -> BoxFuture<'_, Result<(), Error>>;
    /// Replace an existing session; returns `Ok(false)` when it no longer
    /// exists. Must not create the session, and should keep its TTL (the
    /// built-in Redis and SQL caches do; the middleware extends the session
    /// after every request anyway, so a backend that resets it is harmless).
    ///
    /// The default implementation is **not atomic** and resets the TTL: it
    /// reads the session and then writes it back with `set_auth_session`.
    /// Custom caches should override it with an atomic conditional write
    /// (e.g. Redis `SET … XX KEEPTTL`) so a logout on another replica cannot be
    /// undone by a concurrent refresh.
    fn update_auth_session(
        &self,
        id: &str,
        session: AuthSession,
    ) -> BoxFuture<'_, Result<bool, Error>>
    where
        Self: Sync,
    {
        let id = id.to_string();
        Box::pin(async move {
            if self.get_auth_session(&id).await?.is_none() {
                return Ok(false);
            }
            self.set_auth_session(&id, session).await?;
            Ok(true)
        })
    }
    /// Extend the lifetime of a stored, **unexpired** session to `ttl` seconds
    /// from now.
    ///
    /// Returns `Ok(true)` when the session existed and was extended, and
    /// `Ok(false)` when there is no such live session (never stored, already
    /// expired, or invalidated). Implementations must not revive an expired
    /// session.
    ///
    /// `ttl` must be greater than zero. The built-in Redis and SQL caches
    /// return [`Error::InvalidConfiguration`] otherwise (Redis would delete
    /// the key), and so does the in-memory-only two-tier mode, which keeps
    /// each session for `ttl` (bounded by its configured `l1_ttl_sec`).
    fn extend_auth_session(&self, id: &str, ttl: i64) -> BoxFuture<'_, Result<bool, Error>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// Minimal in-memory cache that relies on the default
    /// [`AuthCache::update_auth_session`] and
    /// [`AuthCache::take_code_verifier`] implementations.
    #[derive(Default)]
    struct MemoryCache {
        sessions: Mutex<HashMap<String, AuthSession>>,
        verifiers: Mutex<HashMap<String, String>>,
    }

    impl AuthCache for MemoryCache {
        fn get_code_verifier(&self, state: &str) -> BoxFuture<'_, Result<Option<String>, Error>> {
            let value = self.verifiers.lock().unwrap().get(state).cloned();
            Box::pin(async move { Ok(value) })
        }
        fn set_code_verifier(
            &self,
            state: &str,
            verifier: &str,
        ) -> BoxFuture<'_, Result<(), Error>> {
            self.verifiers
                .lock()
                .unwrap()
                .insert(state.to_string(), verifier.to_string());
            Box::pin(async { Ok(()) })
        }
        fn invalidate_code_verifier(&self, state: &str) -> BoxFuture<'_, Result<(), Error>> {
            self.verifiers.lock().unwrap().remove(state);
            Box::pin(async { Ok(()) })
        }
        fn get_auth_session(&self, id: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
            let value = self.sessions.lock().unwrap().get(id).cloned();
            Box::pin(async move { Ok(value) })
        }
        fn set_auth_session(
            &self,
            id: &str,
            session: AuthSession,
        ) -> BoxFuture<'_, Result<(), Error>> {
            self.sessions
                .lock()
                .unwrap()
                .insert(id.to_string(), session);
            Box::pin(async { Ok(()) })
        }
        fn invalidate_auth_session(&self, id: &str) -> BoxFuture<'_, Result<(), Error>> {
            self.sessions.lock().unwrap().remove(id);
            Box::pin(async { Ok(()) })
        }
        fn extend_auth_session(&self, _: &str, _: i64) -> BoxFuture<'_, Result<bool, Error>> {
            Box::pin(async { Ok(true) })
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

    #[tokio::test]
    async fn default_take_code_verifier_returns_it_once() {
        let cache = MemoryCache::default();
        cache
            .set_code_verifier("state-1", "verifier")
            .await
            .unwrap();

        let first = cache.take_code_verifier("state-1").await.unwrap();
        let second = cache.take_code_verifier("state-1").await.unwrap();

        assert_eq!(first.as_deref(), Some("verifier"));
        assert_eq!(second, None, "a verifier is single-use");
        assert!(cache.verifiers.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn default_take_code_verifier_of_an_unknown_state_is_none() {
        let cache = MemoryCache::default();

        assert_eq!(cache.take_code_verifier("missing").await.unwrap(), None);
    }

    #[tokio::test]
    async fn default_update_auth_session_replaces_an_existing_session() {
        let cache = MemoryCache::default();
        cache.set_auth_session("s", sample_session()).await.unwrap();

        let mut updated = sample_session();
        updated.access_token = "new-access".to_string();

        assert!(
            cache
                .update_auth_session("s", updated.clone())
                .await
                .unwrap(),
            "an existing session must be updated"
        );
        assert_eq!(cache.get_auth_session("s").await.unwrap(), Some(updated));
    }

    #[tokio::test]
    async fn default_update_auth_session_does_not_create_a_missing_session() {
        let cache = MemoryCache::default();

        assert!(
            !cache
                .update_auth_session("missing", sample_session())
                .await
                .unwrap(),
            "a missing session must not be created"
        );
        assert_eq!(cache.get_auth_session("missing").await.unwrap(), None);
    }

    #[tokio::test]
    async fn default_reload_auth_session_reads_like_get_auth_session() {
        let cache = MemoryCache::default();
        cache.set_auth_session("s", sample_session()).await.unwrap();

        assert_eq!(
            cache.reload_auth_session("s").await.unwrap(),
            Some(sample_session())
        );
        assert_eq!(cache.reload_auth_session("missing").await.unwrap(), None);
    }

    // Test that AuthCache can be used as a trait object
    #[test]
    fn test_dyn_compatible() {
        fn accepts_trait_object(_cache: Box<dyn AuthCache>) {
            // This function exists only to verify that AuthCache can be used as a trait object
        }

        fn accepts_ref_trait_object(_cache: &dyn AuthCache) {
            // This function exists only to verify that AuthCache can be used as a trait object reference
        }

        // If this compiles, the trait is object-safe
        let _ = accepts_trait_object;
        let _ = accepts_ref_trait_object;
    }
}
