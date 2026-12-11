//! Shared, refreshable JWKS cache used by [`JwtLayer`](crate::jwt::JwtLayer).
//!
//! A [`JwksStore`] is created once by
//! [`JwtConfigurationBuilder::build`](super::JwtConfigurationBuilder::build)
//! and shared (via `Arc`) by every clone of the configuration, so a key set
//! fetched after a provider rotates its keys is reused by all later requests.
//!
//! Refreshes are:
//! - **single-flight**: concurrent callers wait for one fetch and reuse its
//!   result instead of each hitting the JWKS endpoint;
//! - **throttled**: at most one fetch per `min_refresh_interval`, so tokens
//!   carrying random `kid`s cannot be used to make the server flood the
//!   provider with requests;
//! - **detached from the caller**: each refresh runs in a spawned task that
//!   owns a handle to the store, so a caller that is cancelled (client
//!   disconnect, timeout) does not abort it. The fetch still completes, arms
//!   the throttle and publishes its result, and cancelling requests cannot be
//!   used to bypass the throttle;
//! - **age-limited**: a set older than `max_age` is refreshed before use. If
//!   that refresh fails or is throttled, the stale set is still used (with a
//!   warning) until it is `max_age + stale_grace` old; after that, tokens are
//!   rejected until a refresh succeeds. When the grace period ends, one
//!   fetch is attempted even if the throttle would forbid it (the throttle
//!   counts from the last attempt, the grace period from the last
//!   successful fetch); after that the throttle applies again;
//! - **validated**: a fetched set with no key usable for the configured
//!   algorithm (for example a transient `{"keys":[]}`) is not published. It
//!   counts as a failed fetch: the current set is kept and the throttle is
//!   armed. This also applies to a provider that empties its set on purpose:
//!   the old keys are then trusted until `max_age + stale_grace`, as when
//!   the provider is down.

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use jsonwebtoken::Algorithm;

use super::Jwks;
use crate::errors::Error;

struct JwksSnapshot {
    keys: Arc<Jwks>,
    fetched_at: Instant,
}

pub(crate) struct JwksStore {
    current: RwLock<Arc<JwksSnapshot>>,
    /// Where to re-fetch the key set from, with the client built once for it.
    /// `None` when the key set cannot be refreshed.
    source: Option<(String, reqwest::Client)>,
    /// The configured signing algorithm: a refreshed set must hold a key
    /// usable for it.
    algorithm: Algorithm,
    min_refresh_interval: Duration,
    /// Maximum age of a cached set before it is refreshed before use.
    max_age: Duration,
    /// How long past `max_age` a stale set may still be used when its
    /// refresh fails or is throttled.
    stale_grace: Duration,
    /// Time of the last completed fetch attempt (successful or not). Also
    /// serialises refreshes: it is held for the duration of a fetch.
    last_refresh: tokio::sync::Mutex<Option<Instant>>,
}

impl JwksStore {
    pub(crate) fn new(
        jwks: Jwks,
        source: Option<(String, reqwest::Client)>,
        algorithm: Algorithm,
        min_refresh_interval: Duration,
        max_age: Duration,
        stale_grace: Duration,
    ) -> Self {
        Self {
            current: RwLock::new(Arc::new(JwksSnapshot {
                keys: Arc::new(jwks),
                // The initial fetch happened in the builder.
                fetched_at: Instant::now(),
            })),
            source,
            algorithm,
            min_refresh_interval,
            max_age,
            stale_grace,
            // The initial fetch happened in the builder; allow an immediate
            // refresh so a rotation right after start-up is picked up.
            last_refresh: tokio::sync::Mutex::new(None),
        }
    }

    /// The key set currently in use.
    pub(crate) fn current(&self) -> Arc<Jwks> {
        self.snapshot().keys.clone()
    }

    fn snapshot(&self) -> Arc<JwksSnapshot> {
        // A poisoned lock still holds a valid `Arc<JwksSnapshot>`.
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn is_stale(&self) -> bool {
        self.snapshot().fetched_at.elapsed() >= self.max_age
    }

    #[cfg(test)]
    pub(crate) fn stale_grace(&self) -> Duration {
        self.stale_grace
    }

    /// Whether a stale snapshot is still within the grace period.
    fn within_grace(&self, snapshot: &JwksSnapshot) -> bool {
        snapshot.fetched_at.elapsed() < self.max_age.saturating_add(self.stale_grace)
    }

    /// Whether `snapshot`'s grace period has ended since the fetch attempt
    /// that ended at `last_attempt`.
    ///
    /// The throttle is measured from the last attempt, the grace period from
    /// the last successful fetch: an attempt that failed shortly before the
    /// end of the grace period would otherwise block every fetch until the
    /// throttle ends, rejecting all tokens even when the provider is back.
    /// So one fetch is allowed past the throttle when the grace period ends;
    /// after it, the throttle applies again.
    fn grace_ended_since(&self, snapshot: &JwksSnapshot, last_attempt: Instant) -> bool {
        let Some(grace_end) = snapshot
            .fetched_at
            .checked_add(self.max_age.saturating_add(self.stale_grace))
        else {
            return false;
        };
        last_attempt < grace_end && Instant::now() >= grace_end
    }

    /// Return the current key set, refreshing it first when it is older than
    /// `max_age`.
    ///
    /// When the refresh fails or is throttled, the stale set is still
    /// returned (with a warning) while it is younger than
    /// `max_age + stale_grace`; after that an error is returned instead of the
    /// old keys (fail closed). A store without a JWKS endpoint (static key
    /// set) has nothing to refresh and always returns its keys.
    pub(crate) async fn current_or_refresh(self: &Arc<Self>) -> Result<Arc<Jwks>, Error> {
        if !self.is_stale() {
            return Ok(self.current());
        }

        let stale = self.snapshot();
        match self.refresh().await {
            None => Ok(stale.keys.clone()),
            Some(Ok(fresh)) => {
                // The same pointer means the refresh was throttled. If the set
                // is still stale, fail closed rather than trust old keys.
                if Arc::ptr_eq(&fresh, &stale.keys) && self.is_stale() {
                    return self.stale_or_reject(
                        &stale,
                        "the refresh is throttled",
                        Error::InvalidResponse(
                            "JWKS key set is stale and could not be refreshed yet".to_string(),
                        ),
                    );
                }
                Ok(fresh)
            }
            Some(Err(err)) => {
                let reason = format!("the refresh failed: {err}");
                self.stale_or_reject(&stale, &reason, err)
            }
        }
    }

    /// A stale set could not be refreshed: keep using it within the grace
    /// period, otherwise fail closed with `err`.
    fn stale_or_reject(
        &self,
        stale: &JwksSnapshot,
        reason: &str,
        err: Error,
    ) -> Result<Arc<Jwks>, Error> {
        let age_secs = stale.fetched_at.elapsed().as_secs();
        if self.within_grace(stale) {
            tracing::warn!(
                age_secs,
                max_age_secs = self.max_age.as_secs(),
                grace_secs = self.stale_grace.as_secs(),
                "JWKS key set is stale and {reason}; still using it within the grace period"
            );
            return Ok(stale.keys.clone());
        }
        tracing::warn!(
            age_secs,
            max_age_secs = self.max_age.as_secs(),
            grace_secs = self.stale_grace.as_secs(),
            "JWKS key set is stale, past the grace period, and {reason}; rejecting tokens"
        );
        Err(err)
    }

    /// Re-fetch the key set, subject to single-flight and throttling.
    ///
    /// Returns:
    /// - `None` when the store has no JWKS endpoint;
    /// - `Some(Ok(set))` with a freshly fetched set, a set fetched by a
    ///   concurrent caller while this one waited, or — when throttled — the
    ///   current set unchanged;
    /// - `Some(Err(_))` when the fetch failed (the current set is kept).
    ///
    /// The refresh runs in a spawned task that owns a clone of the store.
    /// Dropping this future drops only the `JoinHandle`, which does not abort
    /// the task: a started fetch completes, arms the throttle and publishes
    /// its result, so cancelled requests cannot be used to trigger
    /// back-to-back fetches. The client's timeouts bound how long it can run.
    pub(crate) async fn refresh(self: &Arc<Self>) -> Option<Result<Arc<Jwks>, Error>> {
        self.source.as_ref()?;
        let store = Arc::clone(self);
        let task = tokio::spawn(async move { store.refresh_inner().await });
        task.await.unwrap_or_else(|err| {
            Some(Err(Error::InvalidResponse(format!(
                "JWKS refresh task failed: {err}"
            ))))
        })
    }

    /// Body of [`refresh`](Self::refresh): single-flight, throttle, fetch.
    async fn refresh_inner(&self) -> Option<Result<Arc<Jwks>, Error>> {
        let (uri, client) = self.source.as_ref()?;

        let seen = self.snapshot();
        let mut last_refresh = self.last_refresh.lock().await;

        // Another caller refreshed while we were waiting for the lock.
        let current = self.snapshot();
        if !Arc::ptr_eq(&seen, &current) {
            return Some(Ok(current.keys.clone()));
        }

        let throttled = last_refresh.is_some_and(|last| {
            last.elapsed() < self.min_refresh_interval && !self.grace_ended_since(&current, last)
        });
        if throttled {
            tracing::debug!(
                jwks_uri = %uri,
                "JWKS refresh throttled; reusing current key set"
            );
            return Some(Ok(current.keys.clone()));
        }

        let fetched = fetch_jwks(client, uri)
            .await
            .and_then(|jwks| self.usable(jwks, uri))
            .map(Arc::new);
        if let Err(err) = &fetched {
            tracing::warn!(jwks_uri = %uri, error = %err, "JWKS refresh failed");
        }
        // Record the attempt so a failing endpoint is also throttled. This
        // runs in the detached task, so it happens even when the caller that
        // started the refresh was cancelled.
        *last_refresh = Some(Instant::now());
        if let Ok(fresh) = &fetched {
            *self
                .current
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(JwksSnapshot {
                keys: fresh.clone(),
                fetched_at: Instant::now(),
            });
        }
        Some(fetched)
    }
}

impl JwksStore {
    /// Accept a fetched set only if it holds a key usable for the configured
    /// algorithm. Publishing one that does not would reject every token
    /// until the next allowed refresh, so it is treated as a failed fetch and
    /// the current set is kept.
    fn usable(&self, jwks: Jwks, uri: &str) -> Result<Jwks, Error> {
        // The `compatible_key` error lists the provider's keys: not repeated
        // in the logs on every refresh cycle.
        if super::compatible_key(&jwks, self.algorithm).is_err() {
            return Err(Error::InvalidResponse(format!(
                "refreshed JWKS from {uri} has no key usable for {:?} ({} keys); \
                 the current key set is kept",
                self.algorithm,
                jwks.keys.len()
            )));
        }
        Ok(jwks)
    }
}

async fn fetch_jwks(client: &reqwest::Client, uri: &str) -> Result<Jwks, Error> {
    client
        .get(uri)
        .send()
        .await
        .map_err(crate::http_client::request_error)?
        .error_for_status()
        .map_err(|e| Error::InvalidResponse(format!("JWKS refresh request to {uri} failed: {e}")))?
        .json::<Jwks>()
        .await
        .map_err(|e| {
            Error::InvalidResponse(format!("Failed to parse refreshed JWKS from {uri}: {e}"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const JWKS_A: &str = r#"{"keys":[{"kty":"oct","kid":"a","k":"c2VjcmV0"}]}"#;
    const JWKS_B: &str = r#"{"keys":[{"kty":"oct","kid":"b","k":"c2VjcmV0"}]}"#;

    fn jwks(json: &str) -> Jwks {
        serde_json::from_str(json).expect("valid JWKS")
    }

    fn kids(set: &Jwks) -> Vec<String> {
        set.keys.iter().filter_map(|k| k.kid.clone()).collect()
    }

    async fn store_with_endpoint(
        server: &mut mockito::ServerGuard,
        body: &str,
        interval: Duration,
        max_age: Duration,
    ) -> (Arc<JwksStore>, mockito::Mock) {
        let mock = server
            .mock("GET", "/jwks")
            .with_header("content-type", "application/json")
            .with_body(body)
            .expect_at_least(0)
            .create_async()
            .await;
        let uri = format!("{}/jwks", server.url());
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            Some((uri, reqwest::Client::new())),
            Algorithm::HS256,
            interval,
            max_age,
            Duration::ZERO,
        ));
        (store, mock)
    }

    #[tokio::test]
    async fn store_without_endpoint_cannot_refresh() {
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            None,
            Algorithm::HS256,
            Duration::from_secs(60),
            Duration::from_secs(300),
            Duration::ZERO,
        ));

        assert!(store.refresh().await.is_none());
    }

    #[tokio::test]
    async fn refresh_persists_the_new_key_set() {
        let mut server = mockito::Server::new_async().await;
        let (store, mock) = store_with_endpoint(
            &mut server,
            JWKS_B,
            Duration::from_secs(60),
            Duration::from_secs(300),
        )
        .await;

        let fresh = store
            .refresh()
            .await
            .expect("refreshable")
            .expect("fetch ok");

        assert_eq!(kids(&fresh), ["b"]);
        assert_eq!(kids(&store.current()), ["b"], "new set must be stored");
        mock.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn refreshes_within_interval_are_throttled() {
        let mut server = mockito::Server::new_async().await;
        let (store, mock) = store_with_endpoint(
            &mut server,
            JWKS_A,
            Duration::from_secs(60),
            Duration::from_secs(300),
        )
        .await;

        for _ in 0..5 {
            store
                .refresh()
                .await
                .expect("refreshable")
                .expect("fetch ok");
        }

        mock.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn refresh_is_allowed_again_after_interval() {
        let mut server = mockito::Server::new_async().await;
        let (store, mock) = store_with_endpoint(
            &mut server,
            JWKS_A,
            Duration::ZERO,
            Duration::from_secs(300),
        )
        .await;

        store
            .refresh()
            .await
            .expect("refreshable")
            .expect("fetch ok");
        store
            .refresh()
            .await
            .expect("refreshable")
            .expect("fetch ok");

        mock.expect(2).assert_async().await;
    }

    #[tokio::test]
    async fn concurrent_refreshes_share_one_fetch() {
        // Callers that queued behind the fetch reuse its result (single-flight);
        // callers that arrive after it are throttled. Either way: one fetch,
        // and everyone sees the new set.
        let mut server = mockito::Server::new_async().await;
        let (store, mock) = store_with_endpoint(
            &mut server,
            JWKS_B,
            Duration::from_secs(60),
            Duration::from_secs(300),
        )
        .await;

        let tasks: Vec<_> = (0..10)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move { store.refresh().await })
            })
            .collect();
        for task in tasks {
            let fresh = task.await.unwrap().expect("refreshable").expect("fetch ok");
            assert_eq!(kids(&fresh), ["b"]);
        }

        mock.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn failed_refresh_keeps_current_set_and_is_throttled() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/jwks")
            .with_status(500)
            .expect_at_least(0)
            .create_async()
            .await;
        let uri = format!("{}/jwks", server.url());
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            Some((uri, reqwest::Client::new())),
            Algorithm::HS256,
            Duration::from_secs(60),
            Duration::from_secs(300),
            Duration::ZERO,
        ));

        assert!(store.refresh().await.expect("refreshable").is_err());
        assert!(
            store.refresh().await.expect("refreshable").is_ok(),
            "throttled"
        );

        assert_eq!(kids(&store.current()), ["a"]);
        mock.expect(1).assert_async().await;
    }

    /// A hanging JWKS endpoint must not block refreshing requests forever:
    /// the client timeout releases the refresh lock and every waiter.
    #[tokio::test]
    async fn refresh_against_a_silent_endpoint_releases_all_waiters() {
        use crate::HttpTimeouts;
        use crate::http_client::build_http_client;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _accepting = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        let client = build_http_client(
            None,
            false,
            HttpTimeouts {
                connect: Duration::from_secs(1),
                request: Duration::from_millis(200),
            },
        )
        .unwrap();
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            Some((format!("http://{addr}/jwks"), client)),
            Algorithm::HS256,
            Duration::from_secs(60),
            Duration::from_secs(300),
            Duration::ZERO,
        ));

        let waiters: Vec<_> = (0..3)
            .map(|_| {
                let store = Arc::clone(&store);
                tokio::spawn(async move { store.refresh().await })
            })
            .collect();
        let all = tokio::time::timeout(Duration::from_secs(5), async {
            let mut results = Vec::new();
            for waiter in waiters {
                results.push(waiter.await.unwrap());
            }
            results
        })
        .await
        .expect("refresh must not hang");

        // One caller got the timeout; the others were throttled and reuse the
        // current key set.
        assert_eq!(all.iter().filter(|r| matches!(r, Some(Err(_)))).count(), 1);
        assert_eq!(kids(&store.current()), ["a"], "current set is kept");
    }

    /// JWKS endpoint that counts connections and answers each one with
    /// `body` after `delay`, so a test can cancel a caller mid-fetch.
    async fn slow_jwks_endpoint(
        body: &'static str,
        delay: Duration,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&connections);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let _ = socket.read(&mut request).await;
                    tokio::time::sleep(delay).await;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}/jwks"), connections)
    }

    /// Wait until the store publishes a set with the given kids.
    async fn wait_for_kids(store: &JwksStore, expected: &[&str]) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while kids(&store.current()) != expected {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the refresh must complete in the background");
    }

    #[tokio::test]
    async fn cancelled_caller_does_not_abort_refresh() {
        let (uri, connections) = slow_jwks_endpoint(JWKS_B, Duration::from_millis(200)).await;
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            Some((uri, reqwest::Client::new())),
            Algorithm::HS256,
            Duration::from_secs(60),
            Duration::from_secs(300),
            Duration::ZERO,
        ));

        let refresh_store = Arc::clone(&store);
        let caller = tokio::spawn(async move { refresh_store.refresh().await });
        // Cancel the caller while the fetch is in flight.
        tokio::time::sleep(Duration::from_millis(50)).await;
        caller.abort();
        let _ = caller.await;

        // The fetch still completes and publishes the new set...
        wait_for_kids(&store, &["b"]).await;
        // ...and arms the throttle: the next refresh does not fetch again.
        let next = store
            .refresh()
            .await
            .expect("refreshable")
            .expect("throttled, current set");
        assert_eq!(kids(&next), ["b"]);
        assert_eq!(
            connections.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "exactly one fetch"
        );
    }

    #[tokio::test]
    async fn cancelled_callers_cannot_bypass_throttle() {
        let (uri, connections) = slow_jwks_endpoint(JWKS_B, Duration::from_millis(200)).await;
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            Some((uri, reqwest::Client::new())),
            Algorithm::HS256,
            Duration::from_secs(60),
            Duration::from_secs(300),
            Duration::ZERO,
        ));

        // An attacker repeatedly triggers a refresh and resets the request
        // while the fetch is in flight.
        for _ in 0..5 {
            let refresh_store = Arc::clone(&store);
            let caller = tokio::spawn(async move { refresh_store.refresh().await });
            tokio::time::sleep(Duration::from_millis(20)).await;
            caller.abort();
            let _ = caller.await;
        }
        wait_for_kids(&store, &["b"]).await;
        for _ in 0..5 {
            store
                .refresh()
                .await
                .expect("refreshable")
                .expect("throttled, current set");
        }

        assert_eq!(
            connections.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "cancelled callers must not cause more than one fetch per interval"
        );
    }

    #[tokio::test]
    async fn fresh_set_is_not_refetched() {
        let mut server = mockito::Server::new_async().await;
        let (store, mock) = store_with_endpoint(
            &mut server,
            JWKS_B,
            Duration::from_secs(60),
            Duration::from_secs(300),
        )
        .await;

        let current = store.current_or_refresh().await.expect("fresh set");

        assert_eq!(kids(&current), ["a"]);
        mock.expect(0).assert_async().await;
    }

    #[tokio::test]
    async fn stale_set_is_refreshed_before_use() {
        let mut server = mockito::Server::new_async().await;
        let (store, mock) =
            store_with_endpoint(&mut server, JWKS_B, Duration::ZERO, Duration::ZERO).await;

        let current = store.current_or_refresh().await.expect("refreshed set");

        assert_eq!(kids(&current), ["b"]);
        mock.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn refresh_updates_fetched_at() {
        let mut server = mockito::Server::new_async().await;
        let (store, mock) = store_with_endpoint(
            &mut server,
            JWKS_B,
            Duration::ZERO,
            Duration::from_secs(300),
        )
        .await;

        store
            .refresh()
            .await
            .expect("refreshable")
            .expect("fetch ok");
        let current = store.current_or_refresh().await.expect("fresh set");

        assert_eq!(kids(&current), ["b"]);
        mock.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn stale_set_fails_closed_when_refresh_fails() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/jwks")
            .with_status(500)
            .expect_at_least(0)
            .create_async()
            .await;
        let uri = format!("{}/jwks", server.url());
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            Some((uri, reqwest::Client::new())),
            Algorithm::HS256,
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
        ));

        assert!(store.current_or_refresh().await.is_err());
        mock.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn stale_set_fails_closed_when_refresh_is_throttled() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/jwks")
            .with_status(500)
            .expect_at_least(0)
            .create_async()
            .await;
        let uri = format!("{}/jwks", server.url());
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            Some((uri, reqwest::Client::new())),
            Algorithm::HS256,
            Duration::from_secs(60),
            Duration::ZERO,
            Duration::ZERO,
        ));

        // Arm the throttle with a failed refresh.
        assert!(store.refresh().await.expect("refreshable").is_err());
        assert!(store.current_or_refresh().await.is_err());
        mock.expect(1).assert_async().await;
    }

    /// Store whose JWKS endpoint always fails, with a key set that is stale
    /// immediately (`max_age` zero) and the given grace period.
    async fn stale_store_with_failing_endpoint(
        server: &mut mockito::ServerGuard,
        interval: Duration,
        grace: Duration,
    ) -> (Arc<JwksStore>, mockito::Mock) {
        let mock = server
            .mock("GET", "/jwks")
            .with_status(500)
            .expect_at_least(0)
            .create_async()
            .await;
        let uri = format!("{}/jwks", server.url());
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            Some((uri, reqwest::Client::new())),
            Algorithm::HS256,
            interval,
            Duration::ZERO,
            grace,
        ));
        (store, mock)
    }

    #[tokio::test]
    async fn stale_set_is_used_within_grace_after_failed_refresh() {
        let mut server = mockito::Server::new_async().await;
        let (store, mock) =
            stale_store_with_failing_endpoint(&mut server, Duration::ZERO, Duration::from_secs(60))
                .await;

        let current = store
            .current_or_refresh()
            .await
            .expect("within the grace period the stale set is still used");

        assert_eq!(kids(&current), ["a"]);
        mock.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn stale_set_is_used_within_grace_when_refresh_is_throttled() {
        let mut server = mockito::Server::new_async().await;
        let (store, mock) = stale_store_with_failing_endpoint(
            &mut server,
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .await;

        // First request: the fetch fails (arming the throttle), grace applies.
        assert!(store.current_or_refresh().await.is_ok());
        // Later requests: throttled, still within the grace period.
        for _ in 0..3 {
            let current = store.current_or_refresh().await.expect("within grace");
            assert_eq!(kids(&current), ["a"]);
        }
        mock.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn stale_set_is_rejected_past_grace() {
        let mut server = mockito::Server::new_async().await;
        let (store, _mock) = stale_store_with_failing_endpoint(
            &mut server,
            Duration::ZERO,
            Duration::from_millis(50),
        )
        .await;

        tokio::time::sleep(Duration::from_millis(100)).await;

        assert!(
            store.current_or_refresh().await.is_err(),
            "past max_age + grace the stale set must not be trusted"
        );
    }

    /// JWKS endpoint that answers `500` until `healthy` is set, then `JWKS_B`.
    /// Counts connections.
    async fn switchable_jwks_endpoint() -> (
        String,
        Arc<std::sync::atomic::AtomicBool>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::Ordering::SeqCst;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let healthy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (flag, counter) = (Arc::clone(&healthy), Arc::clone(&connections));
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                counter.fetch_add(1, SeqCst);
                let healthy = flag.load(SeqCst);
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let _ = socket.read(&mut request).await;
                    let (status, body) = if healthy {
                        ("200 OK", JWKS_B)
                    } else {
                        ("500 Internal Server Error", "")
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}/jwks"), healthy, connections)
    }

    /// A stale set (`max_age` zero) with a short grace period and a long
    /// throttle, refreshed from a switchable endpoint.
    async fn store_with_short_grace() -> (
        Arc<JwksStore>,
        Arc<std::sync::atomic::AtomicBool>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (uri, healthy, connections) = switchable_jwks_endpoint().await;
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            Some((uri, reqwest::Client::new())),
            Algorithm::HS256,
            Duration::from_secs(60),
            Duration::ZERO,
            Duration::from_millis(500),
        ));
        (store, healthy, connections)
    }

    /// A failed refresh inside the grace period arms the throttle past the
    /// end of the grace period. When the grace period ends, one fetch must
    /// still be attempted, so a provider that is back is used at once instead
    /// of answering `503` until the throttle ends.
    #[tokio::test]
    async fn a_refresh_is_attempted_when_the_grace_period_ends_despite_the_throttle() {
        use std::sync::atomic::Ordering::SeqCst;
        let (store, healthy, connections) = store_with_short_grace().await;

        let within = store.current_or_refresh().await.expect("within grace");
        assert_eq!(kids(&within), ["a"]);
        assert_eq!(
            connections.load(SeqCst),
            1,
            "failed fetch arms the throttle"
        );

        healthy.store(true, SeqCst);
        tokio::time::sleep(Duration::from_millis(600)).await;

        let after = store
            .current_or_refresh()
            .await
            .expect("the provider is back: the fetch at the end of grace must be made");
        assert_eq!(kids(&after), ["b"]);
        assert_eq!(connections.load(SeqCst), 2);
    }

    /// The fetch at the end of the grace period is a single one: when it
    /// fails, the throttle applies again.
    #[tokio::test]
    async fn only_one_fetch_bypasses_the_throttle_when_the_grace_period_ends() {
        use std::sync::atomic::Ordering::SeqCst;
        let (store, _healthy, connections) = store_with_short_grace().await;

        assert!(store.current_or_refresh().await.is_ok(), "within grace");
        tokio::time::sleep(Duration::from_millis(600)).await;
        for _ in 0..5 {
            assert!(
                store.current_or_refresh().await.is_err(),
                "past grace and the provider is down"
            );
        }

        assert_eq!(
            connections.load(SeqCst),
            2,
            "one fetch in grace, one at its end"
        );
    }

    /// Refreshed sets with no key usable for HS256 (the test algorithm).
    const UNUSABLE_SETS: [(&str, &str); 3] = [
        ("empty", r#"{"keys":[]}"#),
        (
            "encryption key only",
            r#"{"keys":[{"kty":"oct","kid":"b","use":"enc","k":"c2VjcmV0"}]}"#,
        ),
        (
            "key of another type only",
            r#"{"keys":[{"kty":"RSA","kid":"b","n":"AQAB","e":"AQAB"}]}"#,
        ),
    ];

    /// A refreshed set with no key usable for the configured algorithm would
    /// reject every token. It is treated as a failed fetch: the current set
    /// is kept and the attempt arms the throttle.
    #[tokio::test]
    async fn a_refreshed_set_without_a_usable_key_is_not_published() {
        for (case, body) in UNUSABLE_SETS {
            let mut server = mockito::Server::new_async().await;
            let (store, mock) = store_with_endpoint(
                &mut server,
                body,
                Duration::from_secs(60),
                Duration::from_secs(300),
            )
            .await;

            let refreshed = store.refresh().await.expect("refreshable");

            assert!(refreshed.is_err(), "{case}: must count as a failed fetch");
            assert_eq!(kids(&store.current()), ["a"], "{case}: current set kept");
            store
                .refresh()
                .await
                .expect("refreshable")
                .expect("throttled, current set");
            mock.expect(1).assert_async().await;
        }
    }

    /// A stale set whose refresh returns an unusable set is still used
    /// within the grace period, like after any failed fetch.
    #[tokio::test]
    async fn a_stale_set_is_kept_within_grace_when_the_refreshed_set_is_unusable() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/jwks")
            .with_header("content-type", "application/json")
            .with_body(UNUSABLE_SETS[0].1)
            .expect_at_least(0)
            .create_async()
            .await;
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            Some((format!("{}/jwks", server.url()), reqwest::Client::new())),
            Algorithm::HS256,
            Duration::ZERO,
            Duration::ZERO,
            Duration::from_secs(60),
        ));

        let current = store.current_or_refresh().await.expect("within grace");

        assert_eq!(kids(&current), ["a"]);
        mock.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn static_key_set_ignores_max_age() {
        let store = Arc::new(JwksStore::new(
            jwks(JWKS_A),
            None,
            Algorithm::HS256,
            Duration::from_secs(60),
            Duration::ZERO,
            Duration::ZERO,
        ));

        let current = store.current_or_refresh().await.expect("static set");

        assert_eq!(kids(&current), ["a"]);
    }
}
