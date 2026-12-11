use axum::http::{StatusCode, request::Parts};
use axum_extra::extract::PrivateCookieJar;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::OffsetDateTime;
use tracing::Instrument;

use crate::{
    authentication::{
        OAuthConfiguration, SESSION_KEY,
        cache::AuthCache,
        calculate_token_expiration,
        client_auth::{apply_client_auth, client_auth_params, error_in_ok_body, is_client_error},
        id_token::{Expected, id_token_subject, validate_id_token},
        session::AuthSession,
        session_lock::session_lock,
    },
    errors::Error,
};

/// Response structure for token refresh requests. The tokens are redacted in
/// the `Debug` output.
#[derive(Deserialize, Serialize)]
pub struct RefreshTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: Option<i64>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
    pub id_token: Option<String>,
}

impl std::fmt::Debug for RefreshTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::redact::{Redacted, redacted};
        f.debug_struct("RefreshTokenResponse")
            .field("access_token", &Redacted)
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &redacted(&self.refresh_token))
            .field("scope", &self.scope)
            .field("id_token", &redacted(&self.id_token))
            .finish()
    }
}

/// Refresh tokens using the refresh token flow
pub async fn refresh_tokens(
    client: &Client,
    configuration: &OAuthConfiguration,
    session: &AuthSession,
) -> Result<RefreshTokenResponse, Error> {
    let refresh_token = session
        .refresh_token
        .as_deref()
        .ok_or_else(|| Error::MissingPatameter("refresh_token".to_owned()))?;

    let mut params = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    params.extend(client_auth_params(
        configuration.client_auth_method,
        &configuration.client_id,
        &configuration.client_secret,
    ));

    let url = reqwest::Url::parse(&configuration.token_endpoint)
        .map_err(|_| Error::NotValidUri(configuration.token_endpoint.clone()))?;

    let request = client
        .post(url)
        // Some providers (e.g. GitHub) reply form-encoded unless JSON is requested.
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&params);
    let res = apply_client_auth(
        request,
        &configuration.client_id,
        &configuration.client_secret,
        configuration.client_auth_method,
    )
    .send()
    .await
    .map_err(crate::http_client::request_error)?;

    match res.status() {
        StatusCode::OK => {
            let body = res
                .text()
                .await
                .map_err(crate::http_client::request_error)?;
            // GitHub answers a dead refresh token with `200` and an error body.
            if let Some(err) = error_in_ok_body(&body) {
                return Err(err);
            }
            serde_json::from_str::<RefreshTokenResponse>(&body)
                .map_err(|err| Error::Request(format!("invalid token refresh response: {err}")))
        }
        status => {
            let error_text = res.text().await.unwrap_or_default();
            Err(Error::from_status_code(status, error_text))
        }
    }
}

fn is_expired(session: &AuthSession) -> bool {
    let now = OffsetDateTime::now_utc();
    session.expires.map(|exp| exp <= now).unwrap_or(false)
}

/// Whether the token endpoint rejected the refresh token for good, so the
/// session can never be refreshed again and must be dropped.
///
/// Any `4xx` answer to a refresh request counts. RFC 6749 §5.2 answers a dead
/// refresh token with `400` `invalid_grant`, but providers differ: Auth0 uses
/// `403` "Unknown or invalid refresh token", and Rauthy 0.37 used its own error
/// format with `404` `NotFound` (a rotated, revoked or logged-out refresh
/// token), `401` `JwtToken` or `403` `Forbidden` (an expired one). Rauthy 0.38
/// answers `400` `invalid_grant` for a refresh token used too early (before
/// its `nbf`) or malformed.
///
/// A `200` whose body is an error (GitHub, Slack) counts as a `400` only for
/// codes that mean the refresh token is dead (`bad_refresh_token`,
/// `invalid_refresh_token`, …); any other code counts as a provider failure
/// (see `client_auth::error_in_ok_body`).
///
/// Exceptions, where the session is kept and a later request retries:
/// - a body with a client-level error — RFC 6749 §5.2 `invalid_client`,
///   `unauthorized_client` or `unsupported_grant_type`, or a provider's own
///   (GitHub `incorrect_client_credentials`, Slack / Salesforce
///   `invalid_client_id`, …; see `client_auth`) — which reports
///   a client misconfiguration (wrong credentials, refresh grant not
///   allowed), not a dead refresh token;
/// - `407 Proxy Authentication Required`, `408 Request Timeout` and
///   `429 Too Many Requests` (proxy credentials, transient);
/// - every `5xx` and every non-HTTP failure (provider or network outage).
///
/// Trade-off: a `4xx` that is not about the refresh token — a provider that
/// reports a wrong client secret without an RFC client-level code (e.g.
/// Rauthy's `401` `Unauthorized`), or a proxy answering `403` / `404` in front
/// of the token endpoint — also drops the session, so the user logs in again.
fn refresh_token_rejected(err: &Error) -> bool {
    let body = match err {
        Error::BadRequest(body)
        | Error::Unauthorized(body)
        | Error::Forbidden(body)
        | Error::NotFound(body) => body,
        Error::UnknownStatusCode(status, body)
            if (400..500).contains(status) && !matches!(status, 407 | 408) =>
        {
            body
        }
        // 429, 5xx, network errors, …
        _ => return false,
    };
    !is_client_error(body)
}

async fn load_session(
    cache: &Arc<dyn AuthCache + Send + Sync>,
    session_id: &str,
) -> Result<AuthSession, Error> {
    cache
        .get_auth_session(session_id)
        .await
        .map_err(|err| Error::CacheAccessError(format!("{err:?}")))?
        .ok_or(Error::SessionExpired)
}

/// Like [`load_session`], but reads the source of truth, bypassing any
/// process-local copy (see [`AuthCache::reload_auth_session`]).
async fn reload_session(
    cache: &Arc<dyn AuthCache + Send + Sync>,
    session_id: &str,
) -> Result<AuthSession, Error> {
    cache
        .reload_auth_session(session_id)
        .await
        .map_err(|err| Error::CacheAccessError(format!("{err:?}")))?
        .ok_or(Error::SessionExpired)
}

/// Extract and potentially refresh an authentication session.
///
/// Concurrent calls for the same expired session within this process perform
/// a single refresh: the first caller refreshes and stores the session, the
/// others wait and then reuse the stored result. This matters for providers
/// that rotate refresh tokens, where a second refresh with the old token is
/// rejected (e.g. `invalid_grant`).
///
/// Before refreshing, the session is re-read from the source of truth
/// ([`AuthCache::reload_auth_session`]), bypassing any process-local copy:
/// when another replica has already refreshed it, that session is used and
/// no refresh happens; otherwise the refresh uses the latest stored refresh
/// token. Replicas may therefore hold different (valid) access and ID tokens
/// for the same session. Two replicas refreshing at the same moment are not
/// coordinated.
///
/// The refresh runs in a spawned task that holds the per-session lock. If the
/// caller is cancelled (e.g. the client disconnects) after the token request
/// was sent, the task still stores the new tokens before releasing the lock,
/// so the cancellation cannot lose a refresh token the provider has just
/// rotated. (A runtime shutdown still aborts the task.) If storing them
/// fails, the refreshed session is returned anyway, since its tokens are
/// valid, and the failure is logged: if the write was not applied and the
/// provider rotates refresh tokens, the stored refresh token is now spent and
/// the next refresh fails.
///
/// # Panics
///
/// Panics when called outside a Tokio runtime (it spawns a task).
pub async fn extract_and_refresh_session(
    cache: &Arc<dyn AuthCache + Send + Sync>,
    config: &Arc<OAuthConfiguration>,
    client: &Arc<Client>,
    session_id: &str,
) -> Result<AuthSession, Error> {
    let session = load_session(cache, session_id).await?;
    if !is_expired(&session) {
        return Ok(session);
    }

    // Waiting for the lock spends nothing, so it may be cancelled freely.
    let guard = session_lock(session_id).lock_owned().await;

    // Dropping the `JoinHandle` (when this future is cancelled) does not
    // abort the task. The task keeps the request's span, so its logs stay
    // attributed to the request even after it was cancelled.
    let task = tokio::spawn(
        refresh_under_lock(
            guard,
            cache.clone(),
            config.clone(),
            client.clone(),
            session_id.to_string(),
        )
        .instrument(tracing::Span::current()),
    );
    // A panic in the task is reported by the panic hook, and the returned
    // error is logged when it becomes a response.
    task.await.unwrap_or_else(|err| {
        Err(Error::SessionUpdateFailed(format!(
            "token refresh task failed: {err}"
        )))
    })
}

/// Body of [`extract_and_refresh_session`] once the per-session lock is held.
/// Owns everything it uses, so it can run detached from the request; the lock
/// is released when it returns.
async fn refresh_under_lock(
    _guard: tokio::sync::OwnedMutexGuard<()>,
    cache: Arc<dyn AuthCache + Send + Sync>,
    config: Arc<OAuthConfiguration>,
    client: Arc<Client>,
    session_id: String,
) -> Result<AuthSession, Error> {
    let (cache, config, client, session_id) = (&cache, &config, &client, session_id.as_str());

    // Another request, possibly on another replica, may have refreshed the
    // session while we waited: re-read it from the source of truth, never
    // from a local copy, before spending its refresh token.
    let mut session = reload_session(cache, session_id).await?;
    if !is_expired(&session) {
        return Ok(session);
    }

    // If no refresh token is present, we cannot refresh — treat as expired
    if session.refresh_token.is_none() {
        return Err(Error::SessionExpired);
    }

    // Token is expired, try to refresh it
    match refresh_tokens(client, config, &session).await {
        Ok(refresh_response) => {
            // Update session with new token information
            session.access_token = refresh_response.access_token;
            session.token_type = refresh_response.token_type;

            // Update refresh token if provided
            if let Some(new_refresh_token) = refresh_response.refresh_token {
                session.refresh_token = Some(new_refresh_token);
            }

            // Update ID token if provided. Validate it first: a refreshed ID
            // token must belong to this client, be unexpired, and identify
            // the same user as the one it replaces (OIDC Core 1.0 §12.2).
            // The `sub` check applies only when the stored ID token carries a
            // `sub` (it was validated when stored). The login nonce is not
            // stored in the session, so it is not checked here (some
            // providers omit or change it on refresh).
            if let Some(new_id_token) = refresh_response.id_token {
                let original_subject = session.id_token.as_deref().and_then(id_token_subject);
                let validation = validate_id_token(
                    &new_id_token,
                    &Expected {
                        client_id: &config.client_id,
                        issuer: config.issuer.as_deref(),
                        nonce: None,
                        subject: original_subject.as_deref(),
                    },
                );
                // The provider has already issued (and, if it rotates refresh
                // tokens, consumed the old one for) this response. Keeping
                // the session would leave it holding a used refresh token:
                // the next refresh would fail or, with reuse detection,
                // revoke the user's whole token family. Drop the session so
                // the user logs in again, as for a rejected refresh token.
                if let Err(err) = validation {
                    invalidate_after_failed_refresh(cache, session_id, &err).await;
                    return Err(Error::TokenRefreshFailedAuth(format!(
                        "refreshed ID token rejected: {err}"
                    )));
                }
                session.id_token = Some(new_id_token);
            }

            // Update scope if provided
            if let Some(new_scope) = refresh_response.scope {
                session.scope = Some(new_scope);
            }

            // Calculate the new expiration time exactly as a login does. When
            // the provider sends no `expires_in` (only RECOMMENDED by RFC 6749
            // §5.1) and no `token_max_age` is configured, the token has no
            // known lifetime: clear the expiry. Keeping the old value, which
            // is already in the past, would refresh again on every request.
            session.expires =
                calculate_token_expiration(refresh_response.expires_in, config.token_max_age);

            // Save the updated session back to cache. The write is
            // conditional: a logout (possibly on another replica) that removed
            // the session while the token request was in flight must win.
            let updated = match cache.update_auth_session(session_id, session.clone()).await {
                Ok(updated) => updated,
                Err(err) => {
                    // The provider has issued new tokens. They are valid, so
                    // this request uses them. The write may not have been
                    // applied: if the provider rotates refresh tokens, the
                    // stored session may then hold a spent one, its next
                    // refresh fails and the user has to log in again.
                    // Logged here because nothing else reports it. No
                    // session id or token values.
                    tracing::error!(
                        error = %err,
                        "refreshed tokens could not be stored; using them for this request (with a rotating provider, the stored refresh token may now be spent)"
                    );
                    return Ok(session);
                }
            };
            if !updated {
                return Err(Error::SessionExpired);
            }
        }
        // A dead refresh token will never work again: drop the session so
        // later requests fail fast instead of retrying the refresh. The user
        // must log in again (401).
        Err(err) if refresh_token_rejected(&err) => {
            // The session lock only serialises refreshes within this process.
            // Another replica may have refreshed the session at the same
            // moment, rotating the refresh token we just sent: then the
            // stored session is live and holds a different refresh token, so
            // use it rather than log the user out.
            let spent = session.refresh_token.as_deref();
            if let Some(current) = session_refreshed_elsewhere(cache, session_id, spent).await {
                return Ok(current);
            }
            invalidate_after_failed_refresh(cache, session_id, &err).await;
            return Err(Error::TokenRefreshFailedAuth(format!("{err:?}")));
        }
        // Anything else (network error, timeout, provider 5xx, …) is a
        // provider-side failure: keep the session, it may refresh on a later
        // request, and answer 502 rather than "log in again".
        Err(err) => {
            return Err(Error::BadGateway(format!("token refresh failed: {err}")));
        }
    }

    Ok(session)
}

/// After the token endpoint rejected the refresh token, return the stored
/// session when another replica
/// has refreshed it concurrently: it still exists, is unexpired, and holds a
/// refresh token other than `spent`. Returns `None` otherwise, including when
/// the session cannot be read (logged), so the caller drops the session.
///
/// This cannot help with providers that detect refresh-token reuse: they
/// revoke the whole token family when the losing request presents the old
/// token, and the winner's tokens stop working too.
async fn session_refreshed_elsewhere(
    cache: &Arc<dyn AuthCache + Send + Sync>,
    session_id: &str,
    spent: Option<&str>,
) -> Option<AuthSession> {
    let current = match cache.reload_auth_session(session_id).await {
        Ok(Some(current)) => current,
        Ok(None) => return None,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed to re-read the session after a rejected refresh token"
            );
            return None;
        }
    };

    if is_expired(&current) {
        return None;
    }
    if current.refresh_token.as_deref() == spent {
        return None;
    }

    tracing::debug!("refresh token was rotated by a concurrent refresh; using the stored session");
    Some(current)
}

/// Drop a session whose refresh failed for good (dead refresh token, or a
/// refresh response that cannot be trusted), so later requests fail fast with
/// "log in again" instead of retrying the refresh. Best effort: a cache error
/// is logged, and the caller still answers 401.
///
/// The drop itself is logged: the refresh runs detached from the request, so
/// when the request was cancelled nothing else would report it. `reason` is
/// logged with `Debug`, which escapes control characters in provider text.
async fn invalidate_after_failed_refresh(
    cache: &Arc<dyn AuthCache + Send + Sync>,
    session_id: &str,
    reason: &Error,
) {
    tracing::warn!(
        reason = ?reason,
        "session dropped after a failed token refresh; the user must log in again"
    );
    if let Err(cache_err) = cache.invalidate_auth_session(session_id).await {
        tracing::warn!(
            error = %cache_err,
            reason = ?reason,
            "failed to invalidate session after a failed token refresh"
        );
    }
}

/// Convert the result of a required extractor into the value of its
/// `Optional*` counterpart.
///
/// "Not logged in" outcomes become `None` silently; anything else (cache
/// outage, missing configuration, provider failure) also becomes `None` — the
/// optional extractors never reject — but is logged, so a misconfiguration
/// does not just look like every user being anonymous.
pub(crate) fn optional<T>(result: Result<T, Error>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(
            Error::SessionNotFound
            | Error::SessionExpired
            | Error::MissingIdToken
            | Error::TokenRefreshFailedAuth(_),
        ) => None,
        Err(err) => {
            tracing::warn!(error = %err, "optional authentication extractor failed");
            None
        }
    }
}

/// Shared authentication logic for token extractors
/// This function handles the common session extraction logic
pub async fn extract_auth_session(parts: &mut Parts) -> Result<AuthSession, Error> {
    // Clone everything we need upfront to avoid lifetime issues
    let cache = parts
        .extensions
        .get::<Arc<dyn AuthCache + Send + Sync>>()
        .cloned();

    let config = parts.extensions.get::<Arc<OAuthConfiguration>>().cloned();

    let client = parts.extensions.get::<Arc<Client>>().cloned();

    let headers = parts.headers.clone();

    // Check cache
    let cache = cache.ok_or(Error::AuthCacheNotConfigured)?;

    // Check config
    let config = config.ok_or(Error::OAuthConfigNotConfigured)?;

    // Check client
    let client = client.ok_or(Error::HttpClientNotConfigured)?;

    // Extract the session ID from the private cookie jar
    let jar = PrivateCookieJar::from_headers(&headers, config.private_cookie_key.clone());

    let session_id = jar
        .get(SESSION_KEY)
        .map(|cookie| cookie.value().to_string())
        .ok_or(Error::SessionNotFound)?;

    // Extract and refresh session if needed
    let session = extract_and_refresh_session(&cache, &config, &client, &session_id).await?;

    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_of_the_refresh_response_redacts_the_tokens() {
        let response = RefreshTokenResponse {
            access_token: "SECRET-ACCESS-TOKEN".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(3600),
            refresh_token: Some("SECRET-REFRESH-TOKEN".to_string()),
            scope: Some("openid".to_string()),
            id_token: Some("SECRET-ID-TOKEN".to_string()),
        };
        for output in [format!("{response:?}"), format!("{response:#?}")] {
            assert!(!output.contains("SECRET"), "{output}");
            assert!(
                output.contains("Bearer") && output.contains("3600"),
                "{output}"
            );
        }
    }

    use crate::authentication::{
        logout::handle_default_logout::DefaultLogoutHandler,
        router::test_helpers::{create_test_config, parts_with_session_cookie},
        session_lock::session_lock,
    };
    use futures_util::future::BoxFuture;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use time::Duration;

    /// In-memory session store.
    #[derive(Default)]
    struct SessionCache {
        sessions: Mutex<HashMap<String, AuthSession>>,
        /// When set, `update_auth_session` removes the session and reports it
        /// was gone, simulating a logout during the token request.
        reject_update: bool,
        /// When set, `update_auth_session` fails with a cache error.
        fail_update: bool,
        /// When set, the next `reload_auth_session` returns the stored session
        /// and then replaces it with this one, simulating another replica
        /// refreshing the session while this one's token request is in flight.
        concurrent_refresh: Mutex<Option<AuthSession>>,
        /// Order of applied writes: `update` (session replaced) and
        /// `invalidate`.
        writes: Mutex<Vec<&'static str>>,
    }

    impl AuthCache for SessionCache {
        fn get_code_verifier(&self, _state: &str) -> BoxFuture<'_, Result<Option<String>, Error>> {
            Box::pin(async { Ok(None) })
        }

        fn set_code_verifier(&self, _state: &str, _v: &str) -> BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }

        fn invalidate_code_verifier(&self, _state: &str) -> BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }

        fn get_auth_session(&self, id: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
            let value = self.sessions.lock().unwrap().get(id).cloned();
            Box::pin(async move { Ok(value) })
        }

        fn reload_auth_session(
            &self,
            id: &str,
        ) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
            let mut sessions = self.sessions.lock().unwrap();
            let value = sessions.get(id).cloned();
            if let Some(refreshed) = self.concurrent_refresh.lock().unwrap().take() {
                sessions.insert(id.to_string(), refreshed);
            }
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
            self.writes.lock().unwrap().push("invalidate");
            Box::pin(async { Ok(()) })
        }

        fn update_auth_session(
            &self,
            id: &str,
            session: AuthSession,
        ) -> BoxFuture<'_, Result<bool, Error>> {
            if self.fail_update {
                return Box::pin(async { Err(Error::CacheError("store unavailable".to_string())) });
            }
            if self.reject_update {
                self.sessions.lock().unwrap().remove(id);
                return Box::pin(async { Ok(false) });
            }

            let mut sessions = self.sessions.lock().unwrap();
            let exists = sessions.contains_key(id);
            if exists {
                sessions.insert(id.to_string(), session);
                self.writes.lock().unwrap().push("update");
            }
            Box::pin(async move { Ok(exists) })
        }

        fn extend_auth_session(&self, _id: &str, _ttl: i64) -> BoxFuture<'_, Result<bool, Error>> {
            Box::pin(async { Ok(true) })
        }
    }

    fn expired_session() -> AuthSession {
        AuthSession {
            id_token: Some("old-id".to_string()),
            access_token: "old-access".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: Some("refresh-1".to_string()),
            scope: None,
            expires: Some(OffsetDateTime::now_utc() - Duration::minutes(1)),
        }
    }

    struct Fixture {
        server: mockito::ServerGuard,
        cache: Arc<dyn AuthCache + Send + Sync>,
        store: Arc<SessionCache>,
        config: Arc<OAuthConfiguration>,
        client: Arc<Client>,
        session_id: String,
    }

    async fn fixture() -> Fixture {
        fixture_with_cache(SessionCache::default()).await
    }

    async fn fixture_with_cache(cache: SessionCache) -> Fixture {
        let server = mockito::Server::new_async().await;
        let mut config = create_test_config();
        config.token_endpoint = format!("{}/token", server.url());
        let store = Arc::new(cache);
        let session_id = uuid::Uuid::new_v4().to_string();
        store
            .sessions
            .lock()
            .unwrap()
            .insert(session_id.clone(), expired_session());
        Fixture {
            server,
            cache: store.clone(),
            store,
            config: Arc::new(config),
            client: Arc::new(Client::new()),
            session_id,
        }
    }

    #[tokio::test]
    async fn concurrent_requests_refresh_an_expired_session_once() {
        let mut f = fixture().await;
        // A rotating provider: the refresh token can be used only once.
        let token_mock = f
            .server
            .mock("POST", "/token")
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"access_token":"new-access","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-2"}"#,
            )
            .expect_at_least(0)
            .create_async()
            .await;

        let tasks: Vec<_> = (0..10)
            .map(|_| {
                let (cache, config, client, id) = (
                    f.cache.clone(),
                    f.config.clone(),
                    f.client.clone(),
                    f.session_id.clone(),
                );
                tokio::spawn(async move {
                    extract_and_refresh_session(&cache, &config, &client, &id).await
                })
            })
            .collect();
        for task in tasks {
            let session = task.await.unwrap().expect("session should be refreshed");
            assert_eq!(session.access_token, "new-access");
            assert_eq!(session.refresh_token.as_deref(), Some("refresh-2"));
        }

        token_mock.expect(1).assert_async().await;
    }

    #[tokio::test]
    async fn refresh_with_client_secret_post_sends_the_secret_in_the_body() {
        let mut f = fixture().await;
        let mut config = (*f.config).clone();
        config.client_auth_method = crate::authentication::ClientAuthMethod::SecretPost;
        f.config = Arc::new(config);

        let token_mock = f
            .server
            .mock("POST", "/token")
            .match_header("authorization", mockito::Matcher::Missing)
            .match_body(mockito::Matcher::AllOf(vec![
                mockito::Matcher::UrlEncoded("client_id".to_string(), "test-client".to_string()),
                mockito::Matcher::UrlEncoded(
                    "client_secret".to_string(),
                    "test-secret".to_string(),
                ),
            ]))
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"access_token":"new-access","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-2"}"#,
            )
            .expect(1)
            .create_async()
            .await;

        let session = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect("session should be refreshed");
        assert_eq!(session.access_token, "new-access");
        token_mock.assert_async().await;
    }

    /// Token endpoint that rotates refresh-1 → refresh-2, signals when the
    /// request arrives, and answers only after `delay` (mockito runs on its
    /// own thread, so the blocking sleep does not stall the test runtime).
    async fn mock_slow_refresh(
        f: &mut Fixture,
        delay: std::time::Duration,
    ) -> (mockito::Mock, tokio::sync::oneshot::Receiver<()>) {
        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let received_tx = Mutex::new(Some(received_tx));
        let mock = f
            .server
            .mock("POST", "/token")
            .match_body(mockito::Matcher::UrlEncoded(
                "refresh_token".to_string(),
                "refresh-1".to_string(),
            ))
            .with_header("content-type", "application/json")
            .with_body_from_request(move |_| {
                if let Some(tx) = received_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                std::thread::sleep(delay);
                br#"{"access_token":"new-access","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-2"}"#.to_vec()
            })
            .expect(1)
            .create_async()
            .await;
        (mock, received_rx)
    }

    /// Wait until the stored session holds `refresh_token`, or give up.
    async fn wait_for_stored_refresh_token(f: &Fixture, refresh_token: &str) -> bool {
        for _ in 0..100 {
            let stored = f.store.sessions.lock().unwrap().get(&f.session_id).cloned();
            if stored.and_then(|s| s.refresh_token).as_deref() == Some(refresh_token) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_refresh_cancelled_after_the_token_request_still_stores_the_new_tokens() {
        let mut f = fixture().await;
        let (token_mock, received) =
            mock_slow_refresh(&mut f, std::time::Duration::from_millis(200)).await;

        let request = {
            let (cache, config, client, id) = (
                f.cache.clone(),
                f.config.clone(),
                f.client.clone(),
                f.session_id.clone(),
            );
            tokio::spawn(
                async move { extract_and_refresh_session(&cache, &config, &client, &id).await },
            )
        };

        // The provider has the request (and will rotate refresh-1); the
        // client disconnects before the response arrives.
        received.await.unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());

        assert!(
            wait_for_stored_refresh_token(&f, "refresh-2").await,
            "the rotated refresh token must be stored despite the cancellation"
        );
        let stored = f.store.sessions.lock().unwrap()[&f.session_id].clone();
        assert_eq!(stored.access_token, "new-access");
        token_mock.assert_async().await;
    }

    #[tokio::test]
    async fn a_request_waiting_behind_a_cancelled_refresh_reuses_its_result() {
        let mut f = fixture().await;
        let (token_mock, received) =
            mock_slow_refresh(&mut f, std::time::Duration::from_millis(200)).await;

        let spawn_request = |f: &Fixture| {
            let (cache, config, client, id) = (
                f.cache.clone(),
                f.config.clone(),
                f.client.clone(),
                f.session_id.clone(),
            );
            tokio::spawn(
                async move { extract_and_refresh_session(&cache, &config, &client, &id).await },
            )
        };

        let first = spawn_request(&f);
        received.await.unwrap();
        // A second request queues on the session lock, then the first one is
        // cancelled while its token request is in flight.
        let second = spawn_request(&f);
        tokio::task::yield_now().await;
        first.abort();

        let session = second
            .await
            .unwrap()
            .expect("the waiting request must get the refreshed session");
        assert_eq!(session.refresh_token.as_deref(), Some("refresh-2"));
        // Only one token request: the waiter did not resend refresh-1.
        token_mock.assert_async().await;
    }

    /// One replica: a two-tier cache (process-local L1) over the shared store.
    #[cfg(feature = "moka-cache")]
    fn replica(store: &Arc<SessionCache>) -> Arc<dyn AuthCache + Send + Sync> {
        use crate::authentication::moka::{TwoTierAuthCache, config::TwoTierCacheConfig};

        let shared: Arc<dyn AuthCache + Send + Sync> = store.clone();
        Arc::new(TwoTierAuthCache::new(Some(shared), TwoTierCacheConfig::default()).unwrap())
    }

    #[cfg(feature = "moka-cache")]
    async fn mock_refresh(
        f: &mut Fixture,
        sent_refresh_token: &str,
        new_refresh_token: &str,
    ) -> mockito::Mock {
        f.server
            .mock("POST", "/token")
            .match_body(mockito::Matcher::UrlEncoded(
                "refresh_token".to_string(),
                sent_refresh_token.to_string(),
            ))
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"access_token":"new-access","token_type":"Bearer","expires_in":3600,"refresh_token":"{new_refresh_token}"}}"#
            ))
            .expect(1)
            .create_async()
            .await
    }

    #[cfg(feature = "moka-cache")]
    #[tokio::test]
    async fn a_replica_uses_the_session_another_replica_refreshed() {
        let mut f = fixture().await;
        let token_mock = mock_refresh(&mut f, "refresh-1", "refresh-2").await;
        let replica_a = replica(&f.store);
        let replica_b = replica(&f.store);

        // Both replicas have served the session: each holds it in its L1.
        for replica in [&replica_a, &replica_b] {
            assert!(
                replica
                    .get_auth_session(&f.session_id)
                    .await
                    .unwrap()
                    .is_some()
            );
        }

        // Replica B refreshes; the provider rotates the refresh token.
        let on_b = extract_and_refresh_session(&replica_b, &f.config, &f.client, &f.session_id)
            .await
            .unwrap();
        assert_eq!(on_b.refresh_token.as_deref(), Some("refresh-2"));

        // Replica A still holds the expired session with the spent
        // refresh-1 in L1. It must use B's session from the shared store
        // rather than refresh again.
        let on_a = extract_and_refresh_session(&replica_a, &f.config, &f.client, &f.session_id)
            .await
            .unwrap();
        assert_eq!(on_a.access_token, "new-access");
        assert_eq!(on_a.refresh_token.as_deref(), Some("refresh-2"));
        token_mock.assert_async().await;

        // A's local copy is now up to date.
        let local = replica_a.get_auth_session(&f.session_id).await.unwrap();
        assert_eq!(local.unwrap().refresh_token.as_deref(), Some("refresh-2"));
    }

    #[cfg(feature = "moka-cache")]
    #[tokio::test]
    async fn a_replica_refreshes_with_the_latest_shared_refresh_token() {
        let mut f = fixture().await;
        let token_mock = mock_refresh(&mut f, "refresh-2", "refresh-3").await;
        let replica_a = replica(&f.store);

        // Replica A holds the session with refresh-1 in its L1.
        assert!(
            replica_a
                .get_auth_session(&f.session_id)
                .await
                .unwrap()
                .is_some()
        );

        // Another replica refreshed it since (refresh-2), and that access
        // token has expired too.
        let mut newer = expired_session();
        newer.refresh_token = Some("refresh-2".to_string());
        f.store
            .sessions
            .lock()
            .unwrap()
            .insert(f.session_id.clone(), newer);

        let session = extract_and_refresh_session(&replica_a, &f.config, &f.client, &f.session_id)
            .await
            .expect("the refresh must use the latest stored refresh token");

        assert_eq!(session.refresh_token.as_deref(), Some("refresh-3"));
        token_mock.assert_async().await;
    }

    #[tokio::test]
    async fn logout_waits_for_an_in_flight_refresh() {
        let f = fixture().await;
        let id = f.session_id.clone();

        // Simulate a refresh holding the session lock.
        let lock = session_lock(&id);
        let guard = lock.lock().await;

        let logout = tokio::spawn({
            let config = f.config.clone();
            let cache = f.cache.clone();
            let id = id.clone();
            async move {
                let mut parts = parts_with_session_cookie(&config, &id);
                crate::authentication::dispatch_logout(
                    &mut parts,
                    config,
                    cache,
                    Arc::new(DefaultLogoutHandler),
                    Some(id),
                )
                .await
            }
        });

        // The logout must not invalidate while the refresh holds the lock.
        tokio::task::yield_now().await;
        assert!(
            f.store.sessions.lock().unwrap().contains_key(&id),
            "logout must wait for the in-flight refresh"
        );

        // The refresh writes the session and releases the lock.
        f.store
            .sessions
            .lock()
            .unwrap()
            .insert(id.clone(), expired_session());
        drop(guard);

        let response = logout.await.unwrap();
        assert!(response.status().is_success());
        assert!(
            !f.store.sessions.lock().unwrap().contains_key(&id),
            "logout must invalidate the session after the refresh"
        );
    }

    #[tokio::test]
    async fn a_refresh_waiting_behind_a_logout_fails() {
        let mut f = fixture().await;
        let token_mock = f
            .server
            .mock("POST", "/token")
            .expect(0)
            .create_async()
            .await;

        let lock = session_lock(&f.session_id);
        let guard = lock.lock().await;

        let refresh = tokio::spawn({
            let cache = f.cache.clone();
            let config = f.config.clone();
            let client = f.client.clone();
            let id = f.session_id.clone();
            async move { extract_and_refresh_session(&cache, &config, &client, &id).await }
        });

        tokio::task::yield_now().await;
        // The logout invalidates the session while the refresh waits.
        f.store.sessions.lock().unwrap().remove(&f.session_id);
        drop(guard);

        let result = refresh.await.unwrap();
        assert!(
            matches!(result, Err(Error::SessionExpired)),
            "a refresh that waited for a logout must not resurrect the session"
        );
        token_mock.assert_async().await;
        assert!(f.store.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_session_invalidated_during_the_token_request_is_not_resurrected() {
        let mut f = fixture_with_cache(SessionCache {
            reject_update: true,
            ..SessionCache::default()
        })
        .await;
        let token_mock = f
            .server
            .mock("POST", "/token")
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"access_token":"new-access","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-2"}"#,
            )
            .create_async()
            .await;

        let result =
            extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id).await;

        assert!(
            matches!(result, Err(Error::SessionExpired)),
            "a session invalidated during the refresh must not be resurrected"
        );
        token_mock.assert_async().await;
        assert!(f.store.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_short_token_max_age_triggers_a_refresh() {
        let mut f = fixture().await;

        // Build the session the way the callback does, with a 1-second max age.
        let mut short_config = (*f.config).clone();
        short_config.token_max_age = Some(1);
        let response = crate::authentication::router::handle_callback::AccessTokenResponse {
            id_token: Some("old-id".to_string()),
            access_token: "old-access".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(3600),
            refresh_token: Some("refresh-1".to_string()),
            scope: None,
        };
        let mut session =
            crate::authentication::session_from_token_response(&response, &short_config);
        assert!(session.expires.is_some());

        // Simulate the 1-second max age elapsing without sleeping.
        session.expires = Some(OffsetDateTime::now_utc() - Duration::seconds(1));
        f.store
            .sessions
            .lock()
            .unwrap()
            .insert(f.session_id.clone(), session);

        f.server
            .mock("POST", "/token")
            .with_header("content-type", "application/json")
            .with_body(r#"{"access_token":"new-access","token_type":"Bearer","expires_in":3600}"#)
            .create_async()
            .await;

        let refreshed = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect("session should be refreshed");

        assert_eq!(refreshed.access_token, "new-access");
    }

    /// Minimal subscriber that records the level and fields of every event,
    /// prefixed with the name of the innermost entered span (`span=<name>`),
    /// so tests can check what is logged without an extra dependency.
    #[derive(Clone, Default)]
    struct CapturedEvents(
        Arc<Mutex<Vec<(tracing::Level, String)>>>,
        Arc<Mutex<SpanState>>,
    );

    #[derive(Default)]
    struct SpanState {
        next_id: u64,
        spans: HashMap<u64, &'static tracing::Metadata<'static>>,
        entered: Vec<u64>,
    }

    impl tracing::Subscriber for CapturedEvents {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            let mut state = self.1.lock().unwrap();
            state.next_id += 1;
            let id = state.next_id;
            state.spans.insert(id, attrs.metadata());
            tracing::span::Id::from_u64(id)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Fields(String);
            impl tracing::field::Visit for Fields {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    use std::fmt::Write;
                    let _ = write!(self.0, "{}={:?} ", field.name(), value);
                }
            }
            let state = self.1.lock().unwrap();
            let span = state
                .entered
                .last()
                .and_then(|id| state.spans.get(id))
                .map(|metadata| format!("span={} ", metadata.name()))
                .unwrap_or_default();
            drop(state);
            let mut fields = Fields(span);
            event.record(&mut fields);
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), fields.0));
        }
        fn enter(&self, id: &tracing::span::Id) {
            self.1.lock().unwrap().entered.push(id.into_u64());
        }
        fn exit(&self, id: &tracing::span::Id) {
            let mut state = self.1.lock().unwrap();
            if let Some(position) = state.entered.iter().rposition(|e| *e == id.into_u64()) {
                state.entered.remove(position);
            }
        }
        fn current_span(&self) -> tracing_core::span::Current {
            let state = self.1.lock().unwrap();
            match state.entered.last() {
                Some(id) => tracing_core::span::Current::new(
                    tracing::span::Id::from_u64(*id),
                    state.spans[id],
                ),
                None => tracing_core::span::Current::none(),
            }
        }
    }

    /// Assert that an event at `level` containing `message` was logged, and
    /// that no event contains a token value or the session id.
    fn assert_logged_without_secrets(
        events: &CapturedEvents,
        level: tracing::Level,
        message: &str,
        session_id: &str,
    ) {
        let events = events.0.lock().unwrap();
        assert!(
            events
                .iter()
                .any(|(l, fields)| *l == level && fields.contains(message)),
            "a {level} event containing {message:?} must be logged, got: {events:?}"
        );
        for (_, fields) in events.iter() {
            for secret in [
                "new-access",
                "refresh-2",
                "refresh-1",
                "old-access",
                "old-id",
                session_id,
            ] {
                assert!(
                    !fields.contains(secret),
                    "log must not contain {secret:?}: {fields}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_failed_write_after_a_refresh_uses_the_new_tokens_and_logs_without_them() {
        let mut f = fixture_with_cache(SessionCache {
            fail_update: true,
            ..Default::default()
        })
        .await;
        let token_mock = f
            .server
            .mock("POST", "/token")
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"access_token":"new-access","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-2"}"#,
            )
            .expect(1)
            .create_async()
            .await;
        let events = CapturedEvents::default();
        let _subscriber = tracing::subscriber::set_default(events.clone());

        let session = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect("the valid new tokens must be used for this request");

        assert_eq!(session.access_token, "new-access");
        assert_eq!(session.refresh_token.as_deref(), Some("refresh-2"));
        token_mock.assert_async().await;
        assert_logged_without_secrets(
            &events,
            tracing::Level::ERROR,
            "refreshed tokens could not be stored",
            &f.session_id,
        );
    }

    #[tokio::test]
    async fn a_session_dropped_after_invalid_grant_is_logged_without_tokens() {
        let mut f = fixture().await;
        let token_mock = mock_invalid_grant(&mut f).await;
        let events = CapturedEvents::default();
        let _subscriber = tracing::subscriber::set_default(events.clone());

        let result =
            extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id).await;

        assert!(matches!(result, Err(Error::TokenRefreshFailedAuth(_))));
        token_mock.assert_async().await;
        assert_logged_without_secrets(
            &events,
            tracing::Level::WARN,
            "session dropped after a failed token refresh",
            &f.session_id,
        );
    }

    #[tokio::test]
    async fn a_logout_after_a_cancelled_refresh_is_not_undone() {
        let mut f = fixture().await;
        let (token_mock, received) =
            mock_slow_refresh(&mut f, std::time::Duration::from_millis(200)).await;
        let id = f.session_id.clone();

        let request = {
            let (cache, config, client, id) = (
                f.cache.clone(),
                f.config.clone(),
                f.client.clone(),
                id.clone(),
            );
            tokio::spawn(
                async move { extract_and_refresh_session(&cache, &config, &client, &id).await },
            )
        };
        received.await.unwrap();
        request.abort();

        // The user logs out while the detached refresh is still running.
        let mut parts = parts_with_session_cookie(&f.config, &id);
        let response = crate::authentication::dispatch_logout(
            &mut parts,
            f.config.clone(),
            f.cache.clone(),
            Arc::new(DefaultLogoutHandler),
            Some(id.clone()),
        )
        .await;
        assert!(response.status().is_success());

        // The logout waited for the detached refresh: its write landed first.
        assert_eq!(
            *f.store.writes.lock().unwrap(),
            ["update", "invalidate"],
            "the refresh must store its tokens before the logout invalidates"
        );
        // Give a late write every chance to land: the session must stay gone.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !f.store.sessions.lock().unwrap().contains_key(&id),
            "the refresh must not resurrect a session logged out after it"
        );
        token_mock.assert_async().await;
    }

    #[tokio::test]
    async fn a_detached_refresh_logs_within_the_request_span() {
        let mut f = fixture_with_cache(SessionCache {
            fail_update: true,
            ..Default::default()
        })
        .await;
        f.server
            .mock("POST", "/token")
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"access_token":"new-access","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-2"}"#,
            )
            .create_async()
            .await;
        let events = CapturedEvents::default();
        let _subscriber = tracing::subscriber::set_default(events.clone());

        extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .instrument(tracing::info_span!("request_span_marker"))
            .await
            .unwrap();

        assert_logged_without_secrets(
            &events,
            tracing::Level::ERROR,
            "span=request_span_marker message=refreshed tokens could not be stored",
            &f.session_id,
        );
    }

    #[tokio::test]
    async fn invalid_grant_invalidates_the_session() {
        let mut f = fixture().await;
        f.server
            .mock("POST", "/token")
            .with_status(400)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"invalid_grant","error_description":"Token is not active"}"#)
            .create_async()
            .await;

        let result =
            extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id).await;

        assert!(matches!(result, Err(Error::TokenRefreshFailedAuth(_))));
        assert!(
            f.store.sessions.lock().unwrap().is_empty(),
            "session with a dead refresh token must be invalidated"
        );
    }

    async fn mock_invalid_grant(f: &mut Fixture) -> mockito::Mock {
        f.server
            .mock("POST", "/token")
            .with_status(400)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"invalid_grant","error_description":"Token is not active"}"#)
            .expect(1)
            .create_async()
            .await
    }

    fn live_session(refresh_token: &str) -> AuthSession {
        AuthSession {
            access_token: "winner-access".to_string(),
            refresh_token: Some(refresh_token.to_string()),
            expires: Some(OffsetDateTime::now_utc() + Duration::minutes(10)),
            ..expired_session()
        }
    }

    #[tokio::test]
    async fn invalid_grant_after_a_concurrent_refresh_elsewhere_keeps_the_session() {
        let mut f = fixture().await;
        let token_mock = mock_invalid_grant(&mut f).await;
        // Another replica refreshes (refresh-1 → refresh-2) while this one's
        // token request with refresh-1 is in flight.
        *f.store.concurrent_refresh.lock().unwrap() = Some(live_session("refresh-2"));

        let session = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect("the session refreshed elsewhere must be used");

        assert_eq!(session.access_token, "winner-access");
        assert_eq!(session.refresh_token.as_deref(), Some("refresh-2"));
        assert!(
            f.store.sessions.lock().unwrap().contains_key(&f.session_id),
            "the session must not be invalidated"
        );
        token_mock.assert_async().await;
    }

    /// The same race through a real two-tier replica: its reloads read L2
    /// through `get_auth_session`, and the winner's session must also land in
    /// the replica's L1.
    #[cfg(feature = "moka-cache")]
    #[tokio::test]
    async fn invalid_grant_after_a_concurrent_refresh_keeps_the_session_on_a_two_tier_replica() {
        let mut f = fixture().await;
        let token_mock = mock_invalid_grant(&mut f).await;
        let replica_a = replica(&f.store);

        // Replica A holds the expired session (refresh-1) in its L1.
        assert!(
            replica_a
                .get_auth_session(&f.session_id)
                .await
                .unwrap()
                .is_some()
        );
        // Another replica refreshes right after A's re-read under the lock
        // (the two-tier reload reaches this L2 through `reload_auth_session`).
        *f.store.concurrent_refresh.lock().unwrap() = Some(live_session("refresh-2"));

        let session = extract_and_refresh_session(&replica_a, &f.config, &f.client, &f.session_id)
            .await
            .expect("the session refreshed elsewhere must be used");

        assert_eq!(session.refresh_token.as_deref(), Some("refresh-2"));
        assert!(f.store.sessions.lock().unwrap().contains_key(&f.session_id));
        let local = replica_a.get_auth_session(&f.session_id).await.unwrap();
        assert_eq!(
            local.unwrap().refresh_token.as_deref(),
            Some("refresh-2"),
            "the replica's L1 must hold the winner's session"
        );
        token_mock.assert_async().await;
    }

    #[tokio::test]
    async fn invalid_grant_with_an_unchanged_refresh_token_still_invalidates() {
        let mut f = fixture().await;
        let token_mock = mock_invalid_grant(&mut f).await;
        // The stored session is live but still holds the refresh token that
        // was just rejected: nobody rotated it, so it is really dead.
        *f.store.concurrent_refresh.lock().unwrap() = Some(live_session("refresh-1"));

        let result =
            extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id).await;

        assert!(matches!(result, Err(Error::TokenRefreshFailedAuth(_))));
        assert!(f.store.sessions.lock().unwrap().is_empty());
        token_mock.assert_async().await;
    }

    #[tokio::test]
    async fn invalid_grant_with_an_expired_stored_session_still_invalidates() {
        let mut f = fixture().await;
        let token_mock = mock_invalid_grant(&mut f).await;
        let mut expired = expired_session();
        expired.refresh_token = Some("refresh-2".to_string());
        *f.store.concurrent_refresh.lock().unwrap() = Some(expired);

        let result =
            extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id).await;

        assert!(matches!(result, Err(Error::TokenRefreshFailedAuth(_))));
        assert!(f.store.sessions.lock().unwrap().is_empty());
        token_mock.assert_async().await;
    }

    /// Auth0 answers a dead refresh token with `403`, not `400`.
    #[tokio::test]
    async fn auth0_style_403_invalid_grant_drops_the_session() {
        let mut f = fixture().await;
        f.server
            .mock("POST", "/token")
            .with_status(403)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"error":"invalid_grant","error_description":"Unknown or invalid refresh token."}"#,
            )
            .create_async()
            .await;

        let err = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect_err("refresh must fail");

        assert!(matches!(err, Error::TokenRefreshFailedAuth(_)), "{err:?}");
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::UNAUTHORIZED,
            "a dead refresh token means: log in again"
        );
        assert!(
            f.store.sessions.lock().unwrap().is_empty(),
            "the session with a dead refresh token must be dropped"
        );
    }

    /// Rauthy 0.37 answers a rotated, revoked or logged-out refresh token with
    /// `404` in its own error format.
    #[tokio::test]
    async fn rauthy_style_404_drops_the_session() {
        let mut f = fixture().await;
        f.server
            .mock("POST", "/token")
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"timestamp":1796387502,"error":"NotFound","message":"Refresh Token not found"}"#,
            )
            .create_async()
            .await;

        let err = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect_err("refresh must fail");

        assert!(matches!(err, Error::TokenRefreshFailedAuth(_)), "{err:?}");
        assert!(f.store.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rate_limited_refresh_keeps_the_session() {
        let mut f = fixture().await;
        f.server
            .mock("POST", "/token")
            .with_status(429)
            .create_async()
            .await;

        let err = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect_err("refresh must fail");

        assert!(matches!(err, Error::BadGateway(_)), "{err:?}");
        assert_eq!(f.store.sessions.lock().unwrap().len(), 1);
    }

    /// Against a real Rauthy (the devcontainer instance, 0.38): an unusable
    /// refresh token is recognised as rejected. A bogus token only reaches
    /// Rauthy's `400` `invalid_grant` answer (0.37 answered `400`
    /// `BadRequest`); its answers for a rotated / revoked or expired token
    /// need a real login and are covered by the mocked tests. A wrong
    /// client secret (`401` `Unauthorized`, no RFC client-level code) is
    /// recognised too: the documented trade-off of [`refresh_token_rejected`].
    #[tokio::test]
    #[ignore = "requires a Rauthy instance (set RAUTHY_TOKEN_ENDPOINT, RAUTHY_CLIENT_ID, RAUTHY_CLIENT_SECRET)"]
    async fn a_real_rauthy_rejection_is_recognised() {
        let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set"));
        let mut config = create_test_config();
        config.token_endpoint = env("RAUTHY_TOKEN_ENDPOINT");
        config.client_id = env("RAUTHY_CLIENT_ID");
        config.client_secret = env("RAUTHY_CLIENT_SECRET");
        // The devcontainer Rauthy uses a self-signed certificate.
        let client = crate::http_client::build_http_client(
            None,
            true,
            crate::http_client::HttpTimeouts::default(),
        )
        .unwrap();
        let mut session = expired_session();
        session.refresh_token = Some("not-a-real-refresh-token".to_string());

        let err = refresh_tokens(&client, &config, &session)
            .await
            .expect_err("Rauthy must reject the refresh token");
        assert!(
            matches!(&err, Error::BadRequest(body) if body.contains(r#""error":"invalid_grant""#)),
            "{err:?}"
        );
        assert!(refresh_token_rejected(&err), "{err:?}");

        config.client_secret = "wrong-secret".to_string();
        let err = refresh_tokens(&client, &config, &session)
            .await
            .expect_err("Rauthy must reject the client");
        assert!(matches!(err, Error::Unauthorized(_)), "{err:?}");
        assert!(refresh_token_rejected(&err), "{err:?}");
    }

    #[tokio::test]
    async fn invalid_client_keeps_the_session() {
        let mut f = fixture().await;
        f.server
            .mock("POST", "/token")
            .with_status(401)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"invalid_client"}"#)
            .create_async()
            .await;

        let err = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect_err("refresh must fail");

        assert!(matches!(err, Error::BadGateway(_)), "{err:?}");
        assert_eq!(
            f.store.sessions.lock().unwrap().len(),
            1,
            "a client misconfiguration is not a dead refresh token"
        );
    }

    /// Mock the token endpoint answering `200 OK` with `body`, as GitHub does
    /// for token errors.
    async fn mock_ok_error(f: &mut Fixture, body: &str) {
        f.server
            .mock("POST", "/token")
            .with_status(200)
            .with_header("content-type", "application/json; charset=utf-8")
            .with_body(body)
            .create_async()
            .await;
    }

    /// GitHub answers a dead refresh token with `200` and an error body.
    #[tokio::test]
    async fn a_200_bad_refresh_token_drops_the_session() {
        let mut f = fixture().await;
        mock_ok_error(
            &mut f,
            r#"{"error":"bad_refresh_token","error_description":"The refresh token passed is incorrect or expired.","error_uri":"https://docs.github.com"}"#,
        )
        .await;

        let err = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect_err("refresh must fail");

        assert!(matches!(err, Error::TokenRefreshFailedAuth(_)), "{err:?}");
        assert!(
            f.store.sessions.lock().unwrap().is_empty(),
            "session with a dead refresh token must be invalidated"
        );
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::UNAUTHORIZED,
            "a dead refresh token means: log in again"
        );
    }

    /// Wrong client credentials reported with `200` (GitHub) are a client
    /// misconfiguration, not a dead refresh token: the session is kept.
    #[tokio::test]
    async fn a_200_client_error_keeps_the_session() {
        let mut f = fixture().await;
        mock_ok_error(
            &mut f,
            r#"{"error":"incorrect_client_credentials","error_description":"The client_id and/or client_secret passed are incorrect."}"#,
        )
        .await;

        let err = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect_err("refresh must fail");

        assert!(!matches!(err, Error::TokenRefreshFailedAuth(_)), "{err:?}");
        assert_eq!(f.store.sessions.lock().unwrap().len(), 1);
    }

    /// A temporary error reported with `200` (Slack) must not log the user
    /// out.
    #[tokio::test]
    async fn a_200_temporary_error_keeps_the_session() {
        let mut f = fixture().await;
        mock_ok_error(&mut f, r#"{"ok":false,"error":"ratelimited"}"#).await;

        let err = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect_err("refresh must fail");

        assert!(matches!(err, Error::BadGateway(_)), "{err:?}");
        assert_eq!(f.store.sessions.lock().unwrap().len(), 1);
    }

    #[test]
    fn github_client_error_codes_with_an_error_status_keep_the_session() {
        for err in [
            Error::Unauthorized(r#"{"error":"incorrect_client_credentials"}"#.to_string()),
            Error::BadRequest(r#"{"error":"redirect_uri_mismatch"}"#.to_string()),
            Error::BadRequest(r#"{"error":"invalid_client_id"}"#.to_string()),
        ] {
            assert!(!refresh_token_rejected(&err), "{err:?}");
        }
    }

    #[tokio::test]
    async fn a_5xx_with_an_invalid_grant_body_keeps_the_session() {
        let mut f = fixture().await;
        f.server
            .mock("POST", "/token")
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"invalid_grant"}"#)
            .create_async()
            .await;

        let err = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect_err("refresh must fail");

        assert!(matches!(err, Error::BadGateway(_)), "{err:?}");
        assert_eq!(f.store.sessions.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn transient_refresh_failure_keeps_the_session() {
        let mut f = fixture().await;
        f.server
            .mock("POST", "/token")
            .with_status(503)
            .create_async()
            .await;

        let result =
            extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id).await;

        let err = result.expect_err("refresh must fail");
        assert!(matches!(err, Error::BadGateway(_)), "{err:?}");
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::BAD_GATEWAY,
            "a provider outage is not a reason to log in again"
        );
        assert_eq!(f.store.sessions.lock().unwrap().len(), 1);
    }

    fn refreshed_id_token(aud: &str) -> String {
        id_token_for("user", aud)
    }

    fn id_token_for(sub: &str, aud: &str) -> String {
        crate::authentication::id_token::tests::id_token(serde_json::json!({
            "iss": "https://idp.example.com",
            "aud": aud,
            "exp": OffsetDateTime::now_utc().unix_timestamp() + 300,
            "sub": sub
        }))
    }

    /// Store `id_token` as the expired session's original ID token.
    fn store_original_id_token(f: &Fixture, id_token: String) {
        f.store
            .sessions
            .lock()
            .unwrap()
            .get_mut(&f.session_id)
            .unwrap()
            .id_token = Some(id_token);
    }

    async fn mock_refresh_returning_id_token(f: &mut Fixture, id_token: &str) -> mockito::Mock {
        let body = serde_json::json!({
            "access_token": "new-access",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "refresh-2",
            "id_token": id_token,
        });
        f.server
            .mock("POST", "/token")
            .with_header("content-type", "application/json")
            .with_body(body.to_string())
            .create_async()
            .await
    }

    #[tokio::test]
    async fn refresh_with_different_sub_invalidates_session() {
        let mut f = fixture().await;
        store_original_id_token(&f, id_token_for("alice", "test-client"));
        mock_refresh_returning_id_token(&mut f, &id_token_for("mallory", "test-client")).await;

        let result =
            extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id).await;

        let err = result.expect_err("a different user must be rejected");
        assert!(matches!(err, Error::TokenRefreshFailedAuth(_)), "{err:?}");
        assert!(
            f.store.sessions.lock().unwrap().is_empty(),
            "the session must be dropped"
        );
    }

    #[tokio::test]
    async fn refresh_with_same_sub_updates_id_token() {
        let mut f = fixture().await;
        store_original_id_token(&f, id_token_for("alice", "test-client"));
        let refreshed = id_token_for("alice", "test-client");
        mock_refresh_returning_id_token(&mut f, &refreshed).await;

        let session = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect("same user: the refresh must succeed");

        assert_eq!(session.access_token, "new-access");
        assert_eq!(session.id_token.as_deref(), Some(refreshed.as_str()));
    }

    #[tokio::test]
    async fn refresh_without_sub_is_rejected_when_the_original_had_one() {
        let mut f = fixture().await;
        store_original_id_token(&f, id_token_for("alice", "test-client"));
        let no_sub = crate::authentication::id_token::tests::id_token(serde_json::json!({
            "iss": "https://idp.example.com",
            "aud": "test-client",
            "exp": OffsetDateTime::now_utc().unix_timestamp() + 300,
        }));
        mock_refresh_returning_id_token(&mut f, &no_sub).await;

        let result =
            extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id).await;

        assert!(matches!(result, Err(Error::TokenRefreshFailedAuth(_))));
        assert!(f.store.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn refresh_with_invalid_id_token_invalidates_session() {
        let mut f = fixture().await;
        // The provider rotates the refresh token and returns an ID token
        // issued to another client.
        let body = serde_json::json!({
            "access_token": "new-access",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "refresh-2",
            "id_token": refreshed_id_token("other-client"),
        });
        f.server
            .mock("POST", "/token")
            .with_header("content-type", "application/json")
            .with_body(body.to_string())
            .create_async()
            .await;

        let result =
            extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id).await;

        let err = result.expect_err("refresh must fail");
        assert!(matches!(err, Error::TokenRefreshFailedAuth(_)), "{err:?}");
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::UNAUTHORIZED,
            "the user must log in again"
        );
        assert!(
            f.store.sessions.lock().unwrap().is_empty(),
            "a session left holding the consumed refresh token must be dropped"
        );
    }

    #[tokio::test]
    async fn after_an_invalid_refreshed_id_token_the_refresh_is_not_retried() {
        let mut f = fixture().await;
        let body = serde_json::json!({
            "access_token": "new-access",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "refresh-2",
            "id_token": refreshed_id_token("other-client"),
        });
        let token_mock = f
            .server
            .mock("POST", "/token")
            .with_header("content-type", "application/json")
            .with_body(body.to_string())
            .expect(1)
            .create_async()
            .await;

        let first =
            extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id).await;
        let second =
            extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id).await;

        assert!(matches!(first, Err(Error::TokenRefreshFailedAuth(_))));
        assert!(
            matches!(second, Err(Error::SessionExpired)),
            "the dropped session must not be refreshed again: {second:?}"
        );
        token_mock.assert_async().await;
    }

    #[tokio::test]
    async fn refresh_with_a_valid_id_token_updates_the_session() {
        let mut f = fixture().await;
        let id_token = refreshed_id_token("test-client");
        let body = serde_json::json!({
            "access_token": "new-access",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "refresh-2",
            "id_token": id_token.clone(),
        });
        f.server
            .mock("POST", "/token")
            .with_header("content-type", "application/json")
            .with_body(body.to_string())
            .create_async()
            .await;

        let session = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect("session should be refreshed");

        assert_eq!(session.access_token, "new-access");
        assert_eq!(session.id_token.as_deref(), Some(id_token.as_str()));
    }

    #[tokio::test]
    async fn refresh_without_an_id_token_keeps_the_old_one() {
        let mut f = fixture().await;
        f.server
            .mock("POST", "/token")
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"access_token":"new-access","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-2"}"#,
            )
            .create_async()
            .await;

        let session = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect("session should be refreshed");

        assert_eq!(session.access_token, "new-access");
        assert_eq!(session.id_token.as_deref(), Some("old-id"));
    }

    /// Mock a refresh response without `expires_in`.
    async fn mock_refresh_without_expires_in(f: &mut Fixture) -> mockito::Mock {
        f.server
            .mock("POST", "/token")
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"access_token":"new-access","token_type":"Bearer","refresh_token":"refresh-2"}"#,
            )
            .create_async()
            .await
    }

    #[tokio::test]
    async fn refresh_without_expires_in_clears_expiry() {
        let mut f = fixture().await;
        let mut config = (*f.config).clone();
        config.token_max_age = None;
        f.config = Arc::new(config);
        let token_mock = mock_refresh_without_expires_in(&mut f).await.expect(1);

        let session = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect("session should be refreshed");
        assert_eq!(session.access_token, "new-access");
        assert_eq!(
            session.expires, None,
            "no known lifetime: the old, past expiry must not be kept"
        );

        // The next request must not refresh again.
        let again = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect("the refreshed session must be served");
        assert_eq!(again.access_token, "new-access");
        token_mock.assert_async().await;
    }

    #[tokio::test]
    async fn refresh_without_expires_in_uses_token_max_age() {
        let mut f = fixture().await;
        let mut config = (*f.config).clone();
        config.token_max_age = Some(300);
        f.config = Arc::new(config);
        mock_refresh_without_expires_in(&mut f).await;

        let before = OffsetDateTime::now_utc();
        let session = extract_and_refresh_session(&f.cache, &f.config, &f.client, &f.session_id)
            .await
            .expect("session should be refreshed");

        let expires = session.expires.expect("token_max_age must set an expiry");
        assert!(
            expires >= before + Duration::seconds(299)
                && expires <= before + Duration::seconds(301),
            "expiry {expires} must be about now + 300 s"
        );
    }

    #[test]
    fn optional_extractors_map_errors_to_none() {
        assert_eq!(optional(Ok::<_, Error>(1)), Some(1));
        assert_eq!(optional::<i32>(Err(Error::SessionNotFound)), None);
        assert_eq!(
            optional::<i32>(Err(Error::CacheAccessError("down".to_string()))),
            None,
            "logged, but still None: optional extractors never reject"
        );
    }

    #[test]
    fn refresh_token_rejected_on_any_4xx() {
        let rfc = || r#"{"error":"invalid_grant"}"#.to_string();
        // Rauthy's own error format (status, `error` type, message).
        let rauthy = |kind: &str, message: &str| {
            format!(r#"{{"timestamp":1796387502,"error":"{kind}","message":"{message}"}}"#)
        };
        for err in [
            // RFC 6749 (Okta, Entra, Keycloak, Google) and Auth0.
            Error::BadRequest(rfc()),
            Error::Forbidden(
                r#"{"error":"invalid_grant","error_description":"Unknown or invalid refresh token."}"#
                    .to_string(),
            ),
            // Rauthy: rotated / revoked, expired (JWT and database checks),
            // bad signature, malformed.
            Error::NotFound(rauthy("NotFound", "Refresh Token not found")),
            Error::Unauthorized(rauthy("JwtToken", "Token has expired")),
            Error::Forbidden(rauthy("Forbidden", "Refresh Token has expired")),
            Error::Unauthorized(rauthy("Unauthorized", "Invalid JWT Token signature")),
            Error::BadRequest(rauthy("BadRequest", "Cannot deserialize JWT Token claims")),
            // Rauthy 0.38 (`invalid_grant`, as observed on 0.38.2): a refresh
            // token used before its `nbf`, and a malformed one.
            Error::BadRequest(rauthy("invalid_grant", "Token is not valid yet")),
            Error::BadRequest(rauthy("invalid_grant", "Cannot deserialize JWT Token claims")),
            // Other 4xx, with or without a JSON body.
            Error::UnknownStatusCode(409, rfc()),
            Error::UnknownStatusCode(422, "Unprocessable".to_string()),
            Error::Forbidden("<html>Forbidden</html>".to_string()),
            Error::NotFound(String::new()),
        ] {
            assert!(refresh_token_rejected(&err), "{err:?}");
        }
    }

    #[test]
    fn refresh_token_not_rejected_on_client_errors_transient_4xx_or_5xx() {
        let grant = || r#"{"error":"invalid_grant"}"#.to_string();
        for err in [
            // RFC 6749 client-level errors (client misconfiguration).
            Error::Unauthorized(r#"{"error":"invalid_client"}"#.to_string()),
            Error::BadRequest(
                r#"{"error":"invalid_client","error_description":"bad secret"}"#.to_string(),
            ),
            Error::Unauthorized(
                r#"{"error":"unauthorized_client","error_description":"Invalid client secret"}"#
                    .to_string(),
            ),
            Error::Forbidden(r#"{"error":"unauthorized_client"}"#.to_string()),
            Error::BadRequest(r#"{"error":"unsupported_grant_type"}"#.to_string()),
            // Proxy credentials and transient 4xx.
            Error::UnknownStatusCode(407, grant()),
            Error::TooManyRequests(grant()),
            Error::UnknownStatusCode(408, grant()),
            // Provider failures, whatever the body says.
            Error::InternalServerError(grant()),
            Error::BadGateway(grant()),
            Error::ServiceUnavailable(grant()),
            Error::UnknownStatusCode(504, grant()),
            // Not an HTTP status at all (network error, timeout, …).
            Error::Request(grant()),
        ] {
            assert!(!refresh_token_rejected(&err), "{err:?}");
        }
    }
}
