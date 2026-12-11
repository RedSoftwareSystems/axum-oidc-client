//! Shared test helpers for `auth_router` and related modules.
//!
//! Centralises the `MockCache` stub and `create_test_config` factory so every
//! test module in the crate can import them instead of duplicating the
//! boilerplate.

use axum_extra::extract::cookie::Key;
use futures_util::future::BoxFuture;

use crate::{
    authentication::{
        ClientAuthMethod, CodeChallengeMethod, OAuthConfiguration, cache::AuthCache,
        session::AuthSession,
    },
    errors::Error,
};

// ── MockCache ─────────────────────────────────────────────────────────────────

/// A no-op [`AuthCache`] for use in unit tests.
///
/// Every method returns the simplest valid value (`None` for reads, `Ok(())`
/// for writes) without touching any real storage.
#[allow(dead_code)]
pub(crate) struct MockCache;

impl AuthCache for MockCache {
    fn get_code_verifier(
        &self,
        _challenge_state: &str,
    ) -> BoxFuture<'_, Result<Option<String>, Error>> {
        Box::pin(async { Ok(None) })
    }

    fn set_code_verifier(
        &self,
        _challenge_state: &str,
        _code_verifier: &str,
    ) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }

    fn invalidate_code_verifier(&self, _challenge_state: &str) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }

    fn get_auth_session(&self, _id: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
        Box::pin(async { Ok(None) })
    }

    fn set_auth_session(
        &self,
        _id: &str,
        _session: AuthSession,
    ) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }

    fn invalidate_auth_session(&self, _id: &str) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }

    fn extend_auth_session(&self, _id: &str, _ttl: i64) -> BoxFuture<'_, Result<bool, Error>> {
        Box::pin(async { Ok(true) })
    }
}

// ── FailingCache ──────────────────────────────────────────────────────────────

/// An [`AuthCache`] whose every operation fails, simulating a cache outage.
#[allow(dead_code)]
pub(crate) struct FailingCache;

#[allow(dead_code)]
fn unavailable<T: Send + 'static>() -> BoxFuture<'static, Result<T, Error>> {
    Box::pin(async { Err(Error::CacheError("unavailable".to_string())) })
}

impl AuthCache for FailingCache {
    fn get_code_verifier(&self, _: &str) -> BoxFuture<'_, Result<Option<String>, Error>> {
        unavailable()
    }
    fn set_code_verifier(&self, _: &str, _: &str) -> BoxFuture<'_, Result<(), Error>> {
        unavailable()
    }
    fn invalidate_code_verifier(&self, _: &str) -> BoxFuture<'_, Result<(), Error>> {
        unavailable()
    }
    fn get_auth_session(&self, _: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
        unavailable()
    }
    fn set_auth_session(&self, _: &str, _: AuthSession) -> BoxFuture<'_, Result<(), Error>> {
        unavailable()
    }
    fn invalidate_auth_session(&self, _: &str) -> BoxFuture<'_, Result<(), Error>> {
        unavailable()
    }
    fn extend_auth_session(&self, _: &str, _: i64) -> BoxFuture<'_, Result<bool, Error>> {
        unavailable()
    }
}

/// Request parts carrying an encrypted `AUTH_SESSION` cookie for `session_id`.
#[allow(dead_code)]
pub(crate) fn parts_with_session_cookie(
    config: &OAuthConfiguration,
    session_id: &str,
) -> http::request::Parts {
    use axum::response::IntoResponse;
    use axum_extra::extract::PrivateCookieJar;

    let issued = (
        PrivateCookieJar::new(config.private_cookie_key.clone()).add(
            crate::authentication::router::session_cookie(session_id.to_string(), 30),
        ),
        (),
    )
        .into_response();
    let pair = issued.headers()[http::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    http::Request::builder()
        .uri("/auth/logout")
        .header(http::header::COOKIE, pair)
        .body(())
        .unwrap()
        .into_parts()
        .0
}

/// Whether the response removes the session cookie.
#[allow(dead_code)]
pub(crate) fn removes_session_cookie(response: &axum::response::Response) -> bool {
    response
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|c| c.starts_with("AUTH_SESSION=") && c.contains("Max-Age=0"))
}

// ── create_test_config ────────────────────────────────────────────────────────

/// Build a minimal [`OAuthConfiguration`] suitable for unit tests.
///
/// Uses a zero-filled cookie key (acceptable in tests; never use in
/// production) and localhost URLs so tests do not require network access.
/// All optional fields are set to sensible defaults.
pub(crate) fn create_test_config() -> OAuthConfiguration {
    OAuthConfiguration {
        private_cookie_key: Key::from(&[0u8; 64]),
        client_id: "test-client".to_string(),
        client_secret: "test-secret".to_string(),
        client_auth_method: ClientAuthMethod::default(),
        audience: None,
        issuer: None,
        extra_auth_params: Vec::new(),
        redirect_uri: "http://localhost:8080/auth/callback".to_string(),
        token_request_redirect_uri: true,
        authorization_endpoint: "http://localhost/auth".to_string(),
        token_endpoint: "http://localhost/token".to_string(),
        end_session_endpoint: None,
        post_logout_redirect_uri: "/".to_string(),
        logout_callback_uri: None,
        scopes: "openid email".to_string(),
        code_challenge_method: CodeChallengeMethod::S256,
        session_max_age: 1800,
        token_max_age: Some(60),
        custom_ca_cert: None,
        danger_accept_invalid_certs: false,
        http_timeouts: crate::HttpTimeouts::default(),
        base_path: "/auth".to_string(),
    }
}
