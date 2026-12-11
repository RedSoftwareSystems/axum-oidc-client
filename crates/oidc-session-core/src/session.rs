//! Authentication session management module.
//!
//! This module defines the [`AuthSession`] struct which holds all token information
//! for an authenticated user session.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Authenticated user session containing OAuth2/OIDC tokens.
///
/// This struct holds all the token information obtained from the OAuth2 provider
/// after successful authentication. It is stored in the cache and automatically
/// refreshed when tokens expire.
///
/// # Fields
///
/// * `id_token` - OpenID Connect ID token (JWT) containing user identity claims;
///   `None` for plain OAuth2 providers
/// * `access_token` - OAuth2 access token for API authorization
/// * `token_type` - Token type, typically "Bearer"
/// * `refresh_token` - Optional refresh token for obtaining new access tokens
/// * `scope` - Space-separated list of granted scopes
/// * `expires` - Optional expiration timestamp for the access token; `None` when neither
///   `expires_in` nor `token_max_age` were available at session creation
///
/// # Automatic Token Refresh
///
/// When used as an extractor in route handlers, this session is automatically
/// refreshed if the access token has expired. The refresh process:
///
/// 1. Checks if `expires` is `Some` and in the past; if `expires` is `None` the
///    refresh logic is skipped entirely (no expiry info was available)
/// 2. Uses `refresh_token` to request a new access token (if present)
/// 3. Updates `access_token`, `id_token`, and `expires` with fresh values
/// 4. Persists the updated session to cache
///
/// # Usage as Extractor
///
/// ```rust,no_run
/// use oidc_session_core::session::AuthSession;
///
/// async fn protected_route(session: AuthSession) -> String {
///     // Session is automatically refreshed if expired
///     let expires = session.expires
///         .map(|e| e.to_string())
///         .unwrap_or_else(|| "(no expiry)".to_string());
///     format!(
///         "Welcome! Your session:\n\
///          Token Type: {}\n\
///          Expires: {}\n\
///          Scopes: {}",
///         session.token_type,
///         expires,
///         session.scope.as_deref().unwrap_or("(none)")
///     )
/// }
/// ```
///
/// # Examples
///
/// ## Accessing Token Information
///
/// ```rust,no_run
/// use oidc_session_core::session::AuthSession;
///
/// async fn show_session(session: AuthSession) -> String {
///     format!("Access Token: {}", session.access_token)
/// }
/// ```
///
/// ## Making Authenticated API Calls
///
/// ```rust,no_run
/// use oidc_session_core::session::AuthSession;
/// use reqwest::Client;
///
/// async fn call_api(session: AuthSession) -> Result<String, Box<dyn std::error::Error>> {
///     let client = Client::new();
///     let response = client
///         .get("https://api.example.com/data")
///         .bearer_auth(&session.access_token)
///         .send()
///         .await?;
///     Ok(response.text().await?)
/// }
/// ```
///
/// ## Checking Expiration
///
/// ```rust,no_run
/// use oidc_session_core::session::AuthSession;
/// use time::OffsetDateTime;
///
/// async fn check_session(session: AuthSession) -> String {
///     let now = OffsetDateTime::now_utc();
///     let is_expired = session.expires.map(|exp| exp <= now).unwrap_or(false);
///
///     // Note: When using the extractor, tokens are auto-refreshed
///     // so is_expired will typically be false
///     format!("Token expired: {}", is_expired)
/// }
/// ```
///
/// # `Debug`
///
/// The tokens (`id_token`, `access_token`, `refresh_token`) are redacted in the
/// `Debug` output, so logging a session with `{:?}` does not leak them.
#[derive(Deserialize, Serialize, PartialEq, Clone)]
pub struct AuthSession {
    /// OpenID Connect ID token (JWT) containing user identity information.
    /// `None` for plain OAuth2 providers that issue no ID token (e.g. GitHub).
    ///
    /// `#[serde(default)]` keeps sessions cached by earlier versions (where
    /// this was a plain string) loadable.
    #[serde(default)]
    pub id_token: Option<String>,
    /// OAuth2 access token for authorizing API requests
    pub access_token: String,
    /// Token type, typically "Bearer"
    pub token_type: String,
    /// Optional refresh token for obtaining new access tokens when they expire.
    /// When absent, expired sessions cannot be refreshed and will require re-authentication.
    pub refresh_token: Option<String>,
    /// Space-separated list of OAuth2 scopes granted to this session
    pub scope: Option<String>,
    /// Optional expiration timestamp for the access token.
    /// `None` means neither `expires_in` nor `token_max_age` were available when the
    /// tokens were last issued (at login or at the last refresh) — in that case the
    /// token refresh logic is disabled until the user logs in again.
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
}

impl AuthSession {
    // Implement methods for the AuthSession struct
}

impl std::fmt::Debug for AuthSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::redact::redacted;
        f.debug_struct("AuthSession")
            .field("id_token", &redacted(&self.id_token))
            .field("access_token", &crate::redact::Redacted)
            .field("token_type", &self.token_type)
            .field("refresh_token", &redacted(&self.refresh_token))
            .field("scope", &self.scope)
            .field("expires", &self.expires)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_redacts_the_tokens() {
        let session = AuthSession {
            id_token: Some("SECRET-ID-TOKEN".to_string()),
            access_token: "SECRET-ACCESS-TOKEN".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: Some("SECRET-REFRESH-TOKEN".to_string()),
            scope: Some("openid email".to_string()),
            expires: None,
        };
        for output in [format!("{session:?}"), format!("{session:#?}")] {
            assert!(!output.contains("SECRET"), "{output}");
            assert!(output.contains("Bearer"), "{output}");
            assert!(output.contains("openid email"), "{output}");
            assert!(output.contains("[redacted]"), "{output}");
        }
    }

    fn sample_session(expires: Option<OffsetDateTime>) -> AuthSession {
        AuthSession {
            id_token: Some("id-token".to_string()),
            access_token: "access-token".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            scope: Some("openid email".to_string()),
            expires,
        }
    }

    #[test]
    fn expires_serializes_as_rfc3339() {
        let expires =
            OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("valid unix timestamp");
        let session = sample_session(Some(expires));

        let json = serde_json::to_value(&session).expect("serialize session");
        assert_eq!(json["expires"], "2023-11-14T22:13:20Z");

        let decoded: AuthSession = serde_json::from_value(json).expect("deserialize session");
        assert_eq!(decoded.expires, Some(expires));
    }

    #[test]
    fn none_expires_serializes_as_null() {
        let session = sample_session(None);

        let json = serde_json::to_value(&session).expect("serialize session");
        assert!(json["expires"].is_null());

        let decoded: AuthSession = serde_json::from_value(json).expect("deserialize session");
        assert_eq!(decoded.expires, None);
    }

    #[test]
    fn session_cached_with_string_id_token_still_loads() {
        let json = serde_json::json!({
            "id_token": "legacy-id-token",
            "access_token": "access",
            "token_type": "Bearer",
            "refresh_token": null,
            "scope": null,
            "expires": null,
        });

        let session: AuthSession = serde_json::from_value(json).expect("legacy session");
        assert_eq!(session.id_token.as_deref(), Some("legacy-id-token"));
    }

    #[test]
    fn session_without_id_token_loads() {
        let json = serde_json::json!({
            "access_token": "access",
            "token_type": "Bearer",
            "expires": null,
        });

        let session: AuthSession = serde_json::from_value(json).expect("session without id_token");
        assert_eq!(session.id_token, None);
    }
}
