use std::fmt;

#[cfg(feature = "axum")]
use axum_core::response::IntoResponse;

#[derive(Debug)]
pub enum Error {
    MissingCodeVerifier,
    MissingPatameter(String),
    NotValidUri(String),
    Request(String),
    InvalidCodeResponse(String),
    InvalidTokenResponse(String),
    InvalidResponse(String),
    CacheError(String),
    TokenRefreshFailed(String),
    // HTTP Status Code specific errors
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    NotFound(String),
    TooManyRequests(String),
    InternalServerError(String),
    BadGateway(String),
    ServiceUnavailable(String),
    UnknownStatusCode(u16, String),
    // Configuration errors
    AuthCacheNotConfigured,
    OAuthConfigNotConfigured,
    HttpClientNotConfigured,
    // Session and authentication errors
    SessionNotFound,
    SessionExpired,
    CacheAccessError(String),
    SessionUpdateFailed(String),
    TokenRefreshFailedAuth(String),
    /// The OAuth `state` returned to the callback does not match the login
    /// started in this browser (missing or mismatching state cookie).
    InvalidState,
    /// An ID token was required (e.g. by the `IdToken` extractor) but the
    /// session has none: the provider is plain OAuth2 and issued no ID token.
    MissingIdToken,
    /// The library was configured with an invalid value (e.g. a too-short
    /// private cookie key). Returned by the builders and cache constructors,
    /// and by `AuthCache::extend_auth_session` for a non-positive TTL.
    InvalidConfiguration(String),
    /// The provider redirected back with an OAuth error response
    /// (RFC 6749 §4.1.2.1), e.g. `access_denied` when the user refused.
    /// Holds `"<error>: <error_description>"`.
    AuthorizationFailed(String),
    /// The ID token returned at login does not belong to this client or this
    /// login (wrong `iss`, `aud`, `nonce`, expired, or malformed).
    InvalidIdToken(String),
}

#[cfg(feature = "axum")]
impl Error {
    /// HTTP status and client-facing message for this error.
    ///
    /// Messages are fixed strings: they never include provider response
    /// bodies, cache/database errors, URLs or other internal details, which
    /// are logged instead (see [`IntoResponse`]).
    ///
    /// The `BadRequest` … `UnknownStatusCode` variants carry an error status
    /// returned by the provider's token endpoint. A provider `400` (e.g. an
    /// expired or reused authorization code) maps to `400`; anything else is
    /// a server-side or provider-side failure and maps to `502 Bad Gateway`.
    fn status_and_message(&self) -> (http::StatusCode, &'static str) {
        use http::StatusCode;

        const INTERNAL: &str = "Internal server error";
        const PROVIDER: &str =
            "The authentication provider returned an error. Please try again later.";
        const RESTART_LOGIN: &str = "Invalid or expired login. Please start the login again.";

        match self {
            Error::InvalidResponse(_)
            | Error::Request(_)
            | Error::InvalidTokenResponse(_)
            | Error::CacheError(_)
            | Error::CacheAccessError(_)
            | Error::SessionUpdateFailed(_)
            | Error::InvalidConfiguration(_) => (StatusCode::INTERNAL_SERVER_ERROR, INTERNAL),
            Error::MissingCodeVerifier => (StatusCode::BAD_REQUEST, RESTART_LOGIN),
            // Malformed callback query: client input, not a server failure.
            Error::InvalidCodeResponse(_) => (StatusCode::BAD_REQUEST, RESTART_LOGIN),
            Error::AuthorizationFailed(error) if error.starts_with("access_denied") => (
                StatusCode::FORBIDDEN,
                "Login was cancelled or denied. Please start the login again.",
            ),
            Error::InvalidIdToken(_) => (
                StatusCode::UNAUTHORIZED,
                "Login failed: invalid ID token. Please start the login again.",
            ),
            Error::AuthorizationFailed(_) => (
                StatusCode::BAD_REQUEST,
                "The authentication provider refused the login. Please start the login again.",
            ),
            Error::MissingPatameter(_) => (StatusCode::BAD_REQUEST, "Missing request parameter"),
            Error::NotValidUri(_) => (StatusCode::BAD_REQUEST, "Invalid URI"),
            Error::TokenRefreshFailed(_) | Error::TokenRefreshFailedAuth(_) => (
                StatusCode::UNAUTHORIZED,
                "Token expired and refresh failed. Please log in again.",
            ),
            // Errors returned by the provider's token endpoint
            Error::BadRequest(_) => (StatusCode::BAD_REQUEST, RESTART_LOGIN),
            Error::Unauthorized(_)
            | Error::Forbidden(_)
            | Error::NotFound(_)
            | Error::TooManyRequests(_)
            | Error::InternalServerError(_)
            | Error::BadGateway(_)
            | Error::ServiceUnavailable(_)
            | Error::UnknownStatusCode(..) => (StatusCode::BAD_GATEWAY, PROVIDER),
            // Configuration errors (static, developer-facing; no secrets)
            Error::AuthCacheNotConfigured => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "AuthCache not configured. Make sure to add it to your app with Extension(cache).",
            ),
            Error::OAuthConfigNotConfigured => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "OAuthConfiguration not configured. Make sure to add it to your app with Extension(config).",
            ),
            Error::HttpClientNotConfigured => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "HTTP Client not configured. Make sure to use AuthenticationLayer middleware.",
            ),
            // Session and authentication errors
            Error::SessionNotFound => (
                StatusCode::UNAUTHORIZED,
                "No active session found. Please log in.",
            ),
            Error::SessionExpired => (
                StatusCode::UNAUTHORIZED,
                "Session expired or not found. Please log in again.",
            ),
            Error::InvalidState => (
                StatusCode::BAD_REQUEST,
                "Invalid or expired login state. Please start the login again.",
            ),
            Error::MissingIdToken => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "No ID token available for this session.",
            ),
        }
    }
}

#[cfg(feature = "axum")]
impl IntoResponse for Error {
    /// Convert to a response with a generic body; the detailed error is
    /// logged (`error` for 5xx, `warn` for 4xx, `debug` for the routine
    /// "not logged in" cases).
    fn into_response(self) -> axum_core::response::Response {
        let (status, message) = self.status_and_message();
        match &self {
            Error::SessionNotFound | Error::SessionExpired => {
                tracing::debug!(error = %self, status = status.as_u16(), "request rejected");
            }
            _ if status.is_server_error() => {
                tracing::error!(error = %self, status = status.as_u16(), "request failed");
            }
            _ => {
                tracing::warn!(error = %self, status = status.as_u16(), "request rejected");
            }
        }
        (status, message).into_response()
    }
}

impl Error {
    /// Convert HTTP status code and response text to appropriate Error variant
    pub fn from_status_code(status: http::StatusCode, response_text: String) -> Self {
        match status {
            http::StatusCode::BAD_REQUEST => Error::BadRequest(response_text),
            http::StatusCode::UNAUTHORIZED => Error::Unauthorized(response_text),
            http::StatusCode::FORBIDDEN => Error::Forbidden(response_text),
            http::StatusCode::NOT_FOUND => Error::NotFound(response_text),
            http::StatusCode::TOO_MANY_REQUESTS => Error::TooManyRequests(response_text),
            http::StatusCode::INTERNAL_SERVER_ERROR => Error::InternalServerError(response_text),
            http::StatusCode::BAD_GATEWAY => Error::BadGateway(response_text),
            http::StatusCode::SERVICE_UNAVAILABLE => Error::ServiceUnavailable(response_text),
            _ => Error::UnknownStatusCode(status.as_u16(), response_text),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::MissingCodeVerifier => write!(f, "Missing code verifier"),
            Error::MissingPatameter(p) => write!(f, "Missing parameter: {p}"),
            Error::NotValidUri(u) => write!(f, "Not a valid URI: {u}"),
            Error::Request(e) => write!(f, "Reqwest error: {e}"),
            Error::InvalidCodeResponse(e) => write!(f, "Invalid code response: {e}"),
            Error::InvalidTokenResponse(e) => write!(f, "Invalid token response: {e}"),
            Error::InvalidResponse(r) => write!(f, "Invalid response: {r}"),
            Error::CacheError(e) => write!(f, "Cache error: {e}"),
            Error::TokenRefreshFailed(e) => write!(f, "Token refresh failed: {e}"),
            Error::BadRequest(m) => write!(f, "Bad request: {m}"),
            Error::Unauthorized(m) => write!(f, "Unauthorized: {m}"),
            Error::Forbidden(m) => write!(f, "Forbidden: {m}"),
            Error::NotFound(m) => write!(f, "Not found: {m}"),
            Error::TooManyRequests(m) => write!(f, "Too many requests: {m}"),
            Error::InternalServerError(m) => write!(f, "Internal server error: {m}"),
            Error::BadGateway(m) => write!(f, "Bad gateway: {m}"),
            Error::ServiceUnavailable(m) => write!(f, "Service unavailable: {m}"),
            Error::UnknownStatusCode(code, m) => write!(f, "HTTP {code}: {m}"),
            Error::AuthCacheNotConfigured => write!(f, "AuthCache not configured"),
            Error::OAuthConfigNotConfigured => write!(f, "OAuthConfiguration not configured"),
            Error::HttpClientNotConfigured => write!(f, "HTTP Client not configured"),
            Error::SessionNotFound => write!(f, "No active session found"),
            Error::SessionExpired => write!(f, "Session expired or not found"),
            Error::CacheAccessError(m) => write!(f, "Cache error: {m}"),
            Error::SessionUpdateFailed(m) => write!(f, "Failed to update session in cache: {m}"),
            Error::TokenRefreshFailedAuth(m) => write!(f, "Token expired and refresh failed: {m}"),
            Error::InvalidState => write!(f, "Login state does not match this browser"),
            Error::MissingIdToken => write!(
                f,
                "Session has no ID token (the provider issued none; is it plain OAuth2?)"
            ),
            Error::InvalidConfiguration(m) => write!(f, "Invalid configuration: {m}"),
            Error::AuthorizationFailed(m) => write!(f, "Authorization failed: {m}"),
            Error::InvalidIdToken(m) => write!(f, "Invalid ID token: {m}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(all(test, feature = "axum"))]
mod tests {
    use super::*;
    use http::StatusCode;

    const SECRET: &str = "internal-host.corp:5432 password=hunter2";

    async fn body_and_status(err: Error) -> (StatusCode, String) {
        let response = err.into_response();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        (
            status,
            String::from_utf8(bytes.to_vec()).expect("utf-8 body"),
        )
    }

    fn variants_with_details() -> Vec<(Error, StatusCode)> {
        let s = || SECRET.to_string();
        vec![
            (
                Error::InvalidResponse(s()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (Error::Request(s()), StatusCode::INTERNAL_SERVER_ERROR),
            (Error::InvalidCodeResponse(s()), StatusCode::BAD_REQUEST),
            (
                Error::AuthorizationFailed("access_denied: no".to_string()),
                StatusCode::FORBIDDEN,
            ),
            (
                Error::AuthorizationFailed("server_error: x".to_string()),
                StatusCode::BAD_REQUEST,
            ),
            (
                Error::InvalidConfiguration(s()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (Error::InvalidIdToken(s()), StatusCode::UNAUTHORIZED),
            (
                Error::InvalidTokenResponse(s()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (Error::CacheError(s()), StatusCode::INTERNAL_SERVER_ERROR),
            (
                Error::CacheAccessError(s()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                Error::SessionUpdateFailed(s()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (Error::MissingPatameter(s()), StatusCode::BAD_REQUEST),
            (Error::NotValidUri(s()), StatusCode::BAD_REQUEST),
            (Error::TokenRefreshFailed(s()), StatusCode::UNAUTHORIZED),
            (Error::TokenRefreshFailedAuth(s()), StatusCode::UNAUTHORIZED),
            (Error::BadRequest(s()), StatusCode::BAD_REQUEST),
            (Error::Unauthorized(s()), StatusCode::BAD_GATEWAY),
            (Error::Forbidden(s()), StatusCode::BAD_GATEWAY),
            (Error::NotFound(s()), StatusCode::BAD_GATEWAY),
            (Error::TooManyRequests(s()), StatusCode::BAD_GATEWAY),
            (Error::InternalServerError(s()), StatusCode::BAD_GATEWAY),
            (Error::BadGateway(s()), StatusCode::BAD_GATEWAY),
            (Error::ServiceUnavailable(s()), StatusCode::BAD_GATEWAY),
            (Error::UnknownStatusCode(418, s()), StatusCode::BAD_GATEWAY),
        ]
    }

    #[tokio::test]
    async fn responses_never_contain_error_details() {
        for (err, expected_status) in variants_with_details() {
            let label = format!("{err:?}");
            let (status, body) = body_and_status(err).await;
            assert_eq!(status, expected_status, "{label}");
            assert!(!body.contains("hunter2"), "{label} leaked details: {body}");
            assert!(
                !body.contains("internal-host"),
                "{label} leaked details: {body}"
            );
        }
    }

    #[test]
    fn display_keeps_details_for_logs() {
        assert!(
            Error::CacheError(SECRET.to_string())
                .to_string()
                .contains("hunter2")
        );
    }

    #[tokio::test]
    async fn unit_variants_keep_their_status() {
        let cases = [
            (Error::MissingCodeVerifier, StatusCode::BAD_REQUEST),
            (
                Error::AuthCacheNotConfigured,
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                Error::OAuthConfigNotConfigured,
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                Error::HttpClientNotConfigured,
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (Error::SessionNotFound, StatusCode::UNAUTHORIZED),
            (Error::SessionExpired, StatusCode::UNAUTHORIZED),
            (Error::InvalidState, StatusCode::BAD_REQUEST),
            (Error::MissingIdToken, StatusCode::INTERNAL_SERVER_ERROR),
        ];
        for (err, expected) in cases {
            let label = format!("{err:?}");
            let (status, _) = body_and_status(err).await;
            assert_eq!(status, expected, "{label}");
        }
    }
}
