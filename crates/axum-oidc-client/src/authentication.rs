//! Core authentication module for OAuth2/OIDC with PKCE support.
//!
//! This module provides the main authentication layer and configuration types
//! for integrating OAuth2 authentication into Axum applications.
//!
//! # Main Types
//!
//! - [`AuthenticationLayer`] - Tower layer for adding authentication to your Axum app
//! - [`AuthLayer`] - Backward-compatible alias for [`AuthenticationLayer`]
//! - [`OAuthConfiguration`] - Configuration for OAuth2 endpoints and credentials
//! - [`CodeChallengeMethod`] - PKCE code challenge method (S256 or Plain)
//! - [`LogoutHandler`] - Trait for implementing custom logout behavior
//!
//! # Examples
//!
//! ```rust,no_run
//! # #[cfg(feature = "moka-cache")] // `TwoTierAuthCache` below needs it
//! # mod example {
//! use axum::{Router, routing::get};
//! use axum_oidc_client::{
//!     auth::{AuthenticationLayer, CodeChallengeMethod},
//!     auth_builder::OAuthConfigurationBuilder,
//!     auth_cache::AuthCache,
//!     // `TwoTierAuthCache` requires the `moka-cache` feature (enabled by default).
//!     cache::{TwoTierAuthCache, config::TwoTierCacheConfig},
//!     logout::handle_default_logout::DefaultLogoutHandler,
//! };
//! use std::sync::Arc;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let config = OAuthConfigurationBuilder::default()
//!     .with_authorization_endpoint("https://provider.com/oauth/authorize")
//!     .with_token_endpoint("https://provider.com/oauth/token")
//!     .with_client_id("client-id")
//!     .with_client_secret("client-secret")
//!     .with_redirect_uri("http://localhost:8080/auth/callback")
//!     .with_private_cookie_key("your-secret-key-at-least-32-bytes")
//!     .with_scopes(vec!["openid", "email"])
//!     .with_post_logout_redirect_uri("/")
//!     .with_session_max_age(1800) // seconds (30 minutes)
//!     .build()?;
//!
//! // Create an L1-only in-memory cache (requires the `moka-cache` feature).
//! // For Redis, enable the `redis` feature and use `axum_oidc_client::redis::AuthCache`.
//! let cache: Arc<dyn AuthCache + Send + Sync> = Arc::new(
//!     TwoTierAuthCache::new(None, TwoTierCacheConfig::default())?
//! );
//!
//! let logout_handler = Arc::new(DefaultLogoutHandler);
//!
//! let app: Router<()> = Router::new()
//!     .route("/", get(|| async { "Hello!" }))
//!     .layer(AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?);
//! # Ok(())
//! # }
//! # }
//! ```

use axum::{
    extract::Request,
    response::{IntoResponse, Response},
};
use axum_extra::extract::{PrivateCookieJar, cookie::Key};
use futures_util::future::BoxFuture;
use http::request::Parts;
use pkce_std::Method;
use reqwest::Client;
use time::{Duration, OffsetDateTime};

use crate::http_client::build_http_client;

use std::{
    fmt::Display,
    sync::Arc,
    task::{Context, Poll},
};
pub mod builder;
pub use oidc_session_core::cache;
pub(crate) mod client_auth;
pub(crate) mod id_token;
pub mod logout;
#[cfg(feature = "moka-cache")]
/// The Moka L1 / two-tier cache, defined in the `oidc-session-moka-cache` crate.
#[doc(inline)]
pub use oidc_session_moka_cache as moka;
#[cfg(any(
    feature = "redis",
    feature = "redis-rustls",
    feature = "redis-native-tls"
))]
/// The Redis cache, defined in the `oidc-session-redis-cache` crate.
#[doc(inline)]
pub use oidc_session_redis_cache as redis;
pub mod router;
pub use oidc_session_core::session;
pub(crate) mod session_lock;
#[cfg(any(
    feature = "sql-cache-postgres",
    feature = "sql-cache-mysql",
    feature = "sql-cache-sqlite",
))]
/// The SQL cache, defined in the `oidc-session-sqlx-cache` crate.
#[doc(inline)]
pub use oidc_session_sqlx_cache as sql_cache;

use tower::{Layer, Service};

use crate::{
    authentication::{
        cache::AuthCache,
        router::{
            handle_auth::handle_auth,
            handle_callback::{AccessTokenResponse, handle_callback},
            handle_default::handle_default,
            handle_logout_callback::handle_logout_callback,
        },
        session::AuthSession,
        session_lock::session_lock,
    },
    errors::Error,
};

/// PKCE code challenge method.
///
/// Defines how the code verifier is transformed into a code challenge
/// during the OAuth2 PKCE flow.
///
/// # Variants
///
/// - `S256` - SHA-256 hash of the code verifier (recommended)
/// - `Plain` - Plain text code verifier (not recommended for production)
///
/// # Examples
///
/// ```
/// use axum_oidc_client::auth::CodeChallengeMethod;
///
/// let method = CodeChallengeMethod::S256;
/// assert_eq!(method.to_string(), "S256");
///
/// let plain = CodeChallengeMethod::Plain;
/// assert_eq!(plain.to_string(), "plain");
/// ```
#[derive(Debug, Clone, PartialEq, Default)]
pub enum CodeChallengeMethod {
    /// SHA-256 hashing method (recommended, default)
    #[default]
    S256,
    /// Plain text method (not recommended for production)
    Plain,
}

impl Display for CodeChallengeMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CodeChallengeMethod::S256 => write!(f, "S256"),
            CodeChallengeMethod::Plain => write!(f, "plain"),
        }
    }
}

/// How the client authenticates at the token endpoint (RFC 6749 §2.3.1).
///
/// - [`SecretBasic`](Self::SecretBasic) (default): HTTP Basic, with the client
///   id and secret `application/x-www-form-urlencoded` before base64.
/// - [`SecretPost`](Self::SecretPost): `client_id` and `client_secret` in the
///   request body. Some providers (e.g. Apple) only accept this method.
///
/// Set it with
/// [`OAuthConfigurationBuilder::with_client_auth_method`](crate::auth_builder::OAuthConfigurationBuilder::with_client_auth_method).
/// When [`with_issuer`](crate::auth_builder::OAuthConfigurationBuilder::with_issuer)
/// is used and the discovery document lists `client_secret_post` but not
/// `client_secret_basic`, `SecretPost` is selected automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientAuthMethod {
    /// HTTP Basic with form-urlencoded credentials (default).
    #[default]
    SecretBasic,
    /// `client_id` and `client_secret` in the request body.
    SecretPost,
}

/// Calculate token expiration time based on expires_in and token_max_age.
///
/// This function determines when a token should be considered expired,
/// taking into account both the provider's expiration time and the
/// application's configured maximum token age.
///
/// # Arguments
///
/// * `expires_in` - Optional seconds until token expiration from the OAuth provider
/// * `token_max_age` - Optional maximum allowed token age in seconds from configuration
///
/// # Returns
///
/// `None` when both `expires_in` and `token_max_age` are absent — in this case
/// no expiry is tracked and the refresh logic is disabled.
///
/// Otherwise `Some(OffsetDateTime)` representing the current time plus the calculated
/// expiration duration, which is at least 1 second and determined as follows:
/// - Both present: `min(expires_in - 1, token_max_age)`
/// - Only `expires_in`: `expires_in - 1`
/// - Only `token_max_age`: `token_max_age`
///
/// # Examples
///
/// ```ignore
/// // Token expires in 3600 seconds, max age is 1800
/// let expiration = calculate_token_expiration(Some(3600), Some(1800));
/// // Uses min(3599, 1800) = 1800 seconds
///
/// // No expiry info at all — refresh is disabled
/// let expiration = calculate_token_expiration(None, None);
/// assert!(expiration.is_none());
/// ```
pub fn calculate_token_expiration(
    expires_in: Option<i64>,
    token_max_age: Option<i64>,
) -> Option<OffsetDateTime> {
    let seconds = match (expires_in, token_max_age) {
        (None, None) => return None,
        (Some(exp), None) => exp.saturating_sub(1),
        (None, Some(max_age)) => max_age,
        (Some(exp), Some(max_age)) => std::cmp::min(exp.saturating_sub(1), max_age),
    };
    // `expires_in` comes from the provider: keep it in a range that cannot
    // overflow the date arithmetic.
    let seconds = seconds.clamp(1, MAX_TOKEN_LIFETIME_SECONDS);
    Some(OffsetDateTime::now_utc() + Duration::seconds(seconds))
}

/// Upper bound applied to token lifetimes (`expires_in`, `token_max_age`):
/// one year.
pub const MAX_TOKEN_LIFETIME_SECONDS: i64 = 365 * 24 * 60 * 60;

/// Upper bound accepted for `session_max_age`: one year, in seconds.
pub const MAX_SESSION_MAX_AGE_SECONDS: i64 = 365 * 24 * 60 * 60;

/// Build the session stored in the cache from a token endpoint response.
///
/// A free function, not `AuthSession::new`: `AuthSession` is defined in
/// `oidc-session-core`, which does not know the response or configuration types.
pub(crate) fn session_from_token_response(
    response: &AccessTokenResponse,
    conf: &OAuthConfiguration,
) -> AuthSession {
    AuthSession {
        id_token: response.id_token.clone(),
        access_token: response.access_token.to_owned(),
        token_type: response.token_type.to_owned(),
        refresh_token: response.refresh_token.clone(),
        scope: response.scope.clone(),
        expires: calculate_token_expiration(response.expires_in, conf.token_max_age),
    }
}

impl From<CodeChallengeMethod> for Method {
    fn from(method: CodeChallengeMethod) -> Self {
        match method {
            CodeChallengeMethod::S256 => Method::Sha256,
            CodeChallengeMethod::Plain => Method::Plain,
        }
    }
}

/// OAuth2/OIDC configuration.
///
/// Contains all necessary configuration for OAuth2 authentication including
/// endpoints, credentials, and session management settings.
///
/// # Fields
///
/// * `private_cookie_key` - Secret key for encrypting session cookies
/// * `client_id` - OAuth2 client identifier
/// * `client_secret` - OAuth2 client secret
/// * `client_auth_method` - Token-endpoint client authentication method
/// * `redirect_uri` - URI where the provider redirects after authentication
/// * `authorization_endpoint` - OAuth2 authorization endpoint URL
/// * `token_endpoint` - OAuth2 token endpoint URL
/// * `end_session_endpoint` - Optional OIDC end session endpoint URL
/// * `post_logout_redirect_uri` - URI to redirect to after logout
/// * `scopes` - Space-separated list of OAuth2 scopes
/// * `code_challenge_method` - PKCE code challenge method
/// * `custom_ca_cert` - Optional path to custom CA certificate
/// * `danger_accept_invalid_certs` - Disable TLS certificate verification
/// * `session_max_age` - Maximum session age in seconds
/// * `token_max_age` - Optional maximum token age in seconds
///
/// # Examples
///
/// Use [`crate::auth_builder::OAuthConfigurationBuilder`] to construct:
///
/// ```rust,no_run
/// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = OAuthConfigurationBuilder::default()
///     .with_authorization_endpoint("https://provider.com/oauth/authorize")
///     .with_token_endpoint("https://provider.com/oauth/token")
///     .with_client_id("my-client-id")
///     .with_client_secret("my-client-secret")
///     .with_redirect_uri("http://localhost:8080/auth/callback")
///     .with_private_cookie_key("secret-key-at-least-32-bytes-long")
///     .with_scopes(vec!["openid", "email", "profile"])
///     .with_post_logout_redirect_uri("/")
///     .with_session_max_age(1800)
///     .build()?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct OAuthConfiguration {
    /// Secret key for encrypting session cookies
    pub private_cookie_key: Key,
    /// OAuth2 client identifier
    pub client_id: String,
    /// OAuth2 client secret
    pub client_secret: String,
    /// How the client authenticates at the token endpoint (RFC 6749 §2.3.1).
    pub client_auth_method: ClientAuthMethod,
    /// Optional OAuth2/OIDC audience to request at the authorization endpoint
    pub audience: Option<String>,
    /// OIDC issuer identifier. When set, the `iss` claim of the ID token
    /// returned at login must equal it. Filled in by
    /// [`OAuthConfigurationBuilder::with_issuer`](crate::auth_builder::OAuthConfigurationBuilder::with_issuer)
    /// or set with `with_expected_issuer`.
    pub issuer: Option<String>,
    /// Additional query parameters sent on the authorization request, e.g.
    /// Google's `access_type=offline` / `prompt=consent`. See
    /// [`OAuthConfigurationBuilder::with_extra_auth_params`](crate::auth_builder::OAuthConfigurationBuilder::with_extra_auth_params).
    pub extra_auth_params: Vec<(String, String)>,
    /// Redirect URI for OAuth2 callback
    pub redirect_uri: String,
    /// Whether to include `redirect_uri` in the token exchange request.
    ///
    /// Per [RFC 6749 §4.1.3](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3) the
    /// `redirect_uri` parameter is **required** in the token request only when it was
    /// included in the authorization request.  Some providers (e.g. Okta when the
    /// redirect URI is the only one registered) reject the token request when
    /// `redirect_uri` is sent redundantly.
    ///
    /// - `true` (default) – include `redirect_uri` in the token request.
    /// - `false` – omit `redirect_uri` from the token request.
    pub token_request_redirect_uri: bool,
    /// OAuth2 authorization endpoint URL
    pub authorization_endpoint: String,
    /// OAuth2 token endpoint URL
    pub token_endpoint: String,
    /// Optional OIDC end session endpoint URL
    pub end_session_endpoint: Option<String>,
    /// URI to redirect to after logout
    pub post_logout_redirect_uri: String,
    /// Absolute URI registered with the provider as `post_logout_redirect_uri`
    /// for the OIDC RP-initiated logout round-trip.
    ///
    /// When set, [`OidcLogoutHandler`](crate::authentication::logout::handle_oidc_logout::OidcLogoutHandler)
    /// sends this URI to the provider and carries the requested post-logout
    /// path in the `state` parameter. The provider redirects back to
    /// `<base_path>/logout/callback`, which forwards the browser to that path.
    /// The URI must be registered with the provider.
    ///
    /// When `None`, the provider receives [`post_logout_redirect_uri`](Self::post_logout_redirect_uri)
    /// directly and a custom `redirect` path is not honoured on the provider
    /// round-trip.
    pub logout_callback_uri: Option<String>,
    /// Space-separated list of OAuth2 scopes
    pub scopes: String,
    /// PKCE code challenge method
    pub code_challenge_method: CodeChallengeMethod,
    /// Optional path to custom CA certificate file
    pub custom_ca_cert: Option<String>,
    /// Disable TLS certificate verification for outbound requests.
    ///
    /// Intended for local development against self-signed providers only.
    /// Takes precedence over `custom_ca_cert`.
    pub danger_accept_invalid_certs: bool,
    /// Connect and total timeouts for token exchange and refresh requests.
    pub http_timeouts: crate::HttpTimeouts,
    /// Maximum session age in seconds: the session cookie's `Max-Age`, and the
    /// TTL applied when an active session is extended in the cache.
    pub session_max_age: i64,
    /// Optional maximum token age in seconds
    pub token_max_age: Option<i64>,
    /// Base path for authentication routes (default: "/auth")
    pub base_path: String,
}

impl OAuthConfiguration {
    /// Whether the `openid` scope is requested, i.e. the login is an OIDC
    /// login that returns an ID token (and gets a `nonce`).
    pub(crate) fn requests_openid(&self) -> bool {
        self.scopes
            .split_ascii_whitespace()
            .any(|scope| scope == "openid")
    }
}

/// Session cookie key name.
///
/// This constant defines the name of the cookie used to store the session identifier.
pub const SESSION_KEY: &str = "AUTH_SESSION";

/// Trait for handling logout behavior.
///
/// Implement this trait to customize the logout process for your application.
/// The library provides two built-in implementations:
/// - [`crate::authentication::logout::handle_default_logout::DefaultLogoutHandler`] - Simple logout with session cleanup
/// - [`crate::authentication::logout::handle_oidc_logout::OidcLogoutHandler`] - OIDC logout with provider notification
///
/// # Examples
///
/// ## Using the Default Handler
///
/// ```rust,no_run
/// use axum_oidc_client::authentication::logout::handle_default_logout::DefaultLogoutHandler;
/// use std::sync::Arc;
///
/// let logout_handler = Arc::new(DefaultLogoutHandler);
/// ```
///
/// ## Using the OIDC Handler
///
/// ```rust,no_run
/// use axum_oidc_client::authentication::logout::handle_oidc_logout::OidcLogoutHandler;
/// use std::sync::Arc;
///
/// let logout_handler = Arc::new(
///     OidcLogoutHandler::new("https://provider.com/oauth/logout")
/// );
/// ```
///
/// ## Custom Implementation
///
/// ```rust,no_run
/// use axum_oidc_client::auth::{LogoutHandler, OAuthConfiguration};
/// use axum_oidc_client::auth_cache::AuthCache;
/// use axum_oidc_client::errors::Error;
/// use axum::response::Response;
/// use http::request::Parts;
/// use std::sync::Arc;
/// use futures_util::future::BoxFuture;
///
/// struct CustomLogoutHandler;
///
/// impl LogoutHandler for CustomLogoutHandler {
///     fn handle_logout<'a>(
///         &'a self,
///         parts: &'a mut Parts,
///         configuration: Arc<OAuthConfiguration>,
///         cache: Arc<dyn AuthCache + Send + Sync>,
///     ) -> BoxFuture<'a, Result<Response, Error>> {
///         Box::pin(async move {
///             // Custom logout logic here
///             # unimplemented!()
///         })
///     }
/// }
/// ```
pub trait LogoutHandler: Send + Sync {
    /// Handle the logout request.
    ///
    /// This method is called when a user requests to log out. Implementations should:
    /// 1. Remove the session cookie
    /// 2. Invalidate the session in the cache
    /// 3. Optionally notify the OAuth provider
    /// 4. Redirect the user appropriately
    ///
    /// # Arguments
    ///
    /// * `parts` - The request parts containing headers, extensions, and query parameters
    /// * `configuration` - The OAuth configuration
    /// * `cache` - The authentication cache for session storage
    ///
    /// # Returns
    ///
    /// A future that resolves to either:
    /// * `Ok(Response)` - A successful logout response (typically a redirect)
    /// * `Err(Error)` - An error if logout fails
    ///
    /// # Returns
    /// A response that handles the logout (typically a redirect or HTML page)
    ///
    /// # Session lock
    ///
    /// The layer holds the session lock while this method runs, so a logout
    /// waits for an in-flight token refresh and the refresh cannot write the
    /// session back afterwards. A handler must not call the session
    /// extractors: they would wait on the same lock and deadlock.
    fn handle_logout<'a>(
        &'a self,
        parts: &'a mut Parts,
        configuration: Arc<OAuthConfiguration>,
        cache: Arc<dyn AuthCache + Send + Sync>,
    ) -> BoxFuture<'a, Result<Response, Error>>;
}

/// The primary Tower [`Layer`] that adds OAuth2/OIDC authentication to an Axum
/// application.
///
/// Intercepts every incoming request and dispatches it to one of three
/// built-in auth routes (login, callback, logout) or forwards it to the inner
/// service with session-cookie renewal applied.
///
/// # Back-pressure middleware
///
/// The inner service is polled ready for every request, including the auth
/// routes the layer answers itself, where it is then not called (the tower
/// `Service` contract allows this). Capacity reserved by `poll_ready` — for
/// example a `ConcurrencyLimit` permit inside this layer — is released when
/// that service instance is dropped. Under axum (`Router::layer`) every
/// request runs on its own clone, so it is released after each response. A
/// server that keeps one service instance alive across requests (e.g. per
/// connection) keeps the reserved capacity after an auth-route request until
/// that instance's next request or until it is dropped; put such limits
/// outside this layer in that case.
///
/// # Backward compatibility
///
/// The type alias [`AuthLayer`] is provided so existing code that already
/// imports `auth::AuthLayer` continues to compile without modification.
#[derive(Clone)]
pub struct AuthenticationLayer {
    oauth_client: Arc<Client>,
    configuration: Arc<OAuthConfiguration>,
    cache: Arc<dyn AuthCache + Send + Sync>,
    logout_handler: Arc<dyn LogoutHandler>,
}

/// Backward-compatible alias for [`AuthenticationLayer`].
///
/// Existing code using `AuthLayer` does not need to change.
pub type AuthLayer = AuthenticationLayer;

impl AuthenticationLayer {
    /// Create the layer and the HTTP client used for token exchange and
    /// refresh.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidResponse`] when the HTTP client cannot be
    /// built: for example `custom_ca_cert` points to a missing or invalid PEM
    /// file, or a TLS option is set without a reqwest TLS feature.
    pub fn new(
        configuration: Arc<OAuthConfiguration>,
        cache: Arc<dyn AuthCache + Send + Sync>,
        logout_handler: Arc<dyn LogoutHandler>,
    ) -> Result<Self, Error> {
        let oauth_client = Arc::new(build_http_client(
            configuration.custom_ca_cert.as_deref(),
            configuration.danger_accept_invalid_certs,
            configuration.http_timeouts,
        )?);
        Ok(Self {
            configuration,
            cache,
            oauth_client,
            logout_handler,
        })
    }

    /// Create a new [`AuthenticationLayer`] with a custom logout handler.
    ///
    /// This is an alias for [`new()`](Self::new) and is provided for backwards
    /// compatibility.
    ///
    /// # Errors
    ///
    /// Same as [`new()`](Self::new).
    pub fn with_logout_handler(
        configuration: Arc<OAuthConfiguration>,
        cache: Arc<dyn AuthCache + Send + Sync>,
        logout_handler: Arc<dyn LogoutHandler>,
    ) -> Result<Self, Error> {
        Self::new(configuration, cache, logout_handler)
    }
}

impl<S> Layer<S> for AuthenticationLayer {
    type Service = AuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthMiddleware {
            inner,
            configuration: self.configuration.clone(),
            cache: self.cache.clone(),
            oauth_client: self.oauth_client.clone(),
            logout_handler: self.logout_handler.clone(),
        }
    }
}

#[derive(Clone)]
pub struct AuthMiddleware<S> {
    inner: S,
    configuration: Arc<OAuthConfiguration>,
    cache: Arc<dyn AuthCache + Send + Sync>,
    oauth_client: Arc<Client>,
    logout_handler: Arc<dyn LogoutHandler>,
}

impl<S> Service<Request> for AuthMiddleware<S>
where
    S: Service<Request, Response = Response> + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;

    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request) -> Self::Future {
        let OAuthConfiguration {
            private_cookie_key, ..
        } = self.configuration.as_ref();
        let headers = request.headers().clone();
        let method = request.method().clone();
        let uri = request.uri().clone();
        let path = uri.path().to_string();
        let jar = PrivateCookieJar::from_headers(&headers, private_cookie_key.to_owned());

        let cache = self.cache.clone();
        let configuration = self.configuration.clone();
        let client = self.oauth_client.clone();

        // Add extensions to request for extractors
        request.extensions_mut().insert(cache.clone());
        request.extensions_mut().insert(configuration.clone());
        request.extensions_mut().insert(client.clone());
        // `AuthSession` is an extractor implemented in `oidc-session-core`; it asks this
        // resolver for the session.
        request
            .extensions_mut()
            .insert(crate::extractors::session_resolver());

        let session_id = jar
            .get(SESSION_KEY)
            .map(|cookie| cookie.value().to_string());

        let base_path = &configuration.base_path;
        let auth_route = base_path.clone();
        let callback_route = format!("{}/callback", base_path);
        let logout_route = format!("{}/logout", base_path);
        let logout_callback_route = format!("{}/logout/callback", base_path);

        match path.as_str() {
            p if p == auth_route => {
                // Extract the optional `redirect` query parameter from the request URI.
                // e.g. GET /auth?redirect=%2Fdashboard  →  post_login_redirect = Some("/dashboard")
                let post_login_redirect = uri
                    .query()
                    .and_then(|qs| {
                        serde_html_form::from_str::<std::collections::HashMap<String, String>>(qs)
                            .ok()
                    })
                    .and_then(|map| map.get("redirect").cloned());

                Box::pin(async move {
                    Ok(dispatch_auth(configuration, cache, post_login_redirect, session_id).await)
                })
            }
            p if p == callback_route => {
                let (mut parts, _) = request.into_parts();
                Box::pin(async move { Ok(dispatch_callback(&mut parts, uri).await) })
            }
            p if p == logout_callback_route => {
                let response = handle_logout_callback(&uri, configuration.as_ref());
                Box::pin(async move { Ok(response) })
            }
            p if p == logout_route => {
                // Logout changes server state, so it must not be reachable with
                // a cross-site `GET` (a plain link or image). Require `POST`.
                if method != http::Method::POST {
                    return Box::pin(async move {
                        Ok((
                            http::StatusCode::METHOD_NOT_ALLOWED,
                            [(http::header::ALLOW, "POST")],
                        )
                            .into_response())
                    });
                }

                let (mut parts, _) = request.into_parts();
                let logout_handler = self.logout_handler.clone();
                Box::pin(async move {
                    Ok(dispatch_logout(
                        &mut parts,
                        configuration,
                        cache,
                        logout_handler,
                        session_id,
                    )
                    .await)
                })
            }
            _ => {
                let future = self.inner.call(request);
                Box::pin(async move {
                    handle_default(configuration, cache, jar, session_id, future).await
                })
            }
        }
    }
}

// ── Route dispatch helpers ────────────────────────────────────────────────────
//
// Each helper owns its async logic and returns a `Response` directly, so the
// `Service::call` match arms are reduced to a single `Ok(dispatch_*(…).await)`.
// Error-to-response conversion is centralised here instead of being repeated
// inline for every arm.

async fn dispatch_auth(
    configuration: Arc<OAuthConfiguration>,
    cache: Arc<dyn AuthCache + Send + Sync>,
    post_login_redirect: Option<String>,
    previous_session: Option<String>,
) -> Response {
    handle_auth(configuration, cache, post_login_redirect, previous_session)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn dispatch_callback(parts: &mut http::request::Parts, uri: axum::http::Uri) -> Response {
    handle_callback(parts, uri)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

pub(crate) async fn dispatch_logout(
    parts: &mut http::request::Parts,
    configuration: Arc<OAuthConfiguration>,
    cache: Arc<dyn AuthCache + Send + Sync>,
    logout_handler: Arc<dyn LogoutHandler>,
    session_id: Option<String>,
) -> Response {
    // Serialise with an in-flight refresh: the handler invalidates the
    // session, and a refresh that was waiting must reload it (and see it is
    // gone) instead of writing it back.
    let lock = session_id.as_deref().map(session_lock);
    let _guard = match &lock {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };

    logout_handler
        .handle_logout(parts, configuration, cache)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_expiration_never_overflows() {
        for expires_in in [i64::MAX, i64::MIN, 0, -10] {
            let expiration = super::calculate_token_expiration(Some(expires_in), None)
                .expect("an expiry is computed");
            assert!(expiration > time::OffsetDateTime::now_utc());
            assert!(
                expiration
                    <= time::OffsetDateTime::now_utc()
                        + time::Duration::seconds(super::MAX_TOKEN_LIFETIME_SECONDS + 1)
            );
        }
        assert!(super::calculate_token_expiration(Some(i64::MAX), Some(i64::MAX)).is_some());
    }

    #[test]
    fn token_expiration_uses_the_shorter_of_expires_in_and_token_max_age() {
        let before = time::OffsetDateTime::now_utc();
        let expiration = super::calculate_token_expiration(Some(3600), Some(300))
            .expect("an expiry is computed");
        let only_max_age =
            super::calculate_token_expiration(None, Some(300)).expect("an expiry is computed");
        let after = time::OffsetDateTime::now_utc();

        // min(3600 - 1, 300) = 300 seconds.
        assert!(expiration >= before + time::Duration::seconds(300));
        assert!(expiration <= after + time::Duration::seconds(300));

        assert!(only_max_age >= before + time::Duration::seconds(300));
        assert!(only_max_age <= after + time::Duration::seconds(300));

        assert!(super::calculate_token_expiration(None, None).is_none());
    }

    use crate::authentication::router::test_helpers::{MockCache, create_test_config};

    #[test]
    fn test_default_base_path() {
        let config = create_test_config();
        assert_eq!(config.base_path, "/auth");
    }

    #[test]
    fn test_custom_base_path() {
        let mut config = create_test_config();
        config.base_path = "/api/auth".to_string();
        assert_eq!(config.base_path, "/api/auth");
    }

    #[test]
    fn test_base_path_can_be_customized() {
        let mut config = create_test_config();
        config.base_path = "/oauth".to_string();
        assert_eq!(config.base_path, "/oauth");
    }

    #[test]
    fn test_base_path_with_different_values() {
        let mut config1 = create_test_config();
        config1.base_path = "/oauth".to_string();
        assert_eq!(config1.base_path, "/oauth");

        let mut config2 = create_test_config();
        config2.base_path = "/api/v1/auth".to_string();
        assert_eq!(config2.base_path, "/api/v1/auth");

        let mut config3 = create_test_config();
        config3.base_path = "/auth/custom".to_string();
        assert_eq!(config3.base_path, "/auth/custom");
    }

    #[tokio::test]
    async fn logout_callback_route_is_intercepted() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use axum::response::IntoResponse;
        use tower::service_fn;

        use crate::authentication::logout::handle_default_logout::DefaultLogoutHandler;
        use crate::authentication::router::test_helpers::MockCache;

        let layer = AuthenticationLayer::new(
            Arc::new(create_test_config()),
            Arc::new(MockCache),
            Arc::new(DefaultLogoutHandler),
        )
        .expect("layer");
        let inner = service_fn(|_request: Request<Body>| async {
            Ok::<_, std::convert::Infallible>(StatusCode::OK.into_response())
        });
        let mut service = layer.layer(inner);

        let request = Request::builder()
            .uri("/auth/logout/callback?state=%2Fdashboard")
            .body(Body::empty())
            .unwrap();
        let response = service.call(request).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();

        assert!(
            String::from_utf8_lossy(&body).contains("URL=/dashboard"),
            "the logout callback route must be intercepted"
        );
    }

    // ── Back-pressure middleware ──────────────────────────────────────────────

    fn intercepted_request() -> Request<axum::body::Body> {
        Request::builder()
            .uri("/auth/logout/callback")
            .body(axum::body::Body::empty())
            .unwrap()
    }

    /// Routes the layer answers itself (login, callback, logout) poll the
    /// inner service ready but never call it. Under axum every request runs
    /// on a clone of the route service, dropped after the response, so
    /// capacity reserved by `poll_ready` (here one permit of a limit shared by
    /// every route) is released and later requests are not blocked.
    #[tokio::test]
    async fn intercepted_routes_do_not_hold_back_pressure_capacity_under_axum() {
        use crate::authentication::logout::handle_default_logout::DefaultLogoutHandler;
        use crate::authentication::router::test_helpers::MockCache;
        use axum::routing::get;
        use tower::ServiceExt;

        let layer = AuthenticationLayer::new(
            Arc::new(create_test_config()),
            Arc::new(MockCache),
            Arc::new(DefaultLogoutHandler),
        )
        .expect("layer");
        let app = axum::Router::new()
            .route("/", get(|| async { http::StatusCode::OK }))
            // Global: one semaphore for every route and the fallback (a
            // plain `ConcurrencyLimitLayer` would create one per route).
            .layer(tower::limit::GlobalConcurrencyLimitLayer::new(1))
            .layer(layer);

        for _ in 0..3 {
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                app.clone().oneshot(intercepted_request()),
            )
            .await
            .expect("an intercepted route must not block")
            .unwrap();
            // Answered by the layer itself (the logout callback page), not by
            // the inner router, which has no such route.
            assert_eq!(response.status(), http::StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert!(
                String::from_utf8_lossy(&body).contains("URL="),
                "the logout callback must be intercepted"
            );
        }
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            app.oneshot(
                Request::builder()
                    .uri("/")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("a regular route must not be blocked by earlier intercepted requests")
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
    }

    // ── Logout method gate ────────────────────────────────────────────────────

    /// Cache that records which sessions were invalidated.
    #[derive(Default)]
    struct RecordingCache {
        invalidated: std::sync::Mutex<Vec<String>>,
    }

    impl AuthCache for RecordingCache {
        fn get_code_verifier(&self, _: &str) -> BoxFuture<'_, Result<Option<String>, Error>> {
            Box::pin(async { Ok(None) })
        }
        fn set_code_verifier(&self, _: &str, _: &str) -> BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }
        fn invalidate_code_verifier(&self, _: &str) -> BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }
        fn get_auth_session(&self, _: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
            Box::pin(async { Ok(None) })
        }
        fn set_auth_session(&self, _: &str, _: AuthSession) -> BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }
        fn invalidate_auth_session(&self, id: &str) -> BoxFuture<'_, Result<(), Error>> {
            self.invalidated.lock().unwrap().push(id.to_string());
            Box::pin(async { Ok(()) })
        }
        fn extend_auth_session(&self, _: &str, _: i64) -> BoxFuture<'_, Result<bool, Error>> {
            Box::pin(async { Ok(true) })
        }
    }

    async fn run_logout(method: http::Method, cache: Arc<dyn AuthCache + Send + Sync>) -> Response {
        use axum::body::Body;
        use axum::http::Request;
        use tower::service_fn;

        use crate::authentication::logout::handle_default_logout::DefaultLogoutHandler;
        use crate::authentication::router::test_helpers::parts_with_session_cookie;

        let config = Arc::new(create_test_config());
        let layer = AuthenticationLayer::new(config.clone(), cache, Arc::new(DefaultLogoutHandler))
            .expect("layer");
        let inner = service_fn(|_request: Request<Body>| async {
            Ok::<_, std::convert::Infallible>(http::StatusCode::OK.into_response())
        });
        let mut service = layer.layer(inner);

        let mut parts = parts_with_session_cookie(&config, "session-1");
        parts.method = method;
        let request = Request::from_parts(parts, Body::empty());
        service.call(request).await.unwrap()
    }

    #[tokio::test]
    async fn get_logout_is_rejected_with_405() {
        let response = run_logout(http::Method::GET, Arc::new(MockCache)).await;

        assert_eq!(response.status(), http::StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers().get(http::header::ALLOW).unwrap(), "POST");
    }

    #[tokio::test]
    async fn get_logout_does_not_clear_the_cookie() {
        use crate::authentication::router::test_helpers::removes_session_cookie;

        let response = run_logout(http::Method::GET, Arc::new(MockCache)).await;

        assert!(!removes_session_cookie(&response));
    }

    #[tokio::test]
    async fn post_logout_invalidates_the_session() {
        use crate::authentication::router::test_helpers::removes_session_cookie;

        let cache = Arc::new(RecordingCache::default());
        let response = run_logout(http::Method::POST, cache.clone()).await;

        assert!(response.status().is_success());
        assert!(removes_session_cookie(&response));
        assert_eq!(
            cache.invalidated.lock().unwrap().as_slice(),
            ["session-1".to_string()]
        );
    }
}
