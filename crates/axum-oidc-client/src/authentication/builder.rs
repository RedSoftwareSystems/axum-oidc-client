//! OAuth2 configuration builder module.
//!
//! This module provides a builder pattern for constructing [`OAuthConfiguration`]
//! instances with validation and sensible defaults.
//!
//! Endpoints can be populated automatically from an OIDC provider's discovery
//! document by calling [`OAuthConfigurationBuilder::with_issuer`].  Any field
//! set explicitly with a `with_*` setter always takes precedence over values
//! fetched from the discovery document.
//!
//! # Examples
//!
//! ## Manual endpoint configuration
//!
//! ```rust,no_run
//! use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let config = OAuthConfigurationBuilder::default()
//!     .with_authorization_endpoint("https://accounts.google.com/o/oauth2/auth")
//!     .with_token_endpoint("https://oauth2.googleapis.com/token")
//!     .with_client_id("your-client-id")
//!     .with_client_secret("your-client-secret")
//!     .with_redirect_uri("http://localhost:8080/auth/callback")
//!     .with_private_cookie_key("your-secret-key-at-least-32-bytes")
//!     .with_scopes(vec!["openid", "email", "profile"])
//!     .with_post_logout_redirect_uri("/")
//!     .with_session_max_age(1800) // 1800 seconds (30 minutes)
//!     .with_token_max_age(300)  // 300 seconds (5 minutes)
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Auto-discovery via issuer URL
//!
//! ```rust,no_run
//! use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let config = OAuthConfigurationBuilder::default()
//!     .with_issuer("https://accounts.google.com").await?
//!     .with_client_id("your-client-id")
//!     .with_client_secret("your-client-secret")
//!     .with_redirect_uri("http://localhost:8080/auth/callback")
//!     .with_private_cookie_key("your-secret-key-at-least-32-bytes")
//!     .with_post_logout_redirect_uri("/")
//!     .with_session_max_age(1800)
//!     .build()?;
//! # Ok(())
//! # }
//! ```

use std::fmt::Display;

use axum_extra::extract::cookie::Key;
use serde::Deserialize;

use crate::HttpTimeouts;
use crate::authentication::{
    ClientAuthMethod, CodeChallengeMethod, MAX_SESSION_MAX_AGE_SECONDS, MAX_TOKEN_LIFETIME_SECONDS,
    OAuthConfiguration,
};
use crate::errors::Error;
use crate::http_client::build_http_client;

// ─── OIDC Discovery document ──────────────────────────────────────────────────

/// Subset of the OIDC Provider Metadata returned by the
/// `/.well-known/openid-configuration` discovery endpoint.
///
/// Only the fields that map directly to [`OAuthConfigurationBuilder`] are
/// captured here.  Additional fields present in the document are silently
/// ignored via `#[serde(deny_unknown_fields)]` being absent.
///
/// Reference: [OpenID Connect Discovery 1.0 §3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata)
#[derive(Debug, Deserialize)]
struct OidcDiscovery {
    /// `issuer` — must be identical to the issuer the document was requested
    /// from (Discovery §4.3). Optional here only to tolerate non-compliant
    /// providers.
    #[serde(default)]
    issuer: Option<String>,

    /// `authorization_endpoint` — URL of the authorization server's
    /// authorization endpoint.  Maps to
    /// [`OAuthConfigurationBuilder::authorization_endpoint`].
    authorization_endpoint: String,

    /// `token_endpoint` — URL of the authorization server's token endpoint.
    /// Maps to [`OAuthConfigurationBuilder::token_endpoint`].
    token_endpoint: String,

    /// `end_session_endpoint` — URL of the OP's logout endpoint (optional).
    /// Present only for providers that support RP-Initiated Logout.
    /// Maps to [`OAuthConfigurationBuilder::end_session_endpoint`].
    #[serde(default)]
    end_session_endpoint: Option<String>,

    /// `scopes_supported` — list of OAuth 2.0 scope values the server supports
    /// (optional).  When present and the builder has no explicit scopes set,
    /// the intersection of this list with `["openid", "email", "profile"]` is
    /// used so we only request scopes the provider actually supports.
    #[serde(default)]
    scopes_supported: Option<Vec<String>>,

    /// `code_challenge_methods_supported` — PKCE methods supported by the
    /// provider (optional).  When present and the builder has not had
    /// `with_code_challenge_method` called, `S256` is selected if supported,
    /// otherwise `plain`.
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,

    /// `token_endpoint_auth_methods_supported` — client authentication methods
    /// the provider accepts at the token endpoint (optional). When present and
    /// the builder has not had `with_client_auth_method` called, `SecretPost`
    /// is selected if `client_secret_basic` is absent and `client_secret_post`
    /// is present.
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// OAuth2 scopes wrapper.
///
/// A collection of OAuth2 scopes that will be requested during authentication.
/// Scopes are joined with spaces when serialized.
///
/// # Default Scopes
///
/// - `openid` - Required for OIDC
/// - `email` - User's email address
/// - `profile` - User's profile information
#[derive(Debug, Clone)]
pub struct Scopes(Vec<String>);

impl Default for Scopes {
    fn default() -> Self {
        Self(vec![
            "openid".to_string(),
            "email".to_string(),
            "profile".to_string(),
        ])
    }
}

impl Display for Scopes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0.join(" "))
    }
}

/// Builder for constructing [`OAuthConfiguration`].
///
/// Provides a fluent API for building OAuth2 configurations with validation
/// and sensible defaults.
///
/// Endpoints can be populated automatically from an OIDC discovery document
/// by calling [`with_issuer`](Self::with_issuer).  Any field subsequently set
/// with a `with_*` setter overrides the discovered value.
///
/// # Required Fields
///
/// The following fields must be set before calling [`build()`](Self::build),
/// either manually or via [`with_issuer`](Self::with_issuer):
/// - `client_id`
/// - `client_secret`
/// - `redirect_uri`
/// - `authorization_endpoint`
/// - `token_endpoint`
/// - `private_cookie_key` (at least 32 bytes)
/// - `post_logout_redirect_uri` - Where to redirect after logout
/// - `session_max_age` - Maximum session duration in seconds
///
/// # Optional Fields
///
/// - `scopes` - Defaults to `["openid", "email", "profile"]`
/// - `code_challenge_method` - Defaults to `S256`
/// - `client_auth_method` - Defaults to `SecretBasic`; selected from discovery
///   when `with_issuer` is used
/// - `end_session_endpoint` - For OIDC logout support (auto-discovered when present;
///   used by [`OidcLogoutHandler::from_discovery`](crate::logout::handle_oidc_logout::OidcLogoutHandler::from_discovery))
/// - `custom_ca_cert` - Path to custom CA certificate
/// - `token_max_age` - Maximum token age in **seconds**
/// - `http_timeouts` - Outbound request timeouts (default 10 s connect, 30 s total)
/// - `issuer` - Expected ID token issuer (set by `with_issuer`)
///
/// # Examples
///
/// ```rust,no_run
/// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
/// use axum_oidc_client::authentication::CodeChallengeMethod;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = OAuthConfigurationBuilder::default()
///     .with_client_id("my-client-id")
///     .with_client_secret("my-client-secret")
///     .with_redirect_uri("http://localhost:8080/auth/callback")
///     .with_authorization_endpoint("https://provider.com/oauth/authorize")
///     .with_token_endpoint("https://provider.com/oauth/token")
///     .with_private_cookie_key("secret-key-at-least-32-bytes-long")
///     .with_post_logout_redirect_uri("/")
///     .with_session_max_age(1800)
///     .with_code_challenge_method(CodeChallengeMethod::S256)
///     .build()?;
/// # Ok(())
/// # }
/// ```
/// Authorization-request parameters set by the library; they cannot be
/// supplied through `with_extra_auth_params`.
const RESERVED_AUTH_PARAMS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "scope",
    "code_challenge",
    "code_challenge_method",
    "audience",
    "nonce",
];

/// Minimum accepted length, in bytes, of the private cookie key
/// (see [`OAuthConfigurationBuilder::with_private_cookie_key`]).
pub const MIN_PRIVATE_COOKIE_KEY_LEN: usize = 32;

/// Builder for [`OAuthConfiguration`].
///
/// `client_secret` is redacted in the `Debug` output (the private cookie key is
/// never printed by [`Key`]'s `Debug`).
#[derive(Clone)]
pub struct OAuthConfigurationBuilder {
    /// Secret key for encrypting session cookies
    pub private_cookie_key: Option<Key>,
    /// OAuth2 client identifier
    pub client_id: Option<String>,
    /// OAuth2 client secret
    pub client_secret: Option<String>,
    /// How the client authenticates at the token endpoint (RFC 6749 §2.3.1)
    pub client_auth_method: ClientAuthMethod,
    /// Optional OAuth2/OIDC audience to request at the authorization endpoint
    pub audience: Option<String>,
    /// Additional query parameters for the authorization request
    pub extra_auth_params: Vec<(String, String)>,
    /// Redirect URI for OAuth2 callback
    pub redirect_uri: Option<String>,
    /// See [`OAuthConfiguration::token_request_redirect_uri`].
    pub token_request_redirect_uri: bool,
    /// OAuth2 authorization endpoint URL
    pub authorization_endpoint: Option<String>,
    /// OAuth2 token endpoint URL
    pub token_endpoint: Option<String>,
    /// Optional OIDC end session endpoint URL
    pub end_session_endpoint: Option<String>,
    /// URI to redirect to after logout
    pub post_logout_redirect_uri: Option<String>,
    /// Absolute URI registered with the provider for the OIDC logout round-trip
    pub logout_callback_uri: Option<String>,
    /// OAuth2 scopes to request
    pub scopes: Scopes,
    /// PKCE code challenge method
    pub code_challenge_method: CodeChallengeMethod,
    /// Optional path to custom CA certificate
    pub custom_ca_cert: Option<String>,
    /// Disable TLS certificate verification for outbound requests
    pub danger_accept_invalid_certs: bool,
    /// Connect and total timeouts for outbound requests
    pub http_timeouts: HttpTimeouts,
    /// Issuer identifier, set by [`with_issuer`](Self::with_issuer) after
    /// checking it against the discovery document.
    pub issuer: Option<String>,
    /// Maximum session age in seconds
    pub session_max_age: Option<i64>,
    /// Maximum token age in seconds
    pub token_max_age: Option<i64>,
    /// Base path for authentication routes
    pub base_path: Option<String>,
    /// Tracks whether `with_code_challenge_method` was called explicitly so
    /// that `with_issuer` knows not to overwrite it with the discovered value.
    code_challenge_method_explicit: bool,
    /// Tracks whether `with_client_auth_method` was called explicitly so that
    /// `with_issuer` knows not to overwrite it with the discovered value.
    client_auth_method_explicit: bool,
    /// Length of a key passed to `with_private_cookie_key` that was too short;
    /// reported by `build()`.
    private_cookie_key_too_short: Option<usize>,
    /// Tracks whether `with_scopes` was called explicitly so that `with_issuer`
    /// knows not to overwrite the scopes with the discovered values.
    scopes_explicit: bool,
}

impl std::fmt::Debug for OAuthConfigurationBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthConfigurationBuilder")
            .field("private_cookie_key", &self.private_cookie_key)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &crate::redact::redacted(&self.client_secret),
            )
            .field("client_auth_method", &self.client_auth_method)
            .field("audience", &self.audience)
            .field("extra_auth_params", &self.extra_auth_params)
            .field("redirect_uri", &self.redirect_uri)
            .field(
                "token_request_redirect_uri",
                &self.token_request_redirect_uri,
            )
            .field("authorization_endpoint", &self.authorization_endpoint)
            .field("token_endpoint", &self.token_endpoint)
            .field("end_session_endpoint", &self.end_session_endpoint)
            .field("post_logout_redirect_uri", &self.post_logout_redirect_uri)
            .field("logout_callback_uri", &self.logout_callback_uri)
            .field("scopes", &self.scopes)
            .field("code_challenge_method", &self.code_challenge_method)
            .field("custom_ca_cert", &self.custom_ca_cert)
            .field(
                "danger_accept_invalid_certs",
                &self.danger_accept_invalid_certs,
            )
            .field("http_timeouts", &self.http_timeouts)
            .field("issuer", &self.issuer)
            .field("session_max_age", &self.session_max_age)
            .field("token_max_age", &self.token_max_age)
            .field("base_path", &self.base_path)
            .finish_non_exhaustive()
    }
}

impl Default for OAuthConfigurationBuilder {
    fn default() -> Self {
        Self {
            private_cookie_key: None,
            client_id: None,
            client_secret: None,
            client_auth_method: ClientAuthMethod::default(),
            audience: None,
            extra_auth_params: Vec::new(),
            redirect_uri: None,
            token_request_redirect_uri: true,
            authorization_endpoint: None,
            token_endpoint: None,
            end_session_endpoint: None,
            post_logout_redirect_uri: None,
            logout_callback_uri: None,
            scopes: Scopes::default(),
            code_challenge_method: CodeChallengeMethod::default(),
            custom_ca_cert: None,
            danger_accept_invalid_certs: false,
            http_timeouts: HttpTimeouts::default(),
            issuer: None,
            session_max_age: None,
            token_max_age: None,
            base_path: None,
            code_challenge_method_explicit: false,
            client_auth_method_explicit: false,
            private_cookie_key_too_short: None,
            scopes_explicit: false,
        }
    }
}

impl OAuthConfigurationBuilder {
    // ── OIDC discovery ────────────────────────────────────────────────────────

    /// Populate endpoints from the provider's OIDC discovery document.
    ///
    /// Fetches `<issuer>/.well-known/openid-configuration` and fills in:
    ///
    /// | Discovery field                       | Builder field               | Condition                        |
    /// |---------------------------------------|-----------------------------|----------------------------------|
    /// | `authorization_endpoint`              | `authorization_endpoint`    | not already set                  |
    /// | `token_endpoint`                      | `token_endpoint`            | not already set                  |
    /// | `end_session_endpoint`                | `end_session_endpoint`      | not already set, present in doc  |
    /// | `scopes_supported`                    | `scopes`                    | `with_scopes` not called         |
    /// | `code_challenge_methods_supported`    | `code_challenge_method`     | `with_code_challenge_method` not called |
    /// | `token_endpoint_auth_methods_supported` | `client_auth_method`      | `with_client_auth_method` not called |
    ///
    /// Fields already set via a `with_*` setter are **never overwritten**.
    ///
    /// # Scope selection
    ///
    /// When `scopes_supported` is present in the discovery document and
    /// `with_scopes` has not been called, this method requests only those
    /// scopes from the default set `["openid", "email", "profile"]` that the
    /// provider declares it supports.  If `scopes_supported` is absent the
    /// defaults are left unchanged.
    ///
    /// # PKCE method selection
    ///
    /// When `code_challenge_methods_supported` is present and
    /// `with_code_challenge_method` has not been called, `S256` is selected if
    /// it appears in the list; otherwise `plain` is used.  If the field is
    /// absent the default (`S256`) is left unchanged.
    ///
    /// # Client authentication method selection
    ///
    /// When `token_endpoint_auth_methods_supported` is present and
    /// `with_client_auth_method` has not been called, `SecretPost` is selected
    /// if the list contains `client_secret_post` but not `client_secret_basic`
    /// (e.g. Apple). Otherwise the default (`SecretBasic`) is kept. An explicit
    /// `with_client_auth_method` always wins.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotValidUri`] if the issuer URL cannot be parsed, or
    /// [`Error::Request`] / [`Error::InvalidResponse`] if the HTTP request or
    /// JSON deserialization fails.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Endpoints are filled in automatically; only credentials are needed.
    /// let config = OAuthConfigurationBuilder::default()
    ///     .with_issuer("https://accounts.google.com").await?
    ///     .with_client_id("your-client-id")
    ///     .with_client_secret("your-client-secret")
    ///     .with_redirect_uri("http://localhost:8080/auth/callback")
    ///     .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    ///     .with_post_logout_redirect_uri("/")
    ///     .with_session_max_age(1800)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn with_issuer(self, issuer: &str) -> Result<Self, Error> {
        // Strip any trailing slash so we can append the well-known path
        // unconditionally; the issuer itself is kept verbatim.
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );

        let client = build_http_client(
            self.custom_ca_cert.as_deref(),
            self.danger_accept_invalid_certs,
            self.http_timeouts,
        )?;
        let response = client
            .get(&discovery_url)
            .send()
            .await
            .map_err(crate::http_client::request_error)?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(Error::InvalidResponse(format!(
                "OIDC discovery request to {discovery_url} returned HTTP {status}: {body}"
            )));
        }

        let doc: OidcDiscovery = response.json().await.map_err(|e| {
            Error::InvalidResponse(format!(
                "Failed to parse OIDC discovery document from {discovery_url}: {e}"
            ))
        })?;

        let issuer = Some(crate::discovery::verified_issuer(issuer, doc.issuer)?);

        // Only fill in fields that have not already been set explicitly.
        let authorization_endpoint = self
            .authorization_endpoint
            .or(Some(doc.authorization_endpoint));

        let token_endpoint = self.token_endpoint.or(Some(doc.token_endpoint));

        let end_session_endpoint = self.end_session_endpoint.or(doc.end_session_endpoint);

        // Resolve scopes: use the discovered intersection only when the caller
        // has not set explicit scopes.
        let scopes = if self.scopes_explicit {
            self.scopes
        } else if let Some(supported) = doc.scopes_supported {
            let defaults = ["openid", "email", "profile"];
            let filtered: Vec<String> = defaults
                .iter()
                .filter(|s| supported.iter().any(|sup| sup == *s))
                .map(|s| s.to_string())
                .collect();
            // Fall back to the full defaults if the intersection is empty
            // (e.g. the provider lists scopes under different names).
            if filtered.is_empty() {
                self.scopes
            } else {
                Scopes(filtered)
            }
        } else {
            self.scopes
        };

        // Resolve PKCE method: prefer S256 when supported, fall back to plain.
        let code_challenge_method = if self.code_challenge_method_explicit {
            self.code_challenge_method
        } else if let Some(methods) = doc.code_challenge_methods_supported {
            if methods.iter().any(|m| m.eq_ignore_ascii_case("S256")) {
                CodeChallengeMethod::S256
            } else {
                CodeChallengeMethod::Plain
            }
        } else {
            self.code_challenge_method
        };

        // Resolve the client authentication method: use `client_secret_post`
        // only when the provider does not accept `client_secret_basic`.
        let client_auth_method = if self.client_auth_method_explicit {
            self.client_auth_method
        } else if let Some(methods) = doc.token_endpoint_auth_methods_supported {
            let basic = methods.iter().any(|m| m == "client_secret_basic");
            let post = methods.iter().any(|m| m == "client_secret_post");
            if !basic && post {
                tracing::info!(
                    "provider does not advertise client_secret_basic; using client_secret_post"
                );
                ClientAuthMethod::SecretPost
            } else {
                self.client_auth_method
            }
        } else {
            self.client_auth_method
        };

        Ok(Self {
            issuer,
            authorization_endpoint,
            token_endpoint,
            end_session_endpoint,
            scopes,
            code_challenge_method,
            client_auth_method,
            ..self
        })
    }
}

impl OAuthConfigurationBuilder {
    /// Set the private cookie key for session encryption.
    ///
    /// The key must be at least [`MIN_PRIVATE_COOKIE_KEY_LEN`] (32) bytes of
    /// cryptographically random data. The 64-byte signing/encryption key pair
    /// is derived from it with HKDF-SHA256, so every input byte contributes to
    /// the encryption key regardless of the input length.
    ///
    /// A shorter key is rejected: [`build`](Self::build) returns
    /// [`Error::InvalidConfiguration`].
    ///
    /// # Arguments
    ///
    /// * `private_cookie_key` - Secret key for encrypting session cookies
    ///
    /// # Security
    ///
    /// Use a cryptographically strong random value (for example
    /// `openssl rand -base64 48`). Never hardcode this in production.
    /// Changing the key invalidates every existing session cookie.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_private_cookie_key("my-secret-key-at-least-32-bytes-long");
    /// ```
    pub fn with_private_cookie_key(self, private_cookie_key: &str) -> Self {
        let input_bytes = private_cookie_key.as_bytes();
        if input_bytes.len() < MIN_PRIVATE_COOKIE_KEY_LEN {
            return Self {
                private_cookie_key: None,
                private_cookie_key_too_short: Some(input_bytes.len()),
                ..self
            };
        }

        Self {
            private_cookie_key: Some(Key::derive_from(input_bytes)),
            private_cookie_key_too_short: None,
            ..self
        }
    }
    /// Set the OAuth2 client ID.
    ///
    /// # Arguments
    ///
    /// * `client_id` - The client identifier issued by the OAuth2 provider
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_client_id("my-client-id");
    /// ```
    pub fn with_client_id(self, client_id: &str) -> Self {
        Self {
            client_id: Some(client_id.to_string()),
            ..self
        }
    }

    /// Set the OAuth2 client secret.
    ///
    /// # Arguments
    ///
    /// * `client_secret` - The client secret issued by the OAuth2 provider
    ///
    /// # Security
    ///
    /// Never expose this value in client-side code or public repositories.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_client_secret("my-client-secret");
    /// ```
    pub fn with_client_secret(self, client_secret: &str) -> Self {
        Self {
            client_secret: Some(client_secret.to_string()),
            ..self
        }
    }

    /// Set how the client authenticates at the token endpoint (RFC 6749 §2.3.1).
    ///
    /// - [`ClientAuthMethod::SecretBasic`] (default): HTTP Basic, with the
    ///   client id and secret `application/x-www-form-urlencoded` before base64.
    /// - [`ClientAuthMethod::SecretPost`]: `client_id` and `client_secret` in
    ///   the request body. Use it for providers that only accept
    ///   `client_secret_post` (e.g. Apple, LinkedIn).
    ///
    /// When [`with_issuer`](Self::with_issuer) is used, the method is selected
    /// from the discovery document unless this setter was called; an explicit
    /// setting always wins.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    /// use axum_oidc_client::authentication::ClientAuthMethod;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_client_auth_method(ClientAuthMethod::SecretPost);
    /// ```
    pub fn with_client_auth_method(self, client_auth_method: ClientAuthMethod) -> Self {
        Self {
            client_auth_method,
            client_auth_method_explicit: true,
            ..self
        }
    }

    /// Set the OIDC issuer identifier the ID token's `iss` claim must equal.
    ///
    /// [`with_issuer`](Self::with_issuer) sets it from the discovery document;
    /// use this when configuring the endpoints manually.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_expected_issuer("https://idp.example.com");
    /// ```
    pub fn with_expected_issuer(self, issuer: &str) -> Self {
        Self {
            issuer: Some(issuer.to_string()),
            ..self
        }
    }

    /// Set the optional OAuth2/OIDC audience.
    ///
    /// When set, the value is sent as the `audience` query parameter on the
    /// authorization request.
    ///
    /// # Arguments
    ///
    /// * `audience` - The API/resource identifier requested from the provider
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_audience("https://api.example.com");
    /// ```
    pub fn with_audience(self, audience: &str) -> Self {
        Self {
            audience: Some(audience.to_string()),
            ..self
        }
    }

    /// Set the OAuth2 redirect URI.
    ///
    /// This must exactly match one of the redirect URIs configured in your
    /// OAuth2 provider's application settings.
    ///
    /// # Arguments
    ///
    /// * `redirect_uri` - The URI where users are redirected after authentication
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_redirect_uri("http://localhost:8080/auth/callback");
    /// ```
    pub fn with_redirect_uri(self, redirect_uri: &str) -> Self {
        Self {
            redirect_uri: Some(redirect_uri.to_string()),
            ..self
        }
    }

    /// Add query parameters to the authorization request.
    ///
    /// Use this for provider-specific options. For example, Google only issues
    /// a refresh token with `access_type=offline`, and only on first consent
    /// unless `prompt=consent` is also sent:
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_extra_auth_params(vec![("access_type", "offline"), ("prompt", "consent")]);
    /// ```
    ///
    /// Calls accumulate. Parameters the library sets itself (`response_type`,
    /// `client_id`, `redirect_uri`, `state`, `scope`, `code_challenge`,
    /// `code_challenge_method`, `audience`, `nonce`) are rejected by
    /// [`build`](Self::build) with [`Error::InvalidConfiguration`].
    pub fn with_extra_auth_params(mut self, params: Vec<(&str, &str)>) -> Self {
        self.extra_auth_params.extend(
            params
                .into_iter()
                .map(|(key, value)| (key.to_string(), value.to_string())),
        );
        self
    }

    /// Control whether `redirect_uri` is included in the token exchange request.
    ///
    /// Per [RFC 6749 §4.1.3](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3)
    /// `redirect_uri` is required in the token request only when it was present in
    /// the authorization request.  Set this to `false` when your provider rejects
    /// redundant `redirect_uri` parameters.
    ///
    /// Defaults to `true`.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_token_request_redirect_uri(false);
    /// ```
    pub fn with_token_request_redirect_uri(self, include: bool) -> Self {
        Self {
            token_request_redirect_uri: include,
            ..self
        }
    }

    /// Set the OAuth2 authorization endpoint URL.
    ///
    /// # Arguments
    ///
    /// * `authorization_endpoint` - The OAuth2 provider's authorization URL
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_authorization_endpoint("https://accounts.google.com/o/oauth2/auth");
    /// ```
    pub fn with_authorization_endpoint(self, authorization_endpoint: &str) -> Self {
        Self {
            authorization_endpoint: Some(authorization_endpoint.to_string()),
            ..self
        }
    }

    /// Set the OAuth2 token endpoint URL.
    ///
    /// # Arguments
    ///
    /// * `token_endpoint` - The OAuth2 provider's token exchange URL
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_token_endpoint("https://oauth2.googleapis.com/token");
    /// ```
    pub fn with_token_endpoint(self, token_endpoint: &str) -> Self {
        Self {
            token_endpoint: Some(token_endpoint.to_string()),
            ..self
        }
    }

    /// Set the OIDC end session endpoint URL (optional).
    ///
    /// Required if you want to use OIDC logout functionality.
    ///
    /// # Arguments
    ///
    /// * `end_session_endpoint` - The OIDC provider's logout endpoint URL
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_end_session_endpoint("https://accounts.google.com/o/oauth2/revoke");
    /// ```
    pub fn with_end_session_endpoint(self, end_session_endpoint: &str) -> Self {
        Self {
            end_session_endpoint: Some(end_session_endpoint.to_string()),
            ..self
        }
    }

    /// Set the post-logout redirect URI (required).
    ///
    /// Where to redirect users after they log out. [`build()`](Self::build) returns
    /// `Error::MissingPatameter("post_logout_redirect_uri")` when it is not set.
    ///
    /// # Arguments
    ///
    /// * `post_logout_redirect_uri` - The URI to redirect to after logout
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_post_logout_redirect_uri("http://localhost:8080");
    /// ```
    pub fn with_post_logout_redirect_uri(self, post_logout_redirect_uri: &str) -> Self {
        Self {
            post_logout_redirect_uri: Some(post_logout_redirect_uri.to_string()),
            ..self
        }
    }

    /// Set the absolute URI registered with the provider for the OIDC logout
    /// round-trip.
    ///
    /// When set, [`OidcLogoutHandler`](crate::authentication::logout::handle_oidc_logout::OidcLogoutHandler)
    /// sends this URI as `post_logout_redirect_uri` and carries the requested
    /// post-logout path in the `state` parameter. The provider redirects to
    /// this URI, and the library's `<base_path>/logout/callback` route forwards
    /// the browser to the path.
    ///
    /// The URI must be absolute (with a scheme and host) and registered with
    /// the provider. When unset, the provider receives
    /// [`post_logout_redirect_uri`](Self::with_post_logout_redirect_uri)
    /// directly and a custom `redirect` path is not honoured on the provider
    /// round-trip.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_logout_callback_uri("https://app.example.com/auth/logout/callback");
    /// ```
    pub fn with_logout_callback_uri(self, logout_callback_uri: &str) -> Self {
        Self {
            logout_callback_uri: Some(logout_callback_uri.to_string()),
            ..self
        }
    }

    /// Set the PKCE code challenge method.
    ///
    /// # Arguments
    ///
    /// * `code_challenge_method` - The method for PKCE challenge (S256 or Plain)
    ///
    /// # Default
    ///
    /// Defaults to `CodeChallengeMethod::S256`
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    /// use axum_oidc_client::authentication::CodeChallengeMethod;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_code_challenge_method(CodeChallengeMethod::S256);
    /// ```
    pub fn with_code_challenge_method(self, code_challenge_method: CodeChallengeMethod) -> Self {
        Self {
            code_challenge_method,
            code_challenge_method_explicit: true,
            ..self
        }
    }

    /// Set the OAuth2 scopes to request.
    ///
    /// # Arguments
    ///
    /// * `scopes` - List of scope identifiers
    ///
    /// # Default
    ///
    /// If not set, defaults to `["openid", "email", "profile"]`
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_scopes(vec!["openid", "email", "profile", "read:user"]);
    /// ```
    pub fn with_scopes(self, scopes: Vec<&str>) -> Self {
        Self {
            scopes: Scopes(scopes.into_iter().map(String::from).collect()),
            scopes_explicit: true,
            ..self
        }
    }

    /// Set a custom CA certificate path (optional).
    ///
    /// Use this when your OAuth2 provider uses a custom certificate authority
    /// that is not in the system's trust store.
    ///
    /// # Arguments
    ///
    /// * `ca_cert` - Path to the CA certificate file
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_custom_ca_cert("/path/to/ca-cert.pem");
    /// ```
    pub fn with_custom_ca_cert(self, ca_cert: &str) -> Self {
        Self {
            custom_ca_cert: Some(ca_cert.to_string()),
            ..self
        }
    }

    /// Disable TLS certificate verification for outbound requests.
    ///
    /// This applies to OIDC discovery, token exchange, and token refresh.
    /// It takes precedence over any custom CA certificate.
    ///
    /// # Warning
    ///
    /// This disables **all** certificate validation, including hostname and
    /// expiry checks. Any certificate for any site will be trusted. Use it only
    /// for local development against self-signed providers, never in
    /// production.
    ///
    /// # Arguments
    ///
    /// * `accept` - `true` to accept invalid certificates, `false` to keep
    ///   normal validation (the default).
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_danger_accept_invalid_certs(true);
    /// ```
    pub fn with_danger_accept_invalid_certs(self, accept: bool) -> Self {
        Self {
            danger_accept_invalid_certs: accept,
            ..self
        }
    }

    /// Set the connect and total timeouts of every outbound request
    /// (discovery, token exchange, token refresh).
    ///
    /// Defaults to [`HttpTimeouts::default`] (10 s connect, 30 s total). Both
    /// must be greater than zero: [`build`](Self::build) rejects a zero timeout
    /// (every request would fail). Call it before
    /// [`with_issuer`](Self::with_issuer) for discovery to use it.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use std::time::Duration;
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_http_timeouts(Duration::from_secs(5), Duration::from_secs(15));
    /// ```
    pub fn with_http_timeouts(
        self,
        connect: std::time::Duration,
        request: std::time::Duration,
    ) -> Self {
        Self {
            http_timeouts: HttpTimeouts { connect, request },
            ..self
        }
    }

    /// Set the maximum session age in seconds.
    ///
    /// Sessions older than this will be considered expired and require
    /// re-authentication.
    ///
    /// # Arguments
    ///
    /// * `seconds` - Maximum session duration in seconds
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_session_max_age(1800); // 1800 seconds (30 minutes)
    /// ```
    ///
    /// Must be between 1 and [`MAX_SESSION_MAX_AGE_SECONDS`] (one year);
    /// otherwise [`build`](Self::build) returns [`Error::InvalidConfiguration`].
    pub fn with_session_max_age(self, seconds: i64) -> Self {
        Self {
            session_max_age: Some(seconds),
            ..self
        }
    }

    /// Set the maximum token age in seconds.
    ///
    /// Tokens older than this will be considered expired even if the
    /// provider's expiration time is longer.
    ///
    /// # Arguments
    ///
    /// * `seconds` - Maximum token age in seconds
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_token_max_age(300); // 5 minutes
    /// ```
    pub fn with_token_max_age(self, seconds: i64) -> Self {
        Self {
            token_max_age: Some(seconds),
            ..self
        }
    }

    /// Set a custom base path for authentication routes.
    ///
    /// By default, authentication routes are mounted at `/auth`:
    /// - `/auth` - Start OAuth flow
    /// - `/auth/callback` - OAuth callback
    /// - `/auth/logout` - Logout (POST only)
    ///
    /// # Arguments
    ///
    /// * `base_path` - The base path (e.g., "/api/auth", "/oauth")
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let builder = OAuthConfigurationBuilder::default()
    ///     .with_base_path("/api/auth");
    /// ```
    ///
    /// **Important:** Update your redirect_uri to match:
    /// ```rust
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// let config = OAuthConfigurationBuilder::default()
    ///     .with_base_path("/api/auth")
    ///     .with_redirect_uri("http://localhost:8080/api/auth/callback")
    ///     .with_post_logout_redirect_uri("http://localhost:8080")
    ///     // ... other config
    ///     # .with_client_id("test")
    ///     # .with_client_secret("test")
    ///     # .with_authorization_endpoint("http://test")
    ///     # .with_token_endpoint("http://test")
    ///     # .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    ///     # .with_session_max_age(1800)
    ///     .build();
    /// # assert!(config.is_ok(), "{:?}", config.err());
    /// ```
    ///
    /// The path must start with `/` and cannot be `/` itself (the login route
    /// would never match); otherwise [`build`](Self::build) returns
    /// [`Error::InvalidConfiguration`].
    ///
    /// # Nested routers and reverse proxies
    ///
    /// `base_path` is the path the middleware **sees**. When the router is
    /// mounted with `Router::nest("/app", …)`, or a reverse proxy strips a
    /// path prefix, the browser uses a longer public path. Keep `base_path` as
    /// seen by the middleware (`/auth`) and set `redirect_uri` to the public
    /// URL (`https://example.com/app/auth/callback`): the login-state cookie is
    /// scoped to the path of `redirect_uri`, so it reaches the callback.
    /// [`build`](Self::build) logs a warning when the `redirect_uri` path does
    /// not end with `{base_path}/callback`.
    pub fn with_base_path(self, base_path: impl Into<String>) -> Self {
        let path = base_path.into();
        // Remove trailing slash if present
        let normalized = path.trim_end_matches('/').to_string();
        Self {
            base_path: Some(normalized),
            ..self
        }
    }

    /// Build the OAuth configuration.
    ///
    /// Validates that all required fields are set and constructs an
    /// [`OAuthConfiguration`] instance.
    ///
    /// # Required Fields
    ///
    /// The following fields must be set:
    /// - `private_cookie_key`
    /// - `client_id`
    /// - `client_secret`
    /// - `redirect_uri`
    /// - `authorization_endpoint`
    /// - `token_endpoint`
    /// - `session_max_age`
    /// - `post_logout_redirect_uri`
    ///
    /// # Returns
    ///
    /// * `Ok(OAuthConfiguration)` - A valid configuration
    /// * `Err(Error::MissingPatameter)` - If any required field is missing
    /// * `Err(Error::InvalidConfiguration)` - If a value is out of range or
    ///   invalid: `session_max_age`, `token_max_age`, `base_path`,
    ///   `logout_callback_uri`, a private cookie key shorter than 32 bytes, a
    ///   reserved extra authorization parameter, or a zero HTTP timeout
    ///
    /// # Examples
    ///
    /// ```rust
    /// use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = OAuthConfigurationBuilder::default()
    ///     .with_client_id("client-id")
    ///     .with_client_secret("client-secret")
    ///     .with_redirect_uri("http://localhost:8080/auth/callback")
    ///     .with_post_logout_redirect_uri("http://localhost:8080")
    ///     .with_authorization_endpoint("https://provider.com/oauth/authorize")
    ///     .with_token_endpoint("https://provider.com/oauth/token")
    ///     .with_private_cookie_key("secret-key-at-least-32-bytes-long")
    ///     .with_session_max_age(1800)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// # example().unwrap();
    /// ```
    pub fn build(self) -> Result<OAuthConfiguration, Error> {
        if let Some((key, _)) = self
            .extra_auth_params
            .iter()
            .find(|(key, _)| RESERVED_AUTH_PARAMS.contains(&key.as_str()))
        {
            return Err(Error::InvalidConfiguration(format!(
                "extra authorization parameter '{key}' is set by the library and cannot be overridden"
            )));
        }

        let HttpTimeouts { connect, request } = self.http_timeouts;
        if connect.is_zero() || request.is_zero() {
            return Err(Error::InvalidConfiguration(format!(
                "HTTP timeouts must be greater than zero, got connect {connect:?} and request {request:?}"
            )));
        }

        if let Some(seconds) = self.session_max_age {
            if !(1..=MAX_SESSION_MAX_AGE_SECONDS).contains(&seconds) {
                return Err(Error::InvalidConfiguration(format!(
                    "session_max_age must be between 1 and {MAX_SESSION_MAX_AGE_SECONDS} seconds, got {seconds}"
                )));
            }
        }
        if let Some(seconds) = self.token_max_age {
            if !(1..=MAX_TOKEN_LIFETIME_SECONDS).contains(&seconds) {
                return Err(Error::InvalidConfiguration(format!(
                    "token_max_age must be between 1 and {MAX_TOKEN_LIFETIME_SECONDS} seconds, got {seconds}"
                )));
            }
        }
        if let Some(base_path) = &self.base_path {
            if !base_path.starts_with('/') || base_path.len() < 2 {
                return Err(Error::InvalidConfiguration(format!(
                    "base_path must start with '/' and not be the root path, got '{base_path}'"
                )));
            }
        }

        if let Some(uri) = &self.logout_callback_uri {
            match reqwest::Url::parse(uri) {
                Ok(url) if url.has_host() => {}
                _ => {
                    return Err(Error::InvalidConfiguration(format!(
                        "logout_callback_uri must be an absolute URL with a host, got '{uri}'"
                    )));
                }
            }
        }

        if let Some(len) = self.private_cookie_key_too_short {
            return Err(Error::InvalidConfiguration(format!(
                "private_cookie_key is {len} bytes; at least {MIN_PRIVATE_COOKIE_KEY_LEN} bytes are required"
            )));
        }

        let layer = OAuthConfiguration {
            private_cookie_key: self
                .private_cookie_key
                .ok_or(Error::MissingPatameter("private_cookie_key".to_string()))?,
            client_id: self
                .client_id
                .ok_or(Error::MissingPatameter("client_id".to_string()))?,
            client_secret: self
                .client_secret
                .ok_or(Error::MissingPatameter("client_secret".to_string()))?,
            client_auth_method: self.client_auth_method,
            audience: self.audience,
            issuer: self.issuer,
            extra_auth_params: self.extra_auth_params,
            redirect_uri: self
                .redirect_uri
                .ok_or(Error::MissingPatameter("redirect_uri".to_string()))?,
            session_max_age: self
                .session_max_age
                .ok_or(Error::MissingPatameter("session_max_age".to_string()))?,
            token_max_age: self.token_max_age,
            authorization_endpoint: self.authorization_endpoint.ok_or(Error::MissingPatameter(
                "authorization_endpoint".to_string(),
            ))?,
            token_endpoint: self
                .token_endpoint
                .ok_or(Error::MissingPatameter("token_endpoint".to_string()))?,
            end_session_endpoint: self.end_session_endpoint,
            post_logout_redirect_uri: self.post_logout_redirect_uri.ok_or(
                Error::MissingPatameter("post_logout_redirect_uri".to_string()),
            )?,
            logout_callback_uri: self.logout_callback_uri,
            scopes: self.scopes.0.join(" "),
            code_challenge_method: self.code_challenge_method,
            custom_ca_cert: self.custom_ca_cert,
            danger_accept_invalid_certs: self.danger_accept_invalid_certs,
            http_timeouts: self.http_timeouts,
            base_path: self.base_path.unwrap_or_else(|| "/auth".to_string()),
            token_request_redirect_uri: self.token_request_redirect_uri,
        };

        // The provider sends the browser to `redirect_uri`, but the
        // middleware serves the callback at `{base_path}/callback`. A
        // mismatch usually means the callback route is never reached. Only
        // warn: a proxy rewrite that is not a plain prefix strip can make an
        // unusual pairing work.
        if let Ok(url) = reqwest::Url::parse(&layer.redirect_uri) {
            if !callback_path_matches(url.path(), &layer.base_path) {
                tracing::warn!(
                    redirect_uri = %layer.redirect_uri,
                    base_path = %layer.base_path,
                    "redirect_uri path does not end with {}/callback; the callback route may never be reached",
                    layer.base_path
                );
            }
        }

        Ok(layer)
    }
}

/// Whether a callback served at `{base_path}/callback` can be the target of a
/// `redirect_uri` whose path is `redirect_path`: the paths are equal, or the
/// public path adds a prefix (router nested under a path, or a proxy that
/// strips one).
fn callback_path_matches(redirect_path: &str, base_path: &str) -> bool {
    // `callback` starts with '/', so `ends_with` only matches on a segment
    // boundary (`/xauth/callback` does not match `/auth/callback`).
    let callback = format!("{base_path}/callback");
    redirect_path.ends_with(&callback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_of_the_builder_redacts_the_client_secret() {
        let builder = OAuthConfigurationBuilder::default()
            .with_client_id("visible-client-id")
            .with_client_secret("SECRET-CLIENT-SECRET")
            .with_private_cookie_key("SECRET-cookie-key-at-least-32-bytes-long");
        for output in [format!("{builder:?}"), format!("{builder:#?}")] {
            assert!(!output.contains("SECRET"), "{output}");
            assert!(output.contains("visible-client-id"), "{output}");
        }
    }

    /// Build a minimal discovery JSON document for use in tests.
    fn discovery_json(
        auth: &str,
        token: &str,
        end_session: Option<&str>,
        scopes: Option<&[&str]>,
        pkce_methods: Option<&[&str]>,
    ) -> String {
        let end_session_field = match end_session {
            Some(url) => format!(r#","end_session_endpoint":"{}""#, url),
            None => String::new(),
        };
        let scopes_field = match scopes {
            Some(s) => {
                let list = s
                    .iter()
                    .map(|v| format!(r#""{}""#, v))
                    .collect::<Vec<_>>()
                    .join(",");
                format!(r#","scopes_supported":[{}]"#, list)
            }
            None => String::new(),
        };
        let pkce_field = match pkce_methods {
            Some(m) => {
                let list = m
                    .iter()
                    .map(|v| format!(r#""{}""#, v))
                    .collect::<Vec<_>>()
                    .join(",");
                format!(r#","code_challenge_methods_supported":[{}]"#, list)
            }
            None => String::new(),
        };
        format!(
            r#"{{"authorization_endpoint":"{auth}","token_endpoint":"{token}"{end_session_field}{scopes_field}{pkce_field}}}"#,
        )
    }

    /// Discovery document advertising `token_endpoint_auth_methods_supported`.
    fn discovery_json_with_auth_methods(base: &str, methods: &[&str]) -> String {
        let list = methods
            .iter()
            .map(|v| format!(r#""{v}""#))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"authorization_endpoint":"{base}/auth","token_endpoint":"{base}/token","token_endpoint_auth_methods_supported":[{list}]}}"#,
        )
    }

    #[tokio::test]
    async fn test_with_issuer_rejects_a_document_for_another_issuer() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"issuer":"https://evil.example.com","authorization_endpoint":"{base}/a","token_endpoint":"{base}/t"}}"#
            ))
            .create_async()
            .await;

        let result = OAuthConfigurationBuilder::default()
            .with_issuer(&base)
            .await;
        assert!(matches!(result, Err(Error::InvalidResponse(_))));
    }

    #[tokio::test]
    async fn test_with_issuer_stores_the_verified_issuer() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"issuer":"{base}/","authorization_endpoint":"{base}/a","token_endpoint":"{base}/t"}}"#
            ))
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_issuer(&base)
            .await
            .expect("trailing slash difference is tolerated");
        assert_eq!(builder.issuer, Some(format!("{base}/")));
    }

    #[tokio::test]
    async fn test_with_issuer_fills_endpoints() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let body = discovery_json(
            &format!("{base}/oauth2/auth"),
            &format!("{base}/oauth2/token"),
            Some(&format!("{base}/oauth2/logout")),
            None,
            None,
        );
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        assert_eq!(
            builder.authorization_endpoint.as_deref(),
            Some(format!("{base}/oauth2/auth").as_str())
        );
        assert_eq!(
            builder.token_endpoint.as_deref(),
            Some(format!("{base}/oauth2/token").as_str())
        );
        assert_eq!(
            builder.end_session_endpoint.as_deref(),
            Some(format!("{base}/oauth2/logout").as_str())
        );
    }

    #[tokio::test]
    async fn test_with_issuer_does_not_overwrite_explicit_endpoints() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let body = discovery_json(
            &format!("{base}/discovered/auth"),
            &format!("{base}/discovered/token"),
            None,
            None,
            None,
        );
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_authorization_endpoint("https://manual.example.com/auth")
            .with_token_endpoint("https://manual.example.com/token")
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        // Manual values must survive discovery.
        assert_eq!(
            builder.authorization_endpoint.as_deref(),
            Some("https://manual.example.com/auth")
        );
        assert_eq!(
            builder.token_endpoint.as_deref(),
            Some("https://manual.example.com/token")
        );
    }

    #[tokio::test]
    async fn test_with_issuer_scopes_intersection() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        // Provider supports openid and email but NOT profile.
        let body = discovery_json(
            &format!("{base}/auth"),
            &format!("{base}/token"),
            None,
            Some(&["openid", "email"]),
            None,
        );
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        assert_eq!(builder.scopes.to_string(), "openid email");
    }

    #[tokio::test]
    async fn test_with_issuer_scopes_explicit_not_overwritten() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let body = discovery_json(
            &format!("{base}/auth"),
            &format!("{base}/token"),
            None,
            Some(&["openid"]),
            None,
        );
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_scopes(vec!["openid", "email", "profile", "custom"])
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        // Explicit scopes must be preserved unchanged.
        assert_eq!(builder.scopes.to_string(), "openid email profile custom");
    }

    #[tokio::test]
    async fn test_with_issuer_pkce_s256_preferred() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let body = discovery_json(
            &format!("{base}/auth"),
            &format!("{base}/token"),
            None,
            None,
            Some(&["plain", "S256"]),
        );
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        assert_eq!(builder.code_challenge_method, CodeChallengeMethod::S256);
    }

    #[tokio::test]
    async fn test_with_issuer_pkce_plain_fallback() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let body = discovery_json(
            &format!("{base}/auth"),
            &format!("{base}/token"),
            None,
            None,
            Some(&["plain"]),
        );
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        assert_eq!(builder.code_challenge_method, CodeChallengeMethod::Plain);
    }

    #[tokio::test]
    async fn test_with_issuer_pkce_explicit_not_overwritten() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        // Discovery says only plain is supported.
        let body = discovery_json(
            &format!("{base}/auth"),
            &format!("{base}/token"),
            None,
            None,
            Some(&["plain"]),
        );
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create_async()
            .await;

        // But the caller explicitly requested S256.
        let builder = OAuthConfigurationBuilder::default()
            .with_code_challenge_method(CodeChallengeMethod::S256)
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        assert_eq!(builder.code_challenge_method, CodeChallengeMethod::S256);
    }

    #[tokio::test]
    async fn test_with_issuer_selects_client_secret_post_when_basic_is_absent() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(discovery_json_with_auth_methods(
                &base,
                &["client_secret_post"],
            ))
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        assert_eq!(builder.client_auth_method, ClientAuthMethod::SecretPost);
    }

    #[tokio::test]
    async fn test_with_issuer_keeps_basic_when_both_methods_are_listed() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(discovery_json_with_auth_methods(
                &base,
                &["client_secret_basic", "client_secret_post"],
            ))
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        assert_eq!(builder.client_auth_method, ClientAuthMethod::SecretBasic);
    }

    #[tokio::test]
    async fn test_with_issuer_keeps_basic_when_methods_are_absent() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let body = discovery_json(
            &format!("{base}/auth"),
            &format!("{base}/token"),
            None,
            None,
            None,
        );
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        assert_eq!(builder.client_auth_method, ClientAuthMethod::SecretBasic);
    }

    #[tokio::test]
    async fn test_with_issuer_does_not_override_an_explicit_basic_method() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(discovery_json_with_auth_methods(
                &base,
                &["client_secret_post"],
            ))
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_client_auth_method(ClientAuthMethod::SecretBasic)
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        assert_eq!(builder.client_auth_method, ClientAuthMethod::SecretBasic);
    }

    #[tokio::test]
    async fn test_with_issuer_does_not_override_an_explicit_post_method() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(discovery_json_with_auth_methods(
                &base,
                &["client_secret_basic"],
            ))
            .create_async()
            .await;

        let builder = OAuthConfigurationBuilder::default()
            .with_client_auth_method(ClientAuthMethod::SecretPost)
            .with_issuer(&base)
            .await
            .expect("with_issuer should succeed");

        assert_eq!(builder.client_auth_method, ClientAuthMethod::SecretPost);
    }

    #[test]
    fn build_propagates_client_auth_method() {
        let config = minimal_builder()
            .with_client_auth_method(ClientAuthMethod::SecretPost)
            .build()
            .expect("minimal builder should build");
        assert_eq!(config.client_auth_method, ClientAuthMethod::SecretPost);
    }

    #[tokio::test]
    async fn test_with_issuer_trailing_slash_normalised() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let body = discovery_json(
            &format!("{base}/auth"),
            &format!("{base}/token"),
            None,
            None,
            None,
        );
        // The mock is registered without trailing slash — if normalisation
        // works correctly the request will hit this exact path.
        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create_async()
            .await;

        // Pass issuer WITH a trailing slash.
        let result = OAuthConfigurationBuilder::default()
            .with_issuer(&format!("{base}/"))
            .await;

        assert!(result.is_ok(), "trailing slash should be normalised");
    }

    #[tokio::test]
    async fn test_with_issuer_http_error_propagated() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(404)
            .with_body("not found")
            .create_async()
            .await;

        let result = OAuthConfigurationBuilder::default()
            .with_issuer(&base)
            .await;

        assert!(
            matches!(result, Err(Error::InvalidResponse(_))),
            "HTTP 404 should surface as InvalidResponse"
        );
    }

    const TEST_KEY: &str = "test_key_at_least_32_bytes_long_0123";

    #[test]
    fn test_with_private_cookie_key() {
        let input = "test_key_SLKASDFSDJKLHSDJKLFHSDL_FGSFDGSDFGSDFGSDFGSDF";
        let auth_builder = OAuthConfigurationBuilder::default().with_private_cookie_key(input);

        assert_eq!(
            auth_builder.private_cookie_key,
            Some(Key::derive_from(input.as_bytes()))
        );
    }

    #[test]
    fn private_cookie_key_of_32_bytes_has_a_non_zero_encryption_key() {
        let key = OAuthConfigurationBuilder::default()
            .with_private_cookie_key(&"a".repeat(32))
            .private_cookie_key
            .expect("32-byte key accepted");
        assert_ne!(key.encryption(), &[0u8; 32]);

        let other = OAuthConfigurationBuilder::default()
            .with_private_cookie_key(&"b".repeat(32))
            .private_cookie_key
            .expect("32-byte key accepted");
        assert_ne!(key.encryption(), other.encryption());
    }

    #[test]
    fn short_private_cookie_keys_are_rejected_by_build() {
        for short in ["", "test_key", &"x".repeat(MIN_PRIVATE_COOKIE_KEY_LEN - 1)] {
            let result = minimal_builder().with_private_cookie_key(short).build();
            assert!(
                matches!(result, Err(Error::InvalidConfiguration(_))),
                "key of {} bytes must be rejected",
                short.len()
            );
        }
    }

    #[test]
    fn a_valid_key_after_a_short_one_is_accepted() {
        let result = minimal_builder()
            .with_private_cookie_key("short")
            .with_private_cookie_key(TEST_KEY)
            .build();
        assert!(result.is_ok());
    }

    #[test]
    fn cookies_from_one_short_passphrase_cannot_be_read_with_another() {
        use axum::response::IntoResponse;
        use axum_extra::extract::cookie::{Cookie, PrivateCookieJar};

        // Before HKDF derivation both 32-byte keys produced the same
        // (all-zero) encryption key, so this decryption succeeded.
        let key_a = Key::derive_from(&[b'a'; 32]);
        let key_b = Key::derive_from(&[b'b'; 32]);
        let jar = PrivateCookieJar::new(key_a).add(Cookie::new("AUTH_SESSION", "id"));
        let mut headers = axum::http::HeaderMap::new();
        let set_cookie = jar.into_response();
        let pair = set_cookie
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .expect("set-cookie")
            .to_string();
        headers.insert(axum::http::header::COOKIE, pair.parse().unwrap());
        let other = PrivateCookieJar::from_headers(&headers, key_b);
        assert!(other.get("AUTH_SESSION").is_none());
    }

    fn minimal_builder() -> OAuthConfigurationBuilder {
        OAuthConfigurationBuilder::default()
            .with_private_cookie_key(TEST_KEY)
            .with_client_id("test_id")
            .with_client_secret("test_secret")
            .with_redirect_uri("http://localhost/callback")
            .with_authorization_endpoint("http://localhost/auth")
            .with_token_endpoint("http://localhost/token")
            .with_post_logout_redirect_uri("/")
            .with_session_max_age(1800)
    }

    #[test]
    fn callback_path_matches_the_same_or_a_prefixed_path() {
        assert!(callback_path_matches("/auth/callback", "/auth"));
        assert!(callback_path_matches("/app/auth/callback", "/auth"));
        assert!(callback_path_matches("/api/auth/callback", "/api/auth"));
    }

    #[test]
    fn callback_path_does_not_match_an_unrelated_path() {
        assert!(!callback_path_matches("/callback", "/auth"));
        assert!(!callback_path_matches("/xauth/callback", "/auth"));
        assert!(!callback_path_matches("/auth/callback/extra", "/auth"));
        assert!(!callback_path_matches("/oauth/callback", "/api/auth"));
    }

    #[test]
    fn build_succeeds_when_redirect_uri_does_not_match_base_path() {
        // `minimal_builder` uses `/callback` with the default `/auth`:
        // a warning, not an error.
        let result = minimal_builder().build();

        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[test]
    fn test_extra_auth_params_accumulate_and_propagate() {
        let config = minimal_builder()
            .with_extra_auth_params(vec![("access_type", "offline")])
            .with_extra_auth_params(vec![("prompt", "consent")])
            .build()
            .expect("build should succeed");

        assert_eq!(
            config.extra_auth_params,
            vec![
                ("access_type".to_string(), "offline".to_string()),
                ("prompt".to_string(), "consent".to_string()),
            ]
        );
    }

    #[test]
    fn test_extra_auth_params_cannot_override_library_params() {
        for reserved in RESERVED_AUTH_PARAMS {
            let result = minimal_builder()
                .with_extra_auth_params(vec![(reserved, "x")])
                .build();
            match result {
                Err(Error::InvalidConfiguration(msg)) => assert!(msg.contains(reserved), "{msg}"),
                Err(other) => panic!("{reserved}: expected InvalidConfiguration, got {other:?}"),
                Ok(_) => panic!("{reserved}: reserved parameter must be rejected"),
            }
        }
    }

    #[test]
    fn zero_http_timeouts_are_rejected_by_build() {
        let zero = std::time::Duration::ZERO;
        let some = std::time::Duration::from_secs(5);
        for (connect, request) in [(zero, some), (some, zero), (zero, zero)] {
            let result = minimal_builder()
                .with_http_timeouts(connect, request)
                .build();
            match result {
                Err(Error::InvalidConfiguration(msg)) => assert!(msg.contains("timeout"), "{msg}"),
                Err(other) => panic!("expected InvalidConfiguration, got {other:?}"),
                Ok(_) => panic!("zero timeout ({connect:?}, {request:?}) must be rejected"),
            }
        }
        assert!(
            minimal_builder()
                .with_http_timeouts(some, some)
                .build()
                .is_ok()
        );
    }

    #[test]
    fn out_of_range_settings_are_rejected_by_build() {
        let cases = [
            minimal_builder().with_session_max_age(0),
            minimal_builder().with_session_max_age(-5),
            minimal_builder().with_session_max_age(i64::MAX),
            minimal_builder().with_token_max_age(0),
            minimal_builder().with_token_max_age(i64::MAX),
            minimal_builder().with_base_path("/"),
            minimal_builder().with_base_path("auth"),
            minimal_builder().with_base_path(""),
        ];
        for builder in cases {
            let described = format!(
                "session_max_age={:?} token_max_age={:?} base_path={:?}",
                builder.session_max_age, builder.token_max_age, builder.base_path
            );
            assert!(
                matches!(builder.build(), Err(Error::InvalidConfiguration(_))),
                "{described}"
            );
        }
        assert!(
            minimal_builder()
                .with_base_path("/api/auth/")
                .build()
                .is_ok()
        );
    }

    #[test]
    fn test_http_timeouts_default_and_propagate() {
        use std::time::Duration;

        let config = minimal_builder().build().unwrap();
        assert_eq!(config.http_timeouts, HttpTimeouts::default());

        let config = minimal_builder()
            .with_http_timeouts(Duration::from_secs(2), Duration::from_secs(7))
            .build()
            .unwrap();
        assert_eq!(
            config.http_timeouts,
            HttpTimeouts {
                connect: Duration::from_secs(2),
                request: Duration::from_secs(7),
            }
        );
    }

    #[test]
    fn test_with_danger_accept_invalid_certs() {
        let auth_builder =
            OAuthConfigurationBuilder::default().with_danger_accept_invalid_certs(true);
        assert!(auth_builder.danger_accept_invalid_certs);
    }

    #[test]
    fn test_build_propagates_danger_accept_invalid_certs() {
        let config = OAuthConfigurationBuilder::default()
            .with_private_cookie_key(TEST_KEY)
            .with_client_id("test_id")
            .with_client_secret("test_secret")
            .with_redirect_uri("http://localhost/callback")
            .with_authorization_endpoint("http://localhost/auth")
            .with_token_endpoint("http://localhost/token")
            .with_post_logout_redirect_uri("/")
            .with_session_max_age(1800)
            .with_danger_accept_invalid_certs(true)
            .build()
            .expect("build should succeed");

        assert!(config.danger_accept_invalid_certs);
    }

    #[test]
    fn test_with_client_id() {
        let auth_builder = OAuthConfigurationBuilder::default().with_client_id("test_id");
        assert_eq!(auth_builder.client_id.as_deref(), Some("test_id"));
    }

    #[test]
    fn test_with_client_secret() {
        let auth_builder = OAuthConfigurationBuilder::default().with_client_secret("test_secret");
        assert_eq!(auth_builder.client_secret.as_deref(), Some("test_secret"));
    }

    #[test]
    fn test_with_redirect_uri() {
        let auth_builder = OAuthConfigurationBuilder::default().with_redirect_uri("test_redirect");
        assert_eq!(auth_builder.redirect_uri.as_deref(), Some("test_redirect"));
    }

    #[test]
    fn test_with_authorization_endpoint() {
        let auth_builder =
            OAuthConfigurationBuilder::default().with_authorization_endpoint("test_auth_endpoint");
        assert_eq!(
            auth_builder.authorization_endpoint.as_deref(),
            Some("test_auth_endpoint")
        );
    }

    #[test]
    fn test_with_token_endpoint() {
        let auth_builder =
            OAuthConfigurationBuilder::default().with_token_endpoint("test_token_endpoint");
        assert_eq!(
            auth_builder.token_endpoint.as_deref(),
            Some("test_token_endpoint")
        );
    }

    #[test]
    fn test_with_end_session_endpoint() {
        let auth_builder = OAuthConfigurationBuilder::default()
            .with_end_session_endpoint("test_end_session_endpoint");
        assert_eq!(
            auth_builder.end_session_endpoint.as_deref(),
            Some("test_end_session_endpoint")
        );
    }

    #[test]
    fn test_with_post_logout_redirect_uri() {
        let auth_builder =
            OAuthConfigurationBuilder::default().with_post_logout_redirect_uri("test_logout_uri");
        assert_eq!(
            auth_builder.post_logout_redirect_uri.as_deref(),
            Some("test_logout_uri")
        );
    }

    #[test]
    fn test_with_scopes() {
        let auth_builder = OAuthConfigurationBuilder::default().with_scopes(vec!["a", "b", "c"]);
        assert_eq!(format!("{scopes}", scopes = auth_builder.scopes), "a b c");
    }

    #[test]
    fn code_with_auth_challenge_method() {
        let auth_builder = OAuthConfigurationBuilder::default()
            .with_code_challenge_method(CodeChallengeMethod::Plain);
        assert_eq!(
            auth_builder.code_challenge_method,
            CodeChallengeMethod::Plain
        );
    }

    #[test]
    fn test_builder_chain() {
        let auth_builder = OAuthConfigurationBuilder::default()
            .with_private_cookie_key(TEST_KEY)
            .with_client_id("test_id")
            .with_client_secret("test_secret")
            .with_redirect_uri("test_redirect")
            .with_authorization_endpoint("test_auth_endpoint")
            .with_token_endpoint("test_token_endpoint")
            .with_scopes(vec!["openid", "email", "test"])
            .with_code_challenge_method(CodeChallengeMethod::S256);

        assert_eq!(
            auth_builder.private_cookie_key,
            Some(Key::derive_from(TEST_KEY.as_bytes()))
        );
        assert_eq!(auth_builder.client_id.as_deref(), Some("test_id"));
        assert_eq!(auth_builder.client_secret.as_deref(), Some("test_secret"));
        assert_eq!(auth_builder.redirect_uri.as_deref(), Some("test_redirect"));
        assert_eq!(
            auth_builder.authorization_endpoint.as_deref(),
            Some("test_auth_endpoint")
        );
        assert_eq!(
            auth_builder.token_endpoint.as_deref(),
            Some("test_token_endpoint")
        );
        assert_eq!(
            format!("{scopes}", scopes = auth_builder.scopes),
            "openid email test"
        );
        assert_eq!(
            auth_builder.code_challenge_method,
            CodeChallengeMethod::S256
        );
    }

    #[test]
    fn test_with_base_path() {
        let auth_builder = OAuthConfigurationBuilder::default().with_base_path("/api/auth");
        assert_eq!(auth_builder.base_path.as_deref(), Some("/api/auth"));
    }

    #[test]
    fn test_base_path_removes_trailing_slash() {
        let auth_builder = OAuthConfigurationBuilder::default().with_base_path("/api/auth/");
        assert_eq!(auth_builder.base_path.as_deref(), Some("/api/auth"));
    }

    #[test]
    fn test_base_path_default() {
        let config = OAuthConfigurationBuilder::default()
            .with_client_id("test")
            .with_client_secret("test")
            .with_redirect_uri("http://localhost/callback")
            .with_authorization_endpoint("http://localhost/auth")
            .with_token_endpoint("http://localhost/token")
            .with_private_cookie_key(TEST_KEY)
            .with_session_max_age(1800)
            .with_post_logout_redirect_uri("/")
            .build()
            .unwrap();

        assert_eq!(config.base_path, "/auth");
    }

    #[test]
    fn test_base_path_custom() {
        let config = OAuthConfigurationBuilder::default()
            .with_client_id("test")
            .with_client_secret("test")
            .with_redirect_uri("http://localhost/callback")
            .with_authorization_endpoint("http://localhost/auth")
            .with_token_endpoint("http://localhost/token")
            .with_private_cookie_key(TEST_KEY)
            .with_session_max_age(1800)
            .with_post_logout_redirect_uri("/")
            .with_base_path("/api/auth")
            .build()
            .unwrap();

        assert_eq!(config.base_path, "/api/auth");
    }

    #[test]
    fn test_logout_callback_uri_accepts_absolute_url() {
        let config = minimal_builder()
            .with_logout_callback_uri("https://app.example.com/auth/logout/callback")
            .build()
            .expect("build should succeed");

        assert_eq!(
            config.logout_callback_uri.as_deref(),
            Some("https://app.example.com/auth/logout/callback")
        );
    }

    #[test]
    fn test_logout_callback_uri_rejects_relative_url() {
        let result = minimal_builder()
            .with_logout_callback_uri("/auth/logout/callback")
            .build();

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }

    #[test]
    fn test_logout_callback_uri_rejects_hostless_url() {
        let result = minimal_builder()
            .with_logout_callback_uri("file:///tmp/logout")
            .build();

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }
}
