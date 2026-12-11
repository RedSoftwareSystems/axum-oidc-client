//! # axum-oidc-client
//!
//! A comprehensive OAuth2/OIDC authentication library for Axum web applications with PKCE support.
//!
//! ## Features
//!
//! - **OAuth2/OIDC Authentication**: Full support for OAuth2 and OpenID Connect protocols
//! - **PKCE Support**: Implements Proof Key for Code Exchange (RFC 7636) for enhanced security
//! - **Automatic Token Refresh**: Seamlessly refreshes expired ID tokens and access tokens using OAuth2 refresh token flow
//! - **Flexible Caching**: Pluggable cache backends with built-in Redis support
//! - **Session Management**: Secure session handling with encrypted cookies
//! - **Logout Handlers**: Support for both standard and OIDC logout flows
//! - **Type-safe Extractors**: Convenient extractors for authenticated users and sessions
//! - **Custom CA Certificates**: Support for custom certificate authorities
//!
//! ## Quick Start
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
//! // Build OAuth configuration
//! let config = OAuthConfigurationBuilder::default()
//!     .with_authorization_endpoint("https://accounts.google.com/o/oauth2/auth")
//!     .with_token_endpoint("https://oauth2.googleapis.com/token")
//!     .with_client_id("your-client-id")
//!     .with_client_secret("your-client-secret")
//!     .with_audience("https://api.example.com") // Optional: request an API/resource audience
//!     .with_redirect_uri("http://localhost:8080/auth/callback")
//!     .with_private_cookie_key("your-secret-key-at-least-32-bytes")
//!     .with_scopes(vec!["openid", "email", "profile"])
//!     .with_code_challenge_method(CodeChallengeMethod::S256)
//!     .with_post_logout_redirect_uri("/")
//!     .with_session_max_age(1800)
//!     .build()?;
//!
//! // Create an L1-only in-memory cache (requires the `moka-cache` feature).
//! // For Redis, enable the `redis` feature and use `axum_oidc_client::redis::AuthCache`.
//! let cache: Arc<dyn AuthCache + Send + Sync> = Arc::new(
//!     TwoTierAuthCache::new(None, TwoTierCacheConfig::default())?
//! );
//!
//! // Create logout handler
//! let logout_handler = Arc::new(DefaultLogoutHandler);
//!
//! // Build your application
//! let app: Router<()> = Router::new()
//!     .route("/", get(|| async { "Hello, World!" }))
//!     .layer(AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?);
//!
//! # Ok(())
//! # }
//! # }
//! ```
//!
//! ## Module Overview
//!
//! - [`auth`]: Core authentication types and the `AuthenticationLayer` for Axum (`AuthLayer` is kept as a backward-compatible type alias)
//! - [`auth_builder`]: Builder pattern for constructing OAuth configurations
//! - [`auth_cache`]: Cache trait and implementations for storing auth state
//! - [`auth_session`]: Session management and token handling
//! - [`extractors`]: Type-safe extractors for accessing authenticated user data with automatic ID token and access token refresh
//! - [`logout`]: Logout handler implementations (default and OIDC)
//! - [`errors`]: Error types used throughout the library
//! - [`redis`]: Redis-based cache implementation (requires `redis` feature; crate `oidc-session-redis-cache`)
//! - [`cache`]: Two-tier cache combining Moka L1 with any L2 backend (requires `moka-cache` feature; crate `oidc-session-moka-cache`)
//! - [`sql_cache`]: SQL database cache backend (requires `sql-cache-postgres`, `sql-cache-mysql`, or `sql-cache-sqlite` feature; crate `oidc-session-sqlx-cache`)
//!
//! ## Automatic ID Token and Access Token Refresh
//!
//! The library automatically refreshes expired ID tokens and access tokens using the OAuth2 refresh token flow.
//! When using the provided extractors (`AccessToken`, `IdToken`, `AuthSession`), token expiration
//! is checked on each request. If tokens are expired, the library:
//!
//! 1. Uses the refresh token to request new ID token and access token from the provider
//! 2. Updates the session with the new tokens and expiration time
//! 3. Saves the updated session to the cache
//! 4. Returns the fresh token to your handler
//!
//! This happens transparently - your application code doesn't need to handle token refresh manually.
//!
//! ## Configuration
//!
//! The library uses a builder pattern for configuration. See [`auth_builder::OAuthConfigurationBuilder`]
//! for all available options.
//!
//! ### Code Challenge Methods
//!
//! The library supports two PKCE code challenge methods:
//! - `S256`: SHA-256 hashing (recommended, default)
//! - `Plain`: Plain text (not recommended for production)
//!
//! ## Cache Backends
//!
//! Implement the [`auth_cache::AuthCache`] trait to create custom cache backends.
//! Built-in implementations:
//!
//! - **Redis**: Available with the `redis` feature flag
//!
//! ## Security Considerations
//!
//! - Always use `S256` code challenge method in production
//! - Use strong, randomly generated values for `private_cookie_key`
//! - Ensure secure transport (HTTPS) for all OAuth endpoints
//! - Configure appropriate session and token expiration times
//! - Validate redirect URIs match your OAuth provider configuration
//!
//! ## Feature Flags
//!
//! ### Top-level (default)
//!
//! - `server` *(default)* – Bundles Axum (without its default features), `http`, `time`,
//!   `tower`, `tracing`, and tokio (`rt` and `sync` only: the application enables the runtime
//!   features it uses). Required for running as an HTTP server. Omit when targeting WASM. (axum-extra, PKCE and
//!   the other session dependencies come with `authentication`.)
//! - `authentication` *(default)* – OAuth2/OIDC middleware, session management, cache trait,
//!   builder, router, extractors, and logout handlers.  Implied by every cache/backend feature.
//! - `jwt` *(default)* – JWT validation and inspection utilities.
//!
//! ### reqwest TLS backends (exactly one should be enabled)
//!
//! - `reqwest-rustls-tls` *(default)* – rustls TLS for reqwest (recommended)
//! - `reqwest-native-tls` – system native-tls for reqwest
//! - `reqwest-native-tls-vendored` – vendored native-tls for reqwest
//!
//! ### Cache backends (each implies `authentication`)
//!
//! - `moka-cache` *(default)* – two-tier in-process Moka L1 cache
//! - `redis` – Redis cache backend without TLS (`redis://`, `redis+unix://`)
//! - `redis-rustls` – Redis with rustls TLS (`rediss://`)
//! - `redis-native-tls` – Redis with native-tls (`rediss://`); mutually exclusive with `redis-rustls`
//! - `sql-cache-postgres` – PostgreSQL backend via sqlx
//! - `sql-cache-mysql` – MySQL/MariaDB backend via sqlx
//! - `sql-cache-sqlite` – SQLite backend via sqlx
//! - `sql-cache-all` – all three SQL backends at once (useful for testing)
//!
//! ### WASM target
//!
//! - `wasm` – `jwt` support without server-side Axum dependencies. Use instead of `default`
//!   when targeting `wasm32-unknown-unknown`. Configure any required `getrandom` backend
//!   in your final application. Do not combine with `server`.
//!
//! ## Examples
//!
//! See the `examples` directory for a complete working examples.
//!

// ── Feature-dependent link targets for the crate docs above ───────────────────
// With the feature on, the link resolves to the local item (and is checked by
// rustdoc); with it off, it points at the item on docs.rs for this version.

#![cfg_attr(feature = "authentication", doc = "[`auth`]: crate::auth")]
#![cfg_attr(
    not(feature = "authentication"),
    doc = concat!(
        "[`auth`]: https://docs.rs/axum-oidc-client/",
        env!("CARGO_PKG_VERSION"),
        "/axum_oidc_client/authentication/index.html"
    )
)]
#![cfg_attr(
    feature = "authentication",
    doc = "[`auth_builder`]: crate::auth_builder"
)]
#![cfg_attr(
    not(feature = "authentication"),
    doc = concat!(
        "[`auth_builder`]: https://docs.rs/axum-oidc-client/",
        env!("CARGO_PKG_VERSION"),
        "/axum_oidc_client/authentication/builder/index.html"
    )
)]
#![cfg_attr(feature = "authentication", doc = "[`auth_cache`]: crate::auth_cache")]
#![cfg_attr(
    not(feature = "authentication"),
    doc = concat!(
        "[`auth_cache`]: https://docs.rs/axum-oidc-client/",
        env!("CARGO_PKG_VERSION"),
        "/axum_oidc_client/authentication/cache/index.html"
    )
)]
#![cfg_attr(
    feature = "authentication",
    doc = "[`auth_session`]: crate::auth_session"
)]
#![cfg_attr(
    not(feature = "authentication"),
    doc = concat!(
        "[`auth_session`]: https://docs.rs/axum-oidc-client/",
        env!("CARGO_PKG_VERSION"),
        "/axum_oidc_client/authentication/session/index.html"
    )
)]
#![cfg_attr(feature = "authentication", doc = "[`extractors`]: crate::extractors")]
#![cfg_attr(
    not(feature = "authentication"),
    doc = concat!(
        "[`extractors`]: https://docs.rs/axum-oidc-client/",
        env!("CARGO_PKG_VERSION"),
        "/axum_oidc_client/extractors/index.html"
    )
)]
#![cfg_attr(feature = "authentication", doc = "[`logout`]: crate::logout")]
#![cfg_attr(
    not(feature = "authentication"),
    doc = concat!(
        "[`logout`]: https://docs.rs/axum-oidc-client/",
        env!("CARGO_PKG_VERSION"),
        "/axum_oidc_client/authentication/logout/index.html"
    )
)]
#![cfg_attr(
    any(
        feature = "redis",
        feature = "redis-rustls",
        feature = "redis-native-tls"
    ),
    doc = "[`redis`]: crate::redis"
)]
#![cfg_attr(
    not(any(feature = "redis", feature = "redis-rustls", feature = "redis-native-tls")),
    doc = concat!(
        "[`redis`]: https://docs.rs/axum-oidc-client/",
        env!("CARGO_PKG_VERSION"),
        "/axum_oidc_client/authentication/redis/index.html"
    )
)]
#![cfg_attr(feature = "moka-cache", doc = "[`cache`]: crate::cache")]
#![cfg_attr(
    not(feature = "moka-cache"),
    doc = concat!(
        "[`cache`]: https://docs.rs/axum-oidc-client/",
        env!("CARGO_PKG_VERSION"),
        "/axum_oidc_client/authentication/moka/index.html"
    )
)]
#![cfg_attr(
    any(
        feature = "sql-cache-postgres",
        feature = "sql-cache-mysql",
        feature = "sql-cache-sqlite"
    ),
    doc = "[`sql_cache`]: crate::sql_cache"
)]
#![cfg_attr(
    not(any(feature = "sql-cache-postgres", feature = "sql-cache-mysql", feature = "sql-cache-sqlite")),
    doc = concat!(
        "[`sql_cache`]: https://docs.rs/axum-oidc-client/",
        env!("CARGO_PKG_VERSION"),
        "/axum_oidc_client/authentication/sql_cache/index.html"
    )
)]
#![cfg_attr(
    feature = "authentication",
    doc = "[`auth_builder::OAuthConfigurationBuilder`]: crate::auth_builder::OAuthConfigurationBuilder"
)]
#![cfg_attr(
    not(feature = "authentication"),
    doc = concat!(
        "[`auth_builder::OAuthConfigurationBuilder`]: https://docs.rs/axum-oidc-client/",
        env!("CARGO_PKG_VERSION"),
        "/axum_oidc_client/authentication/builder/struct.OAuthConfigurationBuilder.html"
    )
)]
#![cfg_attr(
    feature = "authentication",
    doc = "[`auth_cache::AuthCache`]: crate::auth_cache::AuthCache"
)]
#![cfg_attr(
    not(feature = "authentication"),
    doc = concat!(
        "[`auth_cache::AuthCache`]: https://docs.rs/axum-oidc-client/",
        env!("CARGO_PKG_VERSION"),
        "/axum_oidc_client/authentication/cache/trait.AuthCache.html"
    )
)]

#[cfg(all(feature = "server", feature = "wasm"))]
compile_error!(
    "features `server` and `wasm` are mutually exclusive; use `server` for native Axum apps or `wasm` for wasm32 targets"
);

/// Error type, defined in [`oidc_session_core`] and re-exported here.
pub use oidc_session_core::errors;

#[cfg(any(feature = "authentication", feature = "jwt"))]
pub(crate) mod numeric_date;

// Used by the `Debug` impls of the authentication types and of `jwt::Jwk`
// (which needs `server`).
#[cfg(any(feature = "authentication", all(feature = "server", feature = "jwt")))]
pub(crate) use oidc_session_core::redact;

#[cfg(feature = "server")]
pub(crate) mod discovery;

#[cfg(feature = "server")]
pub(crate) mod http_client;

#[cfg(feature = "server")]
pub use http_client::HttpTimeouts;

// ── authentication feature ────────────────────────────────────────────────────

#[cfg(feature = "authentication")]
pub mod authentication;

#[cfg(feature = "authentication")]
pub mod extractors;

// ── Backward-compatible module aliases (authentication feature) ───────────────
// Code written against the old flat module layout continues to compile without
// modification.

/// Backward-compatible alias for [`authentication::builder`].
#[cfg(feature = "authentication")]
pub use authentication::builder as auth_builder;

/// Backward-compatible alias for [`authentication::cache`].
#[cfg(feature = "authentication")]
pub use authentication::cache as auth_cache;

/// Backward-compatible alias for [`authentication::session`].
#[cfg(feature = "authentication")]
pub use authentication::session as auth_session;

/// Backward-compatible alias for [`authentication::logout`].
#[cfg(feature = "authentication")]
pub use authentication::logout;

/// Backward-compatible alias for the [`authentication`] module.
/// `auth::AuthenticationLayer`, `auth::AuthLayer`, `auth::CodeChallengeMethod`, etc.
/// all resolve correctly through this alias.
#[cfg(feature = "authentication")]
pub use authentication as auth;

#[cfg(any(
    feature = "redis",
    feature = "redis-rustls",
    feature = "redis-native-tls"
))]
/// Backward-compatible alias for [`authentication::redis`].
pub use authentication::redis;

#[cfg(feature = "moka-cache")]
/// Backward-compatible alias for [`authentication::moka`].
pub use authentication::moka as cache;

#[cfg(any(
    feature = "sql-cache-postgres",
    feature = "sql-cache-mysql",
    feature = "sql-cache-sqlite",
))]
/// Backward-compatible alias for [`authentication::sql_cache`].
pub use authentication::sql_cache;

// ── jwt feature ───────────────────────────────────────────────────────────────

#[cfg(feature = "jwt")]
pub mod jwt;

// ── README examples ───────────────────────────────────────────────────────────

/// Compiles the Rust examples in `README.md` as doctests, so they keep matching
/// the public API. Blocks are `no_run`; partial snippets are written as small
/// functions taking the builder, so every block compiles (no `ignore`, which
/// `cargo test -- --ignored` would try to compile).
#[cfg(all(doctest, feature = "full"))]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
