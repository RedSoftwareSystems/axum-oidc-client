# axum-oidc-client Quick Reference

A quick reference guide for common tasks and API usage.

## Installation

```toml
[dependencies]
axum-oidc-client = "0.8"
axum = "0.8"
tokio = { version = "1", features = ["full"] }
```

## Basic Setup (5 Steps)

```rust
use axum::{Router, routing::get};
use axum_oidc_client::{
    auth::AuthenticationLayer,
    auth_builder::OAuthConfigurationBuilder,
    logout::handle_default_logout::DefaultLogoutHandler,
    auth_session::AuthSession,
};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Build configuration
    let config = OAuthConfigurationBuilder::default()
        .with_client_id("your-client-id")
        .with_client_secret("your-client-secret")
        .with_audience("https://api.example.com")  // Optional: request an API/resource audience
        .with_redirect_uri("http://localhost:8080/auth/callback")
        .with_post_logout_redirect_uri("http://localhost:8080")
        .with_authorization_endpoint("https://provider.com/oauth/authorize")
        .with_token_endpoint("https://provider.com/oauth/token")
        .with_private_cookie_key("secret-key-at-least-32-bytes-long")
        .with_session_max_age(1800)
        .with_base_path("/auth")  // Optional: default is "/auth"
        .build()?;

    // 2. Create cache (L1-only in-memory; requires `moka-cache` feature, enabled by default)
    // For Redis (L2), enable the `redis` feature and pass Some(redis_cache) as the first argument.
    let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> = Arc::new(
        axum_oidc_client::cache::TwoTierAuthCache::new(
            None,
            axum_oidc_client::cache::config::TwoTierCacheConfig::default(),
        ).expect("failed to build cache")
    );

    // 3. Create logout handler
    let logout_handler = Arc::new(DefaultLogoutHandler);

    // 4. Build app with auth layer
    let app = Router::new()
        .route("/", get(home))
        .route("/protected", get(protected))
        .layer(AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?);
        // AuthLayer is a backward-compatible alias for AuthenticationLayer

    // 5. Start server
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn home() -> &'static str { "Home" }
async fn protected(session: AuthSession) -> String {
    // Token is automatically refreshed if expired
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    format!("Protected! Expires: {}", expires)
}
```

## Common Imports

```rust
// ── Authentication (OAuth2/OIDC) ──────────────────────────────────────────────
use axum_oidc_client::auth::{AuthenticationLayer, CodeChallengeMethod, OAuthConfiguration};
// AuthLayer is a backward-compatible alias: use axum_oidc_client::auth::AuthLayer;
use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
use axum_oidc_client::auth_cache::AuthCache;
use axum_oidc_client::auth_session::AuthSession;
use axum_oidc_client::extractors::{
    AccessToken, IdToken, OptionalAccessToken, OptionalIdToken,
    // JWT extractors (require JwtLayer to be applied; also available as
    // `jwt::JwtClaims` / `jwt::OptionalJwtClaims` without `authentication`):
    JwtClaims, OptionalJwtClaims,
};
use axum_oidc_client::logout::handle_default_logout::DefaultLogoutHandler;
use axum_oidc_client::errors::Error;

// ── JWT validation (standalone Bearer token validation) ───────────────────────
use axum_oidc_client::jwt::{
    JwtLayer, JwtConfiguration, JwtConfigurationBuilder,
    OidcClaims, Algorithm, DecodingKey, Validation, decode_jwt,
};

// ── Cache backends ─────────────────────────────────────────────────────────────
use axum_oidc_client::cache::{TwoTierAuthCache, config::TwoTierCacheConfig};  // moka-cache
// use axum_oidc_client::redis;                                                // redis feature
// use axum_oidc_client::sql_cache::{SqlAuthCache, SqlCacheConfig};            // sql-cache-* feature
```

## JWT Bearer Token Validation

Use `JwtLayer` to validate `Authorization: Bearer <token>` headers independently of
the OAuth2 session flow. The layer injects decoded claims as a request extension;
handlers extract them with `JwtClaims<C>` or `OptionalJwtClaims<C>`.

### Quick setup

```rust
// Needs the `server` + `jwt` features (both default).
use axum_oidc_client::jwt::{
    JwtClaims, JwtConfigurationBuilder, JwtLayer, OptionalJwtClaims, Algorithm, DecodingKey,
    OidcClaims,
};

// HS256 shared secret
let config = JwtConfigurationBuilder::<OidcClaims>::new()
    .with_decoding_key(DecodingKey::from_secret(b"my-secret").expect("non-empty secret"))
    .with_algorithm(Algorithm::HS256)
    .with_audience(vec!["my-client-id".to_string()])
    .with_expected_issuer("https://issuer.example.com")
    .build()?;

// RS256 via OIDC auto-discovery (fetches JWKS automatically)
let config = JwtConfigurationBuilder::<OidcClaims>::new()
    .with_issuer("https://accounts.google.com").await?
    .with_audience(vec!["my-client-id".to_string()])
    .build()?;

// EdDSA (Ed25519) via OIDC auto-discovery — e.g. Rauthy's default
let config = JwtConfigurationBuilder::<OidcClaims>::new()
    .with_issuer("https://rauthy.example.com/auth/v1/").await?
    .with_algorithm(Algorithm::EdDSA)
    .with_audience(vec!["my-client-id".to_string()])
    .build()?;

// Direct JWKS URI (no discovery, so set the issuer explicitly)
let config = JwtConfigurationBuilder::<OidcClaims>::new()
    .with_jwks_uri("https://example.com/.well-known/jwks.json").await?
    .with_audience(vec!["my-client-id".to_string()])
    .with_expected_issuer("https://example.com")
    .build()?;

// `build()` fails without an audience and an issuer. To opt out explicitly:
//     .with_insecure_skip_audience_validation()
//     .with_insecure_skip_issuer_validation()

let app = Router::new()
    .route("/protected", get(protected_handler))
    .route("/public",    get(public_handler))
    .layer(JwtLayer::new(Arc::new(config)));
```

### Extractors

| Extractor | Behaviour when token absent/invalid |
|-----------|--------------------------------------|
| `JwtClaims<C>` | Returns `401 Unauthorized` (`503` when the JWKS keys are unavailable) |
| `OptionalJwtClaims<C>` | Returns `None`; never rejects |

```rust
// Required authentication
async fn protected_handler(JwtClaims(claims): JwtClaims<OidcClaims>) -> String {
    format!("Hello, {}!", claims.sub)
}

// Optional authentication
async fn public_handler(OptionalJwtClaims(claims): OptionalJwtClaims<OidcClaims>) -> String {
    match claims {
        Some(c) => format!("Hello, {}!", c.sub),
        None    => "Hello, anonymous!".to_string(),
    }
}
```

### Custom claims type

```rust
#[derive(Debug, Clone, serde::Deserialize)]
struct MyClaims { sub: String, role: String }

let config = JwtConfigurationBuilder::<MyClaims>::new()
    .with_decoding_key(key)
    .with_algorithm(Algorithm::RS256)
    .with_audience(vec!["my-client-id".to_string()])
    .with_expected_issuer("https://issuer.example.com")
    .build()?;

async fn handler(JwtClaims(claims): JwtClaims<MyClaims>) -> String {
    format!("sub={} role={}", claims.sub, claims.role)
}
```

## Configuration Cheat Sheet

### Minimal Required Config

```rust
OAuthConfigurationBuilder::default()
    .with_client_id("...")
    .with_client_secret("...")
    .with_redirect_uri("...")
    .with_post_logout_redirect_uri("...")
    .with_authorization_endpoint("...")
    .with_token_endpoint("...")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes") // at least 32 bytes
    .with_session_max_age(1800)
    .with_base_path("/auth")  // Optional, default is "/auth"
    .build()?
```

### Full Config

```rust
OAuthConfigurationBuilder::default()
    // Required
    .with_client_id("client-id")
    .with_client_secret("client-secret")
    .with_audience("https://api.example.com")  // Optional: request an API/resource audience
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_authorization_endpoint("https://provider.com/authorize")
    .with_token_endpoint("https://provider.com/token")
    .with_private_cookie_key("secret-key-at-least-32-bytes-long")
    .with_session_max_age(1800)
    .with_post_logout_redirect_uri("http://localhost:8080")
    // Optional
    .with_scopes(vec!["openid", "email", "profile"])
    .with_code_challenge_method(CodeChallengeMethod::S256)
    .with_end_session_endpoint("https://provider.com/logout")
    .with_logout_callback_uri("http://localhost:8080/auth/logout/callback")
    .with_custom_ca_cert("/path/to/ca.pem")
    .with_http_timeouts(std::time::Duration::from_secs(10), std::time::Duration::from_secs(30)) // default
    .with_token_max_age(300)
    // .with_token_request_redirect_uri(false)  // omit redirect_uri in token request (e.g. Okta)
    .build()?
```

### Provider Compatibility

| Setting | Default | When to change |
|---------|---------|----------------|
| `with_audience(audience)` | unset | Set when the provider needs an API/resource identifier in the authorization request (e.g. Auth0 access tokens for custom APIs) |
| `with_extra_auth_params(vec![(k, v)])` | none | Extra authorization-request parameters, e.g. Google's `access_type=offline` / `prompt=consent` for refresh tokens. Library-set parameters are rejected |
| `with_token_request_redirect_uri(bool)` | `true` | Set `false` if the provider returns `invalid_request` during token exchange because it rejects a redundant `redirect_uri` (e.g. Okta with a single registered redirect URI) |

## Route Handlers

All extractors automatically refresh expired ID tokens and access tokens before your handler runs.

### Protected Route (Full Session)

```rust
use axum_oidc_client::auth_session::AuthSession;

async fn protected(session: AuthSession) -> String {
    // ID token and access token are automatically refreshed if expired
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    let scope = session.scope.as_deref().unwrap_or("(none)");
    format!("Hello! Token expires: {} | Scopes: {}", expires, scope)
}
```

### Protected Route (Access Token Only)

```rust
use axum_oidc_client::extractors::AccessToken;

async fn api_call(token: AccessToken) -> String {
    // Access token is automatically refreshed if expired
    format!("Using token: {}", *token)
}
```

### Protected Route (ID Token Only)

```rust
use axum_oidc_client::extractors::IdToken;

async fn user_info(token: IdToken) -> String {
    // ID token is automatically refreshed if expired
    format!("User ID: {}", *token)
}
```

### Public Route (Optional Auth)

```rust
use axum_oidc_client::extractors::OptionalIdToken;

async fn home(OptionalIdToken(token): OptionalIdToken) -> String {
    match token {
        Some(_) => "Welcome back!".to_string(),
        None => "Please log in".to_string(),
    }
}
```

### Access Session Data

```rust
async fn show_token(session: AuthSession) -> String {
    // ID token and access token are automatically refreshed if expired
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    let scope = session.scope.as_deref().unwrap_or("(none)");
    format!(
        "Access Token: {}\nID Token: {}\nToken Type: {}\nScopes: {}\nExpires: {}",
        session.access_token,
        session.id_token.as_deref().unwrap_or("(none)"),
        session.token_type,
        scope,
        expires
    )
}
```

## Automatic ID Token and Access Token Refresh

The library automatically refreshes expired ID tokens and access tokens transparently using the OAuth2 refresh token flow.

### How It Works

```rust
use axum_oidc_client::extractors::AccessToken;

async fn my_handler(token: AccessToken) -> String {
    // Before this handler runs:
    // 1. Extractor checks if access token expired
    // 2. If expired, uses refresh token to get new ID token and access token
    // 3. Updates session with new tokens and expiration
    // 4. Saves updated session to cache
    // 5. Your handler receives fresh access token
    format!("Access token is always fresh: {}", *token)
}
```

### Extractors with Automatic Token Refresh

All these extractors support automatic ID token and access token refresh:

- `AuthSession` - Full session (ID token and access token automatically refreshed if expired)
- `AccessToken` - Just the access token (automatically refreshed if expired)
- `IdToken` - Just the ID token (automatically refreshed if expired)
- `OptionalAccessToken` - Optional access token (automatically refreshed if expired)
- `OptionalIdToken` - Optional ID token (automatically refreshed if expired)

### ID Token and Access Token Refresh Flow

When ID token and access token expire:

```
1. Request arrives → Extractor checks session.expires
2. Tokens expired? → POST to token_endpoint with refresh_token
3. Get response → Receive new id_token, access_token, expires_in
4. Update session → session.access_token = new_access_token, session.id_token = Some(new_id_token) (if returned)
5. Save to cache → cache.set_auth_session(session_id, session)
6. Continue → Handler receives fresh tokens
```

### Required Scopes

To enable ID token and access token refresh, include the appropriate scope:

```rust
// For OAuth2 providers that use 'offline_access'
.with_scopes(vec!["openid", "email", "offline_access"])

// For Google (uses 'access_type=offline' via authorization params)
.with_scopes(vec!["openid", "email", "profile"])
```

### Error Handling

If ID token and access token refresh fails (e.g., refresh token expired):

```rust
async fn protected(session: AuthSession) -> String {
    // If refresh fails, the extractor rejects with 401 Unauthorized (no automatic redirect;
    // use OptionalAuthSession and redirect to /auth yourself if you prefer)
    // Your handler is never called with invalid/expired tokens
    format!("Tokens are valid: {} / {:?}", session.access_token, session.id_token)
}
```

## OAuth Providers

### Google

```rust
.with_authorization_endpoint("https://accounts.google.com/o/oauth2/auth")
.with_token_endpoint("https://oauth2.googleapis.com/token")
// Note: DO NOT set end_session_endpoint for Google (no OIDC logout support)
.with_scopes(vec!["openid", "email", "profile"])
.with_extra_auth_params(vec![("access_type", "offline"), ("prompt", "consent")]) // refresh token
```

### GitHub

```rust
.with_authorization_endpoint("https://github.com/login/oauth/authorize")
.with_token_endpoint("https://github.com/login/oauth/access_token")
.with_scopes(vec!["read:user", "user:email"])
// GitHub is plain OAuth2: no ID token, so session.id_token is None
```

### Rauthy

```rust
// Self-hosted; discovery fills in the endpoints (issuer ends in /auth/v1/).
// Devcontainer instance: https://rauthy.localhost:8443/auth/v1/ (self-signed:
// .with_danger_accept_invalid_certs(true) before with_issuer, dev only).
.with_issuer("https://rauthy.example.com/auth/v1/").await?
.with_scopes(vec!["openid", "email", "profile"])
// Refresh tokens: enable the client's `refresh_token` flow in Rauthy.
// Logout: OidcLogoutHandler::from_discovery()
```

### Slack

```rust
// Sign in with Slack; discovery fills in the endpoints.
.with_issuer("https://slack.com").await?
.with_scopes(vec!["openid", "email", "profile"])
// No OIDC logout: DefaultLogoutHandler. Access tokens are opaque (no JwtLayer).
// Refresh only with token rotation enabled on the Slack app.
```

### Microsoft Azure AD

```rust
let tenant = "common";
.with_authorization_endpoint(&format!(
    "https://login.microsoftonline.com/{}/oauth2/v2.0/authorize", tenant
))
.with_token_endpoint(&format!(
    "https://login.microsoftonline.com/{}/oauth2/v2.0/token", tenant
))
.with_scopes(vec!["openid", "email", "profile"])
```

## Cache Implementations

### SQL Cache (PostgreSQL / MySQL / SQLite)

Requires one of the `sql-cache-*` feature flags. An alternative L2 backend to Redis — no extra cache server needed if you already run a SQL database.

```toml
# Choose one (or use sql-cache-all for testing):
axum-oidc-client = { version = "0.8", features = ["sql-cache-sqlite"] }
axum-oidc-client = { version = "0.8", features = ["sql-cache-postgres"] }
axum-oidc-client = { version = "0.8", features = ["sql-cache-mysql"] }
```

```rust
use axum_oidc_client::sql_cache::{SqlAuthCache, SqlCacheConfig};
use std::sync::Arc;

// `SqlCacheConfig` is `#[non_exhaustive]`: start from `default()` and assign fields.

// SQLite — great for development / single-instance deployments
let mut config = SqlCacheConfig::default();
config.connection_string = "sqlite://cache.db".to_string();
let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> =
    Arc::new(SqlAuthCache::new(config).await?);
cache.init_schema().await?; // creates table + index (idempotent)

// PostgreSQL
let mut config = SqlCacheConfig::default();
config.connection_string = "postgresql://user:pass@localhost/mydb".to_string();
config.max_connections = 20;
// Optional: per-table autovacuum tuning, applied by init_schema (PostgreSQL only)
config.postgres_autovacuum = Some(axum_oidc_client::sql_cache::PostgresAutovacuum::aggressive());
let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> =
    Arc::new(SqlAuthCache::new(config).await?);
cache.init_schema().await?;

// Two-tier: Moka L1 + PostgreSQL L2
use axum_oidc_client::cache::{TwoTierAuthCache, config::TwoTierCacheConfig};
use axum_oidc_client::auth_cache::AuthCache;

let mut config = SqlCacheConfig::default();
config.connection_string = "postgresql://user:pass@localhost/mydb".to_string();
let sql = Arc::new(SqlAuthCache::new(config).await?);
sql.init_schema().await?;

let cache: Arc<dyn AuthCache + Send + Sync> = Arc::new(
    TwoTierAuthCache::new(Some(sql as Arc<dyn AuthCache + Send + Sync>), TwoTierCacheConfig::default())?
);
```

**`SqlCacheConfig` fields:**

| Field                    | Default        | Description                                     |
|--------------------------|----------------|-------------------------------------------------|
| `connection_string`      | `""` (required)| Database URL                                    |
| `max_connections`        | `20`           | Pool max size (keep ≤ 5 for SQLite)             |
| `min_connections`        | `2`            | Pool min idle connections                       |
| `cleanup_interval_sec`   | `300`          | Background expired-row sweep interval           |
| `table_name`             | `"oidc_cache"` | Cache table name (customisable)                 |
| `acquire_timeout_sec`    | `30`           | Max wait for a pool connection                  |
| `code_verifier_ttl_sec`  | `60`           | TTL for PKCE code-verifier entries              |
| `session_ttl_sec`        | `3600`         | Initial TTL of a session row (slides on use)    |

### In-Memory Cache (Moka, default)

Requires the `moka-cache` feature (**enabled by default**). No external dependencies.

```rust
use axum_oidc_client::cache::{TwoTierAuthCache, config::TwoTierCacheConfig};

// L1-only (pure in-memory)
let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> =
    Arc::new(TwoTierAuthCache::new(None, TwoTierCacheConfig::default())?);

// Custom L1 tuning
let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> =
    Arc::new(TwoTierAuthCache::new(None, TwoTierCacheConfig {
        l1_max_capacity: 5_000,
        l1_ttl_sec: 1800,
        l1_time_to_idle_sec: Some(600),
        enable_l1: true,
    })?);
```

### Redis Cache (L2 backend)

Requires the `redis` feature (no TLS). For `rediss://` (TLS) enable `redis-rustls` or `redis-native-tls`.
Can be used standalone or as L2 behind Moka.

```rust
use axum_oidc_client::redis::AuthCache as RedisCache;
use axum_oidc_client::cache::{TwoTierAuthCache, config::TwoTierCacheConfig};

// Redis only (L1 disabled)
let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> =
    Arc::new(RedisCache::new("redis://127.0.0.1/", 3600)?);

// Two-tier: Moka L1 + Redis L2
let redis = Arc::new(RedisCache::new("redis://127.0.0.1/", 3600)?);
let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> =
    Arc::new(TwoTierAuthCache::new(Some(redis), TwoTierCacheConfig::default())?);
```

### Custom Cache

Implement the `AuthCache` trait directly for any storage backend. The methods
return `BoxFuture`, so no `async_trait` is needed. Override `take_code_verifier`
and `update_auth_session` with atomic operations: their defaults are not atomic.
If your cache keeps a process-local copy in front of a shared store, also
override `reload_auth_session` to read the shared store (it runs before a
refresh token is spent).

```rust
use axum_oidc_client::auth_cache::AuthCache;
use axum_oidc_client::auth_session::AuthSession;
use axum_oidc_client::errors::Error;
use futures_util::future::BoxFuture;

struct MyCache { /* ... */ }

impl AuthCache for MyCache {
    fn get_code_verifier(&self, state: &str) -> BoxFuture<'_, Result<Option<String>, Error>> {
        todo!()
    }
    fn set_code_verifier(&self, state: &str, verifier: &str) -> BoxFuture<'_, Result<(), Error>> {
        todo!() // store for ~60 s
    }
    fn invalidate_code_verifier(&self, state: &str) -> BoxFuture<'_, Result<(), Error>> {
        todo!()
    }
    /// Return the verifier and remove it, so it is used only once.
    ///
    /// The default implementation reads then deletes, which is not atomic.
    /// Override it with an atomic take (e.g. Redis `GETDEL`, SQL
    /// `DELETE … RETURNING`) so two concurrent callbacks cannot both get it.
    fn take_code_verifier(&self, state: &str) -> BoxFuture<'_, Result<Option<String>, Error>> {
        todo!()
    }
    fn get_auth_session(&self, id: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
        todo!() // never return an expired session
    }
    fn set_auth_session(&self, id: &str, session: AuthSession) -> BoxFuture<'_, Result<(), Error>> {
        todo!()
    }
    fn invalidate_auth_session(&self, id: &str) -> BoxFuture<'_, Result<(), Error>> {
        todo!()
    }
    /// Replace an existing session; return `Ok(false)` when it no longer exists.
    ///
    /// The default implementation reads then writes, which is not atomic.
    /// Override it with a conditional write (e.g. Redis `SET … XX KEEPTTL`) so
    /// a logout on another replica cannot be undone by a concurrent refresh.
    fn update_auth_session(
        &self,
        id: &str,
        session: AuthSession,
    ) -> BoxFuture<'_, Result<bool, Error>> {
        todo!()
    }
    /// Extend a live session to `ttl` seconds from now. Return `Ok(false)` when
    /// the session does not exist or has expired — never revive it.
    fn extend_auth_session(&self, id: &str, ttl: i64) -> BoxFuture<'_, Result<bool, Error>> {
        todo!()
    }
}
```

## Logout Handlers

### Default Logout

Use when provider doesn't support OIDC logout (Google, GitHub).

```rust
use axum_oidc_client::logout::handle_default_logout::DefaultLogoutHandler;

let handler = Arc::new(DefaultLogoutHandler);
```

**Behavior:** Clears local session, redirects to `post_logout_redirect_uri`

### OIDC Logout

Use when provider supports RP-Initiated Logout (Keycloak, Azure AD, Okta, Auth0, Rauthy).

```rust
use axum_oidc_client::logout::handle_oidc_logout::OidcLogoutHandler;

let handler = Arc::new(OidcLogoutHandler::new(
    "https://provider.com/oidc/logout"
));
```

**Behavior:** Clears local session, redirects to provider's logout endpoint with `id_token_hint`

### Custom Logout

Implement `LogoutHandler` trait for custom behavior (audit logging, special redirects, etc.).

```rust
use axum_oidc_client::auth::{LogoutHandler, OAuthConfiguration, SESSION_KEY};
use axum_oidc_client::auth_cache::AuthCache;
use axum_oidc_client::errors::Error;
use axum::response::{Redirect, IntoResponse, Response};
use axum_extra::extract::{cookie::Cookie, PrivateCookieJar};
use futures_util::future::BoxFuture;
use http::request::Parts;
use std::sync::Arc;

struct CustomLogoutHandler {
    custom_redirect: String,
}

impl LogoutHandler for CustomLogoutHandler {
    fn handle_logout<'a>(
        &'a self,
        parts: &'a mut Parts,
        configuration: Arc<OAuthConfiguration>,
        cache: Arc<dyn AuthCache + Send + Sync>,
    ) -> BoxFuture<'a, Result<Response, Error>> {
        Box::pin(async move {
            // Custom logic (e.g., audit logging)
            let jar = PrivateCookieJar::from_headers(
                &parts.headers,
                configuration.private_cookie_key.clone(),
            );

            if let Some(session_cookie) = jar.get(SESSION_KEY) {
                cache.invalidate_auth_session(session_cookie.value()).await?;
            }

            let jar = jar.remove(Cookie::build(SESSION_KEY).path("/"));
            Ok((jar, Redirect::to(&self.custom_redirect)).into_response())
        })
    }
}
```

### Provider Compatibility

| Provider | OIDC Logout | Handler                |
| -------- | ----------- | ---------------------- |
| Google   | ❌          | `DefaultLogoutHandler` |
| GitHub   | ❌          | `DefaultLogoutHandler` |
| Keycloak | ✅          | `OidcLogoutHandler`    |
| Azure AD | ✅          | `OidcLogoutHandler`    |
| Okta     | ✅          | `OidcLogoutHandler`    |
| Auth0    | ✅          | `OidcLogoutHandler`    |
| Rauthy   | ✅          | `OidcLogoutHandler`    |
| Slack    | ❌          | `DefaultLogoutHandler` |

## Provider Examples

### Google

❌ No OIDC logout - use `DefaultLogoutHandler`

```rust
use axum_oidc_client::logout::handle_default_logout::DefaultLogoutHandler;

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint("https://accounts.google.com/o/oauth2/auth")
    .with_token_endpoint("https://oauth2.googleapis.com/token")
    .with_client_id("your-id.apps.googleusercontent.com")
    .with_client_secret("your-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["openid", "email", "profile"])
    .with_extra_auth_params(vec![("access_type", "offline"), ("prompt", "consent")]) // refresh token
    .with_session_max_age(1800)
    .build()?;

let logout_handler = Arc::new(DefaultLogoutHandler);
```

### GitHub

❌ No OIDC logout - use `DefaultLogoutHandler`

```rust
use axum_oidc_client::logout::handle_default_logout::DefaultLogoutHandler;

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint("https://github.com/login/oauth/authorize")
    .with_token_endpoint("https://github.com/login/oauth/access_token")
    .with_client_id("your-client-id")
    .with_client_secret("your-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["read:user", "user:email"])
    // GitHub is plain OAuth2: no ID token, so session.id_token is None
    .with_session_max_age(1800)
    .build()?;

let logout_handler = Arc::new(DefaultLogoutHandler);
```

### Keycloak

✅ Full OIDC support - use `OidcLogoutHandler`

```rust
use axum_oidc_client::logout::handle_oidc_logout::OidcLogoutHandler;

let realm = "your-realm";
let keycloak_url = "https://keycloak.example.com";

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint(&format!("{}/realms/{}/protocol/openid-connect/auth", keycloak_url, realm))
    .with_token_endpoint(&format!("{}/realms/{}/protocol/openid-connect/token", keycloak_url, realm))
    .with_end_session_endpoint(&format!("{}/realms/{}/protocol/openid-connect/logout", keycloak_url, realm))
    .with_client_id("your-client-id")
    .with_client_secret("your-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["openid", "email", "profile"])
    .with_session_max_age(1800)
    .build()?;

let logout_handler = Arc::new(OidcLogoutHandler::new(
    &format!("{}/realms/{}/protocol/openid-connect/logout", keycloak_url, realm)
));
```

### Azure AD

✅ Full OIDC support - use `OidcLogoutHandler`

```rust
use axum_oidc_client::logout::handle_oidc_logout::OidcLogoutHandler;

let tenant = "common"; // or your tenant ID

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint(&format!("https://login.microsoftonline.com/{}/oauth2/v2.0/authorize", tenant))
    .with_token_endpoint(&format!("https://login.microsoftonline.com/{}/oauth2/v2.0/token", tenant))
    .with_end_session_endpoint(&format!("https://login.microsoftonline.com/{}/oauth2/v2.0/logout", tenant))
    .with_client_id("your-client-id")
    .with_client_secret("your-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["openid", "email", "profile"])
    .with_session_max_age(1800)
    .build()?;

let logout_handler = Arc::new(OidcLogoutHandler::new(
    &format!("https://login.microsoftonline.com/{}/oauth2/v2.0/logout", tenant)
));
```


## Automatic Routes

Default base path is `/auth`. Customize via configuration:

| Route                             | Description                 |
| --------------------------------- | --------------------------- |
| `GET /auth`                       | Start OAuth flow            |
| `GET /auth?redirect=/path`        | Start OAuth flow → `/path`  |
| `GET /auth/callback`              | OAuth callback (automatic)  |
| `POST /auth/logout`               | Logout (default redirect)   |
| `POST /auth/logout?redirect=/path` | Logout → `/path` (OIDC provider logout: only with `with_logout_callback_uri`) |
| `GET /auth/logout/callback`       | OIDC post-logout callback   |

```rust
// Customize auth routes base path via configuration
let config = OAuthConfigurationBuilder::default()
    .with_base_path("/api/auth")  // Custom base path
    .with_redirect_uri("http://localhost:8080/api/auth/callback")  // Match base_path
    // ... other config
    .build()?;

// Routes become: GET /api/auth, GET /api/auth/callback, POST /api/auth/logout
```

## Environment Variables Pattern

```bash
# .env file
OAUTH_CLIENT_ID=your-client-id
OAUTH_CLIENT_SECRET=your-client-secret
OAUTH_REDIRECT_URI=http://localhost:8080/auth/callback
OAUTH_POST_LOGOUT_REDIRECT_URI=http://localhost:8080
OAUTH_AUTHORIZATION_ENDPOINT=https://provider.com/authorize
OAUTH_TOKEN_ENDPOINT=https://provider.com/token
PRIVATE_COOKIE_KEY=your-secret-key-at-least-32-bytes
SESSION_MAX_AGE=1800
```

```rust
use dotenv::dotenv;
use std::env;

dotenv().ok();

let config = OAuthConfigurationBuilder::default()
    .with_client_id(&env::var("OAUTH_CLIENT_ID")?)
    .with_client_secret(&env::var("OAUTH_CLIENT_SECRET")?)
    .with_redirect_uri(&env::var("OAUTH_REDIRECT_URI")?)
    .with_post_logout_redirect_uri(&env::var("OAUTH_POST_LOGOUT_REDIRECT_URI")?)
    .with_authorization_endpoint(&env::var("OAUTH_AUTHORIZATION_ENDPOINT")?)
    .with_token_endpoint(&env::var("OAUTH_TOKEN_ENDPOINT")?)
    .with_private_cookie_key(&env::var("PRIVATE_COOKIE_KEY")?)
    .with_session_max_age(env::var("SESSION_MAX_AGE")?.parse()?)
    .build()?;
```

## Security Checklist

- [ ] Use `CodeChallengeMethod::S256` (not Plain)
- [ ] Generate strong random `private_cookie_key` (min 32 bytes)
- [ ] Use HTTPS in production for all endpoints
- [ ] Set appropriate `session_max_age` (e.g., 1800 seconds / 30 minutes)
- [ ] Request only necessary scopes
- [ ] Store secrets in environment variables
- [ ] Verify `redirect_uri` matches provider configuration
- [ ] Enable HTTPS-only cookies in production

## Common Patterns

### Public + Protected Routes

```rust
Router::new()
    .route("/", get(public_home))           // Anyone
    .route("/about", get(public_about))     // Anyone
    .route("/dashboard", get(dashboard))    // Auth required
    .route("/profile", get(profile))        // Auth required
    .layer(auth_layer)
```

### Optional Auth Display

```rust
async fn home(OptionalIdToken(token): OptionalIdToken) -> Html<String> {
    let links = if token.is_some() {
        r#"<a href="/dashboard">Dashboard</a> | <form method="post" action="/auth/logout" style="display:inline"><button type="submit">Logout</button></form>"#
    } else {
        r#"<a href="/auth">Login</a>"#
    };
    Html(format!("<html><body>{}</body></html>", links))
}
```

### Error Handling

```rust
match config.build() {
    Ok(cfg) => cfg,
    Err(Error::MissingPatameter(param)) => {
        panic!("Missing config: {}", param);
    }
    Err(e) => {
        panic!("Config error: {:?}", e);
    }
}
```

## Debugging Tips

### Enable Logging

```toml
[dependencies]
tracing = "0.1"
tracing-subscriber = "0.3"
```

```rust
tracing_subscriber::fmt::init();
```

### Check Session, ID Token, Access Token, and Refresh Token (Optional Fields)

```rust
async fn debug(session: AuthSession) -> String {
    let now = time::OffsetDateTime::now_utc();
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    let is_expired = session.expires
        .map(|e| e <= now)
        .unwrap_or(false);
    let scope = session.scope.as_deref().unwrap_or("(none)");

    format!(
        "Session Debug:\n\
         Token Type: {}\n\
         Expires: {}\n\
         Current Time: {}\n\
         Is Expired: {}\n\
         Scopes: {}\n\
         Has Refresh Token: {}\n\
         Access Token (first 20): {}\n\
         ID Token (first 20): {}",
        session.token_type,
        expires,
        now,
        is_expired,
        scope,
        session.refresh_token.is_some(),
        &session.access_token[..20.min(session.access_token.len())],
        session.id_token.as_deref().map(|t| &t[..20.min(t.len())]).unwrap_or("(none)")
    )
}
```

### Test OAuth Flow

1. Start server
2. Visit `http://localhost:8080/auth`
3. Should redirect to provider
4. After login, should redirect back to `/auth/callback`
5. Then redirect to original destination or home

### Test ID Token and Access Token Refresh

```rust
async fn test_refresh(session: AuthSession) -> String {
    // Wait for tokens to expire, then access again
    // The extractor will automatically refresh ID token and access token
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    format!(
        "Tokens expire: {}\n\
         Access token (first 20 chars): {}\n\
         ID token (first 20 chars): {}",
        expires,
        &session.access_token[..20.min(session.access_token.len())],
        session.id_token.as_deref().map(|t| &t[..20.min(t.len())]).unwrap_or("(none)")
    )
}
```

## Common Issues

| Issue                               | Solution                                                 |
| ----------------------------------- | -------------------------------------------------------- |
| "Missing parameter" error           | Check all required config is set                         |
| Session not persisting              | Verify Redis connection                                  |
| Redirect loop                       | Check redirect_uri matches provider                      |
| Token expired immediately           | Adjust session_max_age and token_max_age                 |
| CORS errors                         | Ensure redirect_uri is whitelisted in provider           |
| ID/access token refresh not working | Ensure 'offline_access' or equivalent scope is requested |
| Refresh token empty                 | Check provider returns refresh_token in response         |
| Frequent re-authentication          | Verify refresh tokens are being stored and used          |

## Feature Flags

| Feature | Default | Description |
|---------|---------|-------------|
| `server` | ✅ yes | Bundles Axum (no default features), `time`, `http`, `tower`, `tracing`, tokio (`rt`, `sync`; the application enables its own runtime features) (`axum-extra` and PKCE come with `authentication`). Required for HTTP servers. Omit for WASM targets. |
| `authentication` | ✅ yes | Core OAuth2/OIDC authentication layer (`AuthenticationLayer`, `AuthSession`, extractors) |
| `jwt` | ✅ yes | Standalone JWT Bearer token validation (`JwtLayer`, `JwtClaims`, `OptionalJwtClaims` need `server` too; without it only `OidcClaims` and `decode_jwt*`) |
| `reqwest-rustls-tls` | ✅ yes | rustls TLS backend for reqwest (default TLS). |
| `reqwest-native-tls` | ❌ no | System native-tls backend for reqwest. |
| `reqwest-native-tls-vendored` | ❌ no | Vendored native-tls backend for reqwest. |
| `moka-cache` | ✅ yes | In-memory L1 cache backed by Moka (`TwoTierAuthCache`) |
| `redis` | ❌ no | Redis L2 cache backend without TLS (`redis://`, `redis+unix://`) |
| `redis-rustls` | ❌ no | Redis L2 cache backend with rustls TLS (`rediss://`) |
| `redis-native-tls` | ❌ no | Redis L2 cache backend with native-tls (`rediss://`); mutually exclusive with `redis-rustls` |
| `sql-cache-sqlite` | ❌ no | SQLite L2 cache backend (via SQLx) |
| `sql-cache-postgres` | ❌ no | PostgreSQL L2 cache backend (via SQLx) |
| `sql-cache-mysql` | ❌ no | MySQL/MariaDB L2 cache backend (via SQLx) |
| `sql-cache-all` | ❌ no | All SQL backends (useful for testing) |
| `wasm` | ❌ no | JWT support without server-side Axum dependencies. Use instead of `default` for `wasm32-unknown-unknown` targets; configure any required `getrandom` backend in your final application. |

```toml
# Default features (server + authentication + jwt + moka-cache + reqwest-rustls-tls)
axum-oidc-client = "0.8"

# Add Redis support
axum-oidc-client = { version = "0.8", features = ["redis"] }

# JWT only (no OAuth2 session layer): `server` is needed for JwtLayer and the extractors
axum-oidc-client = { version = "0.8", default-features = false, features = ["server", "jwt", "reqwest-rustls-tls"] }

# Authentication only (no JWT layer)
axum-oidc-client = { version = "0.8", default-features = false, features = ["server", "authentication", "moka-cache", "reqwest-rustls-tls"] }

# WASM target (no server feature)
axum-oidc-client = { version = "0.8", default-features = false, features = ["wasm", "reqwest-rustls-tls"] }
```

## Testing

```bash
# Run tests
cargo test

# Run with features
cargo test --features redis

# Run the example (a workspace member under examples/, not a root example target).
# From the repository root:
cargo run -p axum-www-server -- \
  --client-id YOUR_ID \
  --client-secret YOUR_SECRET
# or: cd examples/www-server && cargo run -- --client-id YOUR_ID --client-secret YOUR_SECRET
```

## Generate Secrets

```bash
# Cookie key (64 bytes base64)
openssl rand -base64 64

# Cookie key (32 bytes hex)
openssl rand -hex 32
```

## Reference Links

- [Full Documentation](https://docs.rs/axum-oidc-client)
- [Examples](https://github.com/RedSoftwareSystems/axum-oidc-client/tree/main/examples/)
- [OAuth 2.0 RFC](https://tools.ietf.org/html/rfc6749)
- [PKCE RFC](https://tools.ietf.org/html/rfc7636)
- [OpenID Connect](https://openid.net/connect/)

---

**Version:** 0.8.0  
**Last Updated:** 2026-11-29
