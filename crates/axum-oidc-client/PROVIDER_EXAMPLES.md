# OAuth Provider Configuration Examples

This document provides complete configuration examples for popular OAuth2/OIDC providers with `axum-oidc-client`.

## Table of Contents

- [Google](#google)
- [GitHub](#github)
- [Keycloak](#keycloak)
- [Microsoft Azure AD](#microsoft-azure-ad)
- [Okta](#okta)
- [Auth0](#auth0)
- [Rauthy](#rauthy)
- [Slack](#slack)
- [Client authentication method](#client-authentication-method)
- [Understanding OIDC Logout](#understanding-oidc-logout)
- [Choosing the Right Logout Handler](#choosing-the-right-logout-handler)

## Client authentication method

By default the library authenticates at the token endpoint with
`client_secret_basic` (RFC 6749 §2.3.1). Some providers only accept
`client_secret_post`, where `client_id` and `client_secret` travel in the
request body:

- **Apple** advertises `client_secret_post` only. `with_issuer` selects it
automatically from the discovery document.
- **LinkedIn** does not advertise `token_endpoint_auth_methods_supported` but
documents `client_secret_post`; set it explicitly.

```rust
use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;
use axum_oidc_client::authentication::ClientAuthMethod;

let config = OAuthConfigurationBuilder::default()
    // ... other config
    .with_client_auth_method(ClientAuthMethod::SecretPost)
    .build()?;
```

An explicit `with_client_auth_method` always wins over the discovery document.

## Google

**OIDC Support:** Partial (OAuth2 with OpenID Connect for authentication)  
**Logout Support:** ❌ Does not support OIDC RP-Initiated Logout  
**Recommended Handler:** `DefaultLogoutHandler`

### Configuration

```rust
use axum_oidc_client::{
    auth::AuthenticationLayer,
    auth_builder::OAuthConfigurationBuilder,
    logout::handle_default_logout::DefaultLogoutHandler,
};
use std::sync::Arc;

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint("https://accounts.google.com/o/oauth2/auth")
    .with_token_endpoint("https://oauth2.googleapis.com/token")
    .with_client_id("your-client-id.apps.googleusercontent.com")
    .with_client_secret("your-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["openid", "email", "profile"])
    .with_extra_auth_params(vec![("access_type", "offline"), ("prompt", "consent")]) // refresh token
    .with_session_max_age(1800)
    // Note: Do NOT set end_session_endpoint for Google
    .build()?;

// Use DefaultLogoutHandler since Google doesn't support OIDC logout
let logout_handler = Arc::new(DefaultLogoutHandler);

// cache: requires `moka-cache` feature (enabled by default) or `redis` feature
// Example: L1-only in-memory cache
// let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> = Arc::new(
//     axum_oidc_client::cache::TwoTierAuthCache::new(
//         None, axum_oidc_client::cache::config::TwoTierCacheConfig::default()
//     ).expect("failed to build cache")
// );
let auth_layer = AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?;
```

### Environment Variables

```bash
# .env
OAUTH_AUTHORIZATION_ENDPOINT=https://accounts.google.com/o/oauth2/auth
OAUTH_TOKEN_ENDPOINT=https://oauth2.googleapis.com/token
OAUTH_CLIENT_ID=your-client-id.apps.googleusercontent.com
OAUTH_CLIENT_SECRET=your-client-secret
OAUTH_REDIRECT_URI=http://localhost:8080/auth/callback
OAUTH_SCOPES=openid,email,profile
PRIVATE_COOKIE_KEY=your-secret-key-at-least-32-bytes-long
OAUTH_EXTRA_AUTH_PARAMS=access_type=offline&prompt=consent
# Do NOT set OAUTH_END_SESSION_ENDPOINT for Google
```

### Setting Up Google OAuth

1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Create a new project or select existing
3. Enable Google+ API
4. Go to "Credentials" → "Create Credentials" → "OAuth 2.0 Client ID"
5. Set application type to "Web application"
6. Add authorized redirect URI: `http://localhost:8080/auth/callback`
7. Copy Client ID and Client Secret

---

## GitHub

**OIDC Support:** ❌ OAuth2 only  
**Logout Support:** ❌ Does not support OIDC logout  
**Recommended Handler:** `DefaultLogoutHandler`

### Configuration

```rust
use axum_oidc_client::{
    auth::AuthenticationLayer,
    auth_builder::OAuthConfigurationBuilder,
    logout::handle_default_logout::DefaultLogoutHandler,
};
use std::sync::Arc;

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint("https://github.com/login/oauth/authorize")
    .with_token_endpoint("https://github.com/login/oauth/access_token")
    .with_client_id("your-github-client-id")
    .with_client_secret("your-github-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["read:user", "user:email"])
    // GitHub is plain OAuth2: no ID token, so session.id_token is None
    .with_session_max_age(1800)
    // Note: GitHub doesn't support OIDC logout
    .build()?;

// Use DefaultLogoutHandler since GitHub doesn't support OIDC logout
let logout_handler = Arc::new(DefaultLogoutHandler);

// cache: requires `moka-cache` feature (enabled by default) or `redis` feature
// Example: L1-only in-memory cache
// let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> = Arc::new(
//     axum_oidc_client::cache::TwoTierAuthCache::new(
//         None, axum_oidc_client::cache::config::TwoTierCacheConfig::default()
//     ).expect("failed to build cache")
// );
let auth_layer = AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?;
```

### Environment Variables

```bash
# .env
OAUTH_AUTHORIZATION_ENDPOINT=https://github.com/login/oauth/authorize
OAUTH_TOKEN_ENDPOINT=https://github.com/login/oauth/access_token
OAUTH_CLIENT_ID=your-github-client-id
OAUTH_CLIENT_SECRET=your-github-client-secret
OAUTH_REDIRECT_URI=http://localhost:8080/auth/callback
OAUTH_SCOPES=read:user,user:email
PRIVATE_COOKIE_KEY=your-secret-key-at-least-32-bytes-long
# Do NOT set OAUTH_END_SESSION_ENDPOINT for GitHub
```

### Setting Up GitHub OAuth

1. Go to [GitHub Developer Settings](https://github.com/settings/developers)
2. Click "New OAuth App"
3. Fill in application details
4. Set Authorization callback URL: `http://localhost:8080/auth/callback`
5. Click "Register application"
6. Copy Client ID and generate Client Secret

---

## Keycloak

**OIDC Support:** ✅ Full OpenID Connect support  
**Logout Support:** ✅ Supports OIDC RP-Initiated Logout  
**Recommended Handler:** `OidcLogoutHandler`

### Configuration

```rust
use axum_oidc_client::{
    auth::AuthenticationLayer,
    auth_builder::OAuthConfigurationBuilder,
    logout::handle_oidc_logout::OidcLogoutHandler,
};
use std::sync::Arc;

let realm = "your-realm";
let keycloak_url = "https://keycloak.example.com";

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint(&format!(
        "{}/realms/{}/protocol/openid-connect/auth",
        keycloak_url, realm
    ))
    .with_token_endpoint(&format!(
        "{}/realms/{}/protocol/openid-connect/token",
        keycloak_url, realm
    ))
    .with_end_session_endpoint(&format!(
        "{}/realms/{}/protocol/openid-connect/logout",
        keycloak_url, realm
    ))
    .with_client_id("your-client-id")
    .with_client_secret("your-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["openid", "email", "profile"])
    .with_session_max_age(1800)
    .build()?;

// Use OidcLogoutHandler for proper logout with Keycloak
let logout_handler = Arc::new(OidcLogoutHandler::new(&format!(
    "{}/realms/{}/protocol/openid-connect/logout",
    keycloak_url, realm
)));

// cache: requires `moka-cache` feature (enabled by default) or `redis` feature
// Example: L1-only in-memory cache
// let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> = Arc::new(
//     axum_oidc_client::cache::TwoTierAuthCache::new(
//         None, axum_oidc_client::cache::config::TwoTierCacheConfig::default()
//     ).expect("failed to build cache")
// );
let auth_layer = AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?;
```

### Environment Variables

```bash
# .env
KEYCLOAK_URL=https://keycloak.example.com
KEYCLOAK_REALM=your-realm

OAUTH_AUTHORIZATION_ENDPOINT=${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/auth
OAUTH_TOKEN_ENDPOINT=${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/token
OAUTH_END_SESSION_ENDPOINT=${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/logout
OAUTH_CLIENT_ID=your-client-id
OAUTH_CLIENT_SECRET=your-client-secret
OAUTH_REDIRECT_URI=http://localhost:8080/auth/callback
POST_LOGOUT_REDIRECT_URI=http://localhost:8080
OAUTH_SCOPES=openid,email,profile
PRIVATE_COOKIE_KEY=your-secret-key-at-least-32-bytes-long
```

### Setting Up Keycloak

1. Access Keycloak Admin Console
2. Select or create a realm
3. Go to "Clients" → "Create"
4. Set Client ID
5. Set Client Protocol to "openid-connect"
6. Set Access Type to "confidential"
7. Add Valid Redirect URIs: `http://localhost:8080/auth/callback`
8. Add Valid Post Logout Redirect URIs: `http://localhost:8080`
9. Save and copy the Client Secret from "Credentials" tab

---

## Microsoft Azure AD

Microsoft Entra ID (formerly Azure AD). See [Autodiscovery and issuer validation](#autodiscovery-with_issuer-and-issuer-validation)
before using `with_issuer` with Entra: multi-tenant authorities cannot be auto-discovered.

**OIDC Support:** ✅ Full OpenID Connect support  
**Logout Support:** ✅ Supports OIDC logout  
**Recommended Handler:** `OidcLogoutHandler`

### Configuration

```rust
use axum_oidc_client::{
    auth::AuthenticationLayer,
    auth_builder::OAuthConfigurationBuilder,
    logout::handle_oidc_logout::OidcLogoutHandler,
};
use std::sync::Arc;

// "common", "organizations", "consumers", or your tenant ID. For a single tenant you can
// instead use `.with_issuer("https://login.microsoftonline.com/<tenant-id>/v2.0").await?`
// (see "Autodiscovery and issuer validation" below).
let tenant = "common";

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint(&format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/authorize",
        tenant
    ))
    .with_token_endpoint(&format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
        tenant
    ))
    .with_end_session_endpoint(&format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/logout",
        tenant
    ))
    .with_client_id("your-application-client-id")
    .with_client_secret("your-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["openid", "email", "profile"])
    .with_session_max_age(1800)
    .build()?;

// Use OidcLogoutHandler for proper logout with Azure AD
let logout_handler = Arc::new(OidcLogoutHandler::new(&format!(
    "https://login.microsoftonline.com/{}/oauth2/v2.0/logout",
    tenant
)));

// cache: requires `moka-cache` feature (enabled by default) or `redis` feature
// Example: L1-only in-memory cache
// let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> = Arc::new(
//     axum_oidc_client::cache::TwoTierAuthCache::new(
//         None, axum_oidc_client::cache::config::TwoTierCacheConfig::default()
//     ).expect("failed to build cache")
// );
let auth_layer = AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?;
```

### Environment Variables

```bash
# .env
AZURE_TENANT=common  # or your tenant ID

OAUTH_AUTHORIZATION_ENDPOINT=https://login.microsoftonline.com/${AZURE_TENANT}/oauth2/v2.0/authorize
OAUTH_TOKEN_ENDPOINT=https://login.microsoftonline.com/${AZURE_TENANT}/oauth2/v2.0/token
OAUTH_END_SESSION_ENDPOINT=https://login.microsoftonline.com/${AZURE_TENANT}/oauth2/v2.0/logout
OAUTH_CLIENT_ID=your-application-client-id
OAUTH_CLIENT_SECRET=your-client-secret
OAUTH_REDIRECT_URI=http://localhost:8080/auth/callback
POST_LOGOUT_REDIRECT_URI=http://localhost:8080
OAUTH_SCOPES=openid,email,profile
PRIVATE_COOKIE_KEY=your-secret-key-at-least-32-bytes-long
```

### Autodiscovery (`with_issuer`) and issuer validation

`with_issuer` checks that the discovery document declares exactly the issuer it was fetched from
(OpenID Connect Discovery §4.3; a trailing `/` difference is tolerated) and fails otherwise with
an error naming both values. With Microsoft Entra ID this depends on the authority you use:

| Authority (`https://login.microsoftonline.com/{tenant}/v2.0`) | `with_issuer` | What to do |
|---|---|---|
| Tenant ID (GUID), e.g. `.../72f988bf-…/v2.0` | ✅ Works | Use it: endpoints, logout endpoint and the expected ID-token issuer are all discovered. |
| Tenant domain, e.g. `.../contoso.onmicrosoft.com/v2.0` | ⚠️ May fail | The document's issuer is expected to name the tenant **ID**, not the domain, so the check fails. Use the tenant ID (shown in the error message, or in the portal under *Overview → Tenant ID*). |
| `common`, `organizations` | ❌ Fails | These documents declare a *template* issuer, `https://login.microsoftonline.com/{tenantid}/v2.0`, with a literal `{tenantid}` placeholder ([Microsoft docs](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens)). Configure the endpoints manually (below). |
| `consumers` | ⚠️ Not documented | Microsoft does not document the issuer of this document. If `with_issuer` fails, configure the endpoints manually. |

**Multi-tenant login (`common` / `organizations`).** Configure the endpoints explicitly, as in the
[Configuration](#configuration-3) example above, and do **not** call `with_expected_issuer`: the
ID token's `iss` is `https://login.microsoftonline.com/{tid}/v2.0` for the user's own tenant, so no
single expected value fits. The callback still checks the ID token's `aud`, `exp` and `nonce`. If
only some tenants may sign in, enforce it yourself: read the `tid` claim of the session's ID token
(for example with `jwt::decode_jwt_unverified`; the token came straight from the token endpoint
over TLS) and compare it with your allow-list before granting access.

**Validating access tokens in an API (`JwtLayer`).**

- **Single tenant:** `JwtConfigurationBuilder::with_issuer("https://login.microsoftonline.com/<tenant-id>/v2.0")`
  plus `with_audience(vec!["<api-application-id>"])`. The discovered issuer is the **v2.0** one, so
  the API must receive v2.0 access tokens: set `"requestedAccessTokenVersion": 2` in the API's app
  manifest. With `null` or `1` Entra issues v1.0 tokens, whose `iss` is
  `https://sts.windows.net/<tenant-id>/`, and every token is rejected. Microsoft can issue either
  token version from either endpoint version, so the endpoint the client uses does not decide this.
- **Multi-tenant:** discovery fails for the reason above. Use the shared key set and choose how to
  check the issuer:

  ```rust
  use axum_oidc_client::jwt::{Algorithm, JwtConfigurationBuilder, OidcClaims};

  let builder = JwtConfigurationBuilder::<OidcClaims>::new()
      .with_algorithm(Algorithm::RS256)
      .with_jwks_uri("https://login.microsoftonline.com/common/discovery/v2.0/keys")
      .await?
      .with_audience(vec!["<api-application-id>".to_string()]);

  // One known tenant:
  let config = builder.with_expected_issuer("https://login.microsoftonline.com/<tenant-id>/v2.0").build()?;

  // Any tenant: skip the library check, then (as Microsoft recommends) verify in your handler
  // that `tid` is a GUID you accept and that `iss == format!("https://login.microsoftonline.com/{tid}/v2.0")`.
  // let config = builder.with_insecure_skip_issuer_validation().build()?;
  ```

  Entra signs tokens for **all** applications with the same keys, so never skip the audience
  check, and only skip the issuer check if your handler checks `tid` / `iss` itself.
- **Microsoft Graph tokens:** access tokens issued for Microsoft Graph (or other Microsoft APIs)
  are not meant to be validated by your application and may not even be JWTs. Only validate
  tokens whose `aud` is your own API.

### Setting Up Azure AD

1. Go to [Azure Portal](https://portal.azure.com/)
2. Navigate to "Azure Active Directory" → "App registrations"
3. Click "New registration"
4. Set name and supported account types
5. Add Redirect URI: `http://localhost:8080/auth/callback`
6. Click "Register"
7. Go to "Certificates & secrets" → "New client secret"
8. Copy the Client Secret value
9. Go to "Authentication" → "Logout URL" → Add `http://localhost:8080`

---

## Okta

**OIDC Support:** ✅ Full OpenID Connect support  
**Logout Support:** ✅ Supports OIDC RP-Initiated Logout  
**Recommended Handler:** `OidcLogoutHandler`

### Configuration

```rust
use axum_oidc_client::{
    auth::AuthenticationLayer,
    auth_builder::OAuthConfigurationBuilder,
    logout::handle_oidc_logout::OidcLogoutHandler,
};
use std::sync::Arc;

let okta_domain = "your-domain.okta.com"; // or your custom domain

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint(&format!(
        "https://{}/oauth2/default/v1/authorize",
        okta_domain
    ))
    .with_token_endpoint(&format!(
        "https://{}/oauth2/default/v1/token",
        okta_domain
    ))
    .with_end_session_endpoint(&format!(
        "https://{}/oauth2/default/v1/logout",
        okta_domain
    ))
    .with_client_id("your-okta-client-id")
    .with_client_secret("your-okta-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["openid", "email", "profile"])
    .with_session_max_age(1800)
    .build()?;

// Use OidcLogoutHandler for proper logout with Okta
let logout_handler = Arc::new(OidcLogoutHandler::new(&format!(
    "https://{}/oauth2/default/v1/logout",
    okta_domain
)));

// cache: requires `moka-cache` feature (enabled by default) or `redis` feature
// Example: L1-only in-memory cache
// let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> = Arc::new(
//     axum_oidc_client::cache::TwoTierAuthCache::new(
//         None, axum_oidc_client::cache::config::TwoTierCacheConfig::default()
//     ).expect("failed to build cache")
// );
let auth_layer = AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?;
```

### Environment Variables

```bash
# .env
OKTA_DOMAIN=your-domain.okta.com

OAUTH_AUTHORIZATION_ENDPOINT=https://${OKTA_DOMAIN}/oauth2/default/v1/authorize
OAUTH_TOKEN_ENDPOINT=https://${OKTA_DOMAIN}/oauth2/default/v1/token
OAUTH_END_SESSION_ENDPOINT=https://${OKTA_DOMAIN}/oauth2/default/v1/logout
OAUTH_CLIENT_ID=your-okta-client-id
OAUTH_CLIENT_SECRET=your-okta-client-secret
OAUTH_REDIRECT_URI=http://localhost:8080/auth/callback
POST_LOGOUT_REDIRECT_URI=http://localhost:8080
OAUTH_SCOPES=openid,email,profile
PRIVATE_COOKIE_KEY=your-secret-key-at-least-32-bytes-long
```

### Setting Up Okta

1. Go to [Okta Developer Console](https://developer.okta.com/)
2. Navigate to "Applications" → "Create App Integration"
3. Choose "OIDC - OpenID Connect"
4. Choose "Web Application"
5. Set Sign-in redirect URIs: `http://localhost:8080/auth/callback`
6. Set Sign-out redirect URIs: `http://localhost:8080`
7. Save and copy Client ID and Client Secret

---

## Auth0

**OIDC Support:** ✅ Full OpenID Connect support  
**Logout Support:** ✅ Supports OIDC logout  
**Recommended Handler:** `OidcLogoutHandler`

### Configuration

```rust
use axum_oidc_client::{
    auth::AuthenticationLayer,
    auth_builder::OAuthConfigurationBuilder,
    logout::handle_oidc_logout::OidcLogoutHandler,
};
use std::sync::Arc;

let auth0_domain = "your-tenant.auth0.com"; // or your custom domain

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint(&format!(
        "https://{}/authorize",
        auth0_domain
    ))
    .with_token_endpoint(&format!(
        "https://{}/oauth/token",
        auth0_domain
    ))
    .with_end_session_endpoint(&format!(
        "https://{}/v2/logout",
        auth0_domain
    ))
    .with_client_id("your-auth0-client-id")
    .with_client_secret("your-auth0-client-secret")
    .with_audience("https://api.example.com") // Optional: Auth0 API Identifier
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["openid", "email", "profile"])
    .with_session_max_age(1800)
    .build()?;

// Use OidcLogoutHandler for proper logout with Auth0
let logout_handler = Arc::new(OidcLogoutHandler::new(&format!(
    "https://{}/v2/logout",
    auth0_domain
)));

// cache: requires `moka-cache` feature (enabled by default) or `redis` feature
// Example: L1-only in-memory cache
// let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> = Arc::new(
//     axum_oidc_client::cache::TwoTierAuthCache::new(
//         None, axum_oidc_client::cache::config::TwoTierCacheConfig::default()
//     ).expect("failed to build cache")
// );
let auth_layer = AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?;
```

### Environment Variables

```bash
# .env
AUTH0_DOMAIN=your-tenant.auth0.com

OAUTH_AUTHORIZATION_ENDPOINT=https://${AUTH0_DOMAIN}/authorize
OAUTH_TOKEN_ENDPOINT=https://${AUTH0_DOMAIN}/oauth/token
OAUTH_END_SESSION_ENDPOINT=https://${AUTH0_DOMAIN}/v2/logout
OAUTH_CLIENT_ID=your-auth0-client-id
OAUTH_CLIENT_SECRET=your-auth0-client-secret
OAUTH_AUDIENCE=https://api.example.com
OAUTH_REDIRECT_URI=http://localhost:8080/auth/callback
POST_LOGOUT_REDIRECT_URI=http://localhost:8080
OAUTH_SCOPES=openid,email,profile
PRIVATE_COOKIE_KEY=your-secret-key-at-least-32-bytes-long
```

### Setting Up Auth0

1. Go to [Auth0 Dashboard](https://manage.auth0.com/)
2. Navigate to "Applications" → "Create Application"
3. Choose "Regular Web Applications"
4. Go to "Settings" tab
5. Add Allowed Callback URLs: `http://localhost:8080/auth/callback`
6. Add Allowed Logout URLs: `http://localhost:8080`
7. Copy Domain, Client ID, and Client Secret
8. If you need access tokens for a custom API, set `OAUTH_AUDIENCE` to that API's Auth0 Identifier and pass it with `with_audience(...)`

---

## Rauthy

**OIDC Support:** ✅ Full OpenID Connect support (discovery, PKCE `S256`, EdDSA or RSA-signed tokens)  
**Logout Support:** ✅ Supports OIDC RP-Initiated Logout (`end_session_endpoint`)  
**Recommended Handler:** `OidcLogoutHandler::from_discovery()`

[Rauthy](https://github.com/sebadob/rauthy) is a self-hosted OIDC provider. The devcontainer runs one at
`https://rauthy.localhost:8443` with a `demo` client (see `.devcontainer/README.md`), which the examples use
through `examples/.env.rauthy.example`.

### Configuration

The issuer ends in `/auth/v1/`; discovery fills in the authorization, token and end-session endpoints.

```rust
use axum_oidc_client::{
    auth::AuthenticationLayer,
    auth_builder::OAuthConfigurationBuilder,
    logout::handle_oidc_logout::OidcLogoutHandler,
};
use std::sync::Arc;

let config = OAuthConfigurationBuilder::default()
    // Local development only (e.g. the devcontainer Rauthy, which uses a
    // self-signed certificate). Must come before `with_issuer`.
    // .with_danger_accept_invalid_certs(true)
    .with_issuer("https://rauthy.example.com/auth/v1/").await?
    .with_client_id("your-client-id")
    .with_client_secret("your-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["openid", "email", "profile"])
    .with_session_max_age(1800)
    .build()?;

// Logs the user out at Rauthy too, using the discovered end_session_endpoint.
let logout_handler = Arc::new(OidcLogoutHandler::from_discovery());

// cache: requires `moka-cache` feature (enabled by default) or `redis` feature
let auth_layer = AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?;
```

Validating Rauthy access tokens with `JwtLayer` (the `api-server` example): Rauthy signs with EdDSA (Ed25519)
by default, so select it on the JWT builder.

```rust
use axum_oidc_client::jwt::{Algorithm, JwtConfigurationBuilder, OidcClaims};

let jwt_config = JwtConfigurationBuilder::<OidcClaims>::new()
    .with_issuer("https://rauthy.example.com/auth/v1/").await?
    .with_algorithm(Algorithm::EdDSA)
    .with_audience(vec!["your-client-id".to_string()])
    .build()?;
```

### Environment Variables

```bash
# .env.local (see examples/.env.rauthy.example for the devcontainer instance)
OAUTH_ISSUER=https://rauthy.example.com/auth/v1/
OAUTH_CLIENT_ID=your-client-id
OAUTH_CLIENT_SECRET=your-client-secret
OAUTH_REDIRECT_URI=http://localhost:8080/auth/callback
POST_LOGOUT_REDIRECT_URI=http://localhost:8080
OAUTH_SCOPES=openid,email,profile
OAUTH_ALGORITHM=EdDSA            # api-server
PRIVATE_COOKIE_KEY=your-secret-key-at-least-32-bytes-long
```

### Setting Up Rauthy

1. Open the Rauthy admin UI (`/auth/v1/admin`)
2. Go to "Clients" → "Add Client" and set the Client ID
3. Make it confidential and add the redirect URI `http://localhost:8080/auth/callback` and the post-logout
   redirect URI. Register exactly the value you configure with `with_post_logout_redirect_uri` /
   `POST_LOGOUT_REDIRECT_URI` (the devcontainer client registers `http://localhost:8080/`, with the
   trailing slash, which `examples/.env.rauthy.example` uses)
4. Enable the `authorization_code` flow, and the `refresh_token` flow if sessions should be refreshed (Rauthy
   issues refresh tokens to clients with that flow; it has no `offline_access` scope)
5. Allow the `S256` PKCE challenge
6. Copy the client secret

**Refresh token errors:** Rauthy's token endpoint error bodies are `{"timestamp":…,"error":"…","message":"…"}`.
Rauthy 0.38 answers a refresh token it rejects (used before its `nbf`, or malformed) with `400`
`{"error":"invalid_grant", …}`; Rauthy 0.37 answered a rotated or revoked token with `404` `NotFound`, and an
expired one with `401` `JwtToken` / `403` `Forbidden`. The library treats any `4xx` answer to a refresh as a
dead refresh token (see `TOKEN_REFRESH.md`), so all of these log the user out as intended. Note that Rauthy
also answers a wrong client secret with `401` `Unauthorized` (no RFC `invalid_client` code), and an unknown
client with `404` `NotFound`, which therefore log users out too.

**Do not set `token_max_age` below Rauthy's refresh-token start.** Since Rauthy 0.38.1 a refresh token is
valid from `min(access token exp − 150 s, iat + 70 % of the access token lifetime)` (the `demo` client:
1800 s tokens, valid from 1260 s). Using it earlier, which is what a short `token_max_age` does, revokes the
refresh token and the session, and the user is logged out. Leave `token_max_age` unset so the library refreshes
at the provider's `expires_in`.

---

## Slack

**OIDC Support:** ✅ OpenID Connect ("Sign in with Slack": discovery, RS256 ID tokens, `nonce`)  
**Logout Support:** ❌ No OIDC logout (no `end_session_endpoint`)  
**Recommended Handler:** `DefaultLogoutHandler`

### Configuration

The issuer is `https://slack.com`; discovery fills in the authorization endpoint
(`https://slack.com/openid/connect/authorize`), the token endpoint
(`https://slack.com/api/openid.connect.token`) and the JWKS. Slack supports only the `openid`, `profile` and
`email` scopes.

```rust
use axum_oidc_client::{
    auth::AuthenticationLayer,
    auth_builder::OAuthConfigurationBuilder,
    logout::handle_default_logout::DefaultLogoutHandler,
};
use std::sync::Arc;

let config = OAuthConfigurationBuilder::default()
    .with_issuer("https://slack.com").await?
    .with_client_id("your-slack-client-id")
    .with_client_secret("your-slack-client-secret")
    .with_redirect_uri("https://app.example.com/auth/callback")
    .with_post_logout_redirect_uri("https://app.example.com")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_scopes(vec!["openid", "email", "profile"])
    .with_session_max_age(1800)
    // Note: Slack doesn't support OIDC logout
    .build()?;

// Use DefaultLogoutHandler since Slack doesn't support OIDC logout
let logout_handler = Arc::new(DefaultLogoutHandler);

// cache: requires `moka-cache` feature (enabled by default) or `redis` feature
let auth_layer = AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?;
```

### Environment Variables

```bash
# .env.local (see examples/.env.slack.example)
OAUTH_ISSUER=https://slack.com
OAUTH_CLIENT_ID=your-slack-client-id
OAUTH_CLIENT_SECRET=your-slack-client-secret
OAUTH_REDIRECT_URI=https://app.example.com/auth/callback
POST_LOGOUT_REDIRECT_URI=https://app.example.com
OAUTH_SCOPES=openid,email,profile
PRIVATE_COOKIE_KEY=your-secret-key-at-least-32-bytes-long
# Do NOT set OAUTH_END_SESSION_ENDPOINT for Slack
```

### Setting Up Sign in with Slack

1. Go to [Slack API: Your Apps](https://api.slack.com/apps) and create an app
2. Under "OAuth & Permissions", add the redirect URL (`https://app.example.com/auth/callback`). The redirect
   URI sent at login must match it exactly or be a subdirectory of it. Slack may refuse plain `http` redirect
   URLs; for local development, use an HTTPS tunnel
3. Copy the Client ID and Client Secret from "Basic Information". The `openid`, `email` and `profile` scopes
   are requested at login; no bot scopes are needed

**Things to know:**

- **Tokens and refresh:** without token rotation Slack's access tokens never expire and no refresh token is
  issued, so the session simply lives for `with_session_max_age`. With token rotation enabled on the app,
  access tokens expire after 12 hours (Slack's token rotation guide) and are refreshed with `grant_type=refresh_token` at the same token
  endpoint. Token rotation cannot be turned off once enabled.
- **Access tokens are not JWTs:** Slack's access tokens (`xoxp-…`) are opaque, so `JwtLayer` cannot validate
  them (the `api-server` example does not work with Slack). The ID token is a JWT and is validated at login.
- **Errors arrive with `200`:** Slack's token endpoint answers errors with `200 OK` and
  `{"ok":false,"error":"<code>"}`. The library treats `invalid_code`, `invalid_code_verifier`, `invalid_grant`,
  `invalid_refresh_token`, `token_revoked` and `token_expired` as a dead code or refresh token (login: `400`,
  start again; refresh: the session is dropped, `401`), and every other code — wrong credentials
  (`invalid_client_id`, `bad_client_secret`, `bad_redirect_uri`, …) and temporary errors (`ratelimited`,
  `internal_error`, …) — as a provider failure (`502`, the session is kept). See `TOKEN_REFRESH.md`.
- **Client authentication and PKCE:** the discovery document lists `client_secret_basic`, which the library
  uses. The library always sends a PKCE `S256` challenge and verifier; Slack's token method accepts
  `code_verifier`, but this has not been tested against Slack itself. Do not enable Slack's "PKCE" app
  setting for a server-side app: it turns the app into a public client permanently.

---

## Understanding OIDC Logout

### What is OIDC RP-Initiated Logout?

OIDC RP-Initiated Logout (also called "logout endpoint") is an OpenID Connect specification that allows your application (the Relying Party) to:

1. End the user's session at the identity provider
2. Ensure single logout across multiple applications
3. Redirect users back to your application after logout

### How It Works

1. User clicks logout in your app
2. Your app clears local session
3. Your app redirects to provider's `end_session_endpoint` with:
   - `id_token_hint` - The user's ID token
   - `post_logout_redirect_uri` - Where to redirect after logout
4. Provider ends the user's session
5. Provider redirects back to your `post_logout_redirect_uri`

### Providers Without OIDC Logout

Some providers (Google, GitHub) don't implement OIDC logout because:

- **Google**: Uses OAuth2 for authentication but doesn't support logout endpoint
- **GitHub**: Only implements OAuth2, not full OpenID Connect

For these providers, use `DefaultLogoutHandler` which:
- Clears the local session
- Invalidates the cache
- Redirects to your specified URI
- Does NOT notify the provider (provider session remains active)

---

## Choosing the Right Logout Handler

### Use `DefaultLogoutHandler` when:

- ✅ Provider doesn't support OIDC logout (Google, GitHub)
- ✅ You only need to clear local session
- ✅ You're implementing custom logout logic
- ✅ Provider is OAuth2 only (not OIDC)

```rust
use axum_oidc_client::logout::handle_default_logout::DefaultLogoutHandler;

let logout_handler = Arc::new(DefaultLogoutHandler);
```

**Behavior:**
1. Removes session cookie
2. Deletes session from cache
3. Redirects to `post_logout_redirect_uri`
4. Provider session remains active (user may still be logged in at provider)

### Use `OidcLogoutHandler` when:

- ✅ Provider supports OIDC RP-Initiated Logout (Keycloak, Azure AD, Okta, Auth0, Rauthy)
- ✅ You need to end the session at the provider
- ✅ You want single logout across multiple applications
- ✅ You need complete logout from the identity provider

```rust
use axum_oidc_client::logout::handle_oidc_logout::OidcLogoutHandler;

let logout_handler = Arc::new(OidcLogoutHandler::new(
    "https://provider.com/oidc/logout"
));
```

**Behavior:**
1. Removes session cookie
2. Deletes session from cache
3. Redirects to provider's `end_session_endpoint` with `id_token_hint`
4. Provider ends user session
5. Provider redirects back to `post_logout_redirect_uri`

### Implement Custom `LogoutHandler` when:

- ✅ You need custom audit logging
- ✅ You want special redirect logic
- ✅ You need to call additional APIs during logout
- ✅ You want to notify multiple systems

See [README.md](README.md#logout) for implementation details.

---

## Provider Comparison Table

| Provider   | OAuth2 | OIDC | ID Token | Logout Endpoint | Recommended Handler    | Notes                              |
| ---------- | ------ | ---- | -------- | --------------- | ---------------------- | ---------------------------------- |
| Google     | ✅     | ⚠️   | ✅       | ❌              | `DefaultLogoutHandler` | Partial OIDC, no logout endpoint   |
| GitHub     | ✅     | ❌   | ❌       | ❌              | `DefaultLogoutHandler` | OAuth2 only                        |
| Keycloak   | ✅     | ✅   | ✅       | ✅              | `OidcLogoutHandler`    | Full OIDC support                  |
| Azure AD   | ✅     | ✅   | ✅       | ✅              | `OidcLogoutHandler`    | Full OIDC support                  |
| Okta       | ✅     | ✅   | ✅       | ✅              | `OidcLogoutHandler`    | Full OIDC support                  |
| Auth0      | ✅     | ✅   | ✅       | ✅              | `OidcLogoutHandler`    | Full OIDC support                  |
| AWS Cognito| ✅     | ✅   | ✅       | ✅              | `OidcLogoutHandler`    | Full OIDC support                  |
| GitLab     | ✅     | ✅   | ✅       | ✅              | `OidcLogoutHandler`    | Full OIDC support (self-hosted)    |
| Rauthy     | ✅     | ✅   | ✅       | ✅              | `OidcLogoutHandler`    | Full OIDC, EdDSA default (self-hosted) |
| Slack      | ✅     | ✅   | ✅       | ❌              | `DefaultLogoutHandler` | Sign in with Slack; errors sent with `200`; opaque access tokens |

---

## Additional Resources

- [OpenID Connect Specification](https://openid.net/specs/openid-connect-core-1_0.html)
- [OIDC RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
- [OAuth 2.0 RFC 6749](https://tools.ietf.org/html/rfc6749)
- [PKCE RFC 7636](https://tools.ietf.org/html/rfc7636)

---

**Version:** 0.3.0  
**Last Updated:** 2026-03-04
