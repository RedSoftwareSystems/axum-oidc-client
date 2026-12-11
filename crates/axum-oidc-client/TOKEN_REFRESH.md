# Automatic ID Token and Access Token Refresh Feature

Complete guide to automatic ID token and access token refresh in `axum-oidc-client`.

## Overview

The `axum-oidc-client` library provides **automatic ID token and access token refresh** functionality that transparently handles expired tokens without requiring any manual intervention in your application code. When you use the library's extractors, ID tokens and access tokens are automatically refreshed using the OAuth2 refresh token flow whenever they expire.

## How It Works

### The Refresh Process

When a request arrives at a protected route:

1. **Extraction** - The extractor retrieves the session from cache using the session cookie
2. **Expiration Check** - Inspects `session.expires`:
   - If `None` (no expiry info was available at session creation) → refresh is **skipped entirely**
   - If `Some(t)` and `t > now` → token is still valid, no refresh needed
   - If `Some(t)` and `t <= now` → token has expired, proceed to refresh
3. **Refresh Token Check** - Inspects `session.refresh_token`:
   - If `None` → cannot refresh; the extractor rejects with `401 Unauthorized`
   - If `Some(token)` → proceed with the refresh request
4. **Conditional Refresh** - If expired and refresh token present:
   - Sends POST request to the OAuth2 token endpoint
   - Includes the refresh token and client credentials
   - Receives new ID token, access token, and optionally a new expiration time from the provider
   - Updates `access_token`, `id_token`, and `expires` (recalculated as at login; `None`
     when the provider sends no `expires_in` and no `token_max_age` is set)
   - Updates `refresh_token` if the provider issues a new one (token rotation)
   - Saves the updated session back to cache
   - Runs in a background task that holds the per-session lock, so a refresh that has started
     completes and is saved even if the client disconnects (see [Concurrent Requests](#concurrent-requests))
5. **Handler Execution** - Your route handler receives the fresh, valid tokens

### Request Flow Diagram

```
┌─────────────┐
│   Request   │
└──────┬──────┘
       │
       ▼
┌─────────────────────┐
│ Extract Session ID  │
│  from Cookie Jar    │
└──────┬──────────────┘
       │
       ▼
┌─────────────────────┐
│ Retrieve Session    │
│   from Cache        │
└──────┬──────────────┘
       │
       ▼
┌──────────────────────────┐
│  Check expires field     │
│ (is Some and <= now?)    │
└──────┬───────────────────┘
       │
       ├─ None / Not expired ──────┐
       │                           │
       │ Some(t) and t <= now      ▼
       ▼                    ┌──────────────┐
┌─────────────────────┐     │ Return Fresh │
│ Check refresh_token │     │   Session    │
│ (is Some?)          │     └──────┬───────┘
└──────┬──────────────┘            │
       │                           │
       ├─ None ────────────────────┤
       │  (401 Unauthorized)       │
       │ Some(token)               │
       ▼                           │
┌─────────────────────┐            │
│ POST /token         │            │
│ grant_type=refresh  │            │
│ refresh_token=...   │            │
└──────┬──────────────┘            │
       │                           │
       ▼                           │
┌─────────────────────┐            │
│ Update Session      │            │
│ - access_token      │            │
│ - id_token          │            │
│ - expires           │            │
│   (recalculated)    │            │
└──────┬──────────────┘            │
       │                           │
       ▼                           │
┌─────────────────────┐            │
│ Save to Cache       │            │
└──────┬──────────────┘            │
       │                           │
       └───────────────────────────┘
                │
                ▼
         ┌──────────────┐
         │   Handler    │
         │  (receives   │
         │ fresh token) │
         └──────────────┘
```

## Supported Extractors

All of the following extractors support automatic ID token and access token refresh:

### Required Authentication Extractors

These extractors require authentication and reject the request with `401 Unauthorized` if the user is not logged in (they do not redirect; see [When Refresh Fails](#when-refresh-fails)):

- **`AuthSession`** - Full session with all token information (ID token and access token automatically refreshed if expired)
- **`AccessToken`** - Just the access token (automatically refreshed if expired)
- **`IdToken`** - Just the ID token (automatically refreshed if expired)

### Optional Authentication Extractors

These extractors work for both authenticated and unauthenticated users:

- **`OptionalAuthSession`** - Optional full session (ID token and access token automatically refreshed if expired when present)
- **`OptionalAccessToken`** - Optional access token (automatically refreshed if expired when present)
- **`OptionalIdToken`** - Optional ID token (automatically refreshed if expired when present)

## Usage Examples

### Example 1: Full Session with Auto-Refresh

```rust
use axum_oidc_client::auth_session::AuthSession;

async fn dashboard(session: AuthSession) -> String {
    // If ID token and access token were expired, they have already been refreshed
    // You always receive valid, fresh tokens
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    let scope = session.scope.as_deref().unwrap_or("(none)");
    format!(
        "Dashboard\n\
         Token Type: {}\n\
         Expires: {}\n\
         Scopes: {}",
        session.token_type,
        expires,
        scope
    )
}
```

### Example 2: Access Token Only

```rust
use axum_oidc_client::extractors::AccessToken;

async fn api_call(token: AccessToken) -> String {
    // Access token is automatically refreshed if it was expired
    // Safe to use for external API calls
    // Never log or echo the token itself
    format!("Making API call with a {}-byte access token", token.len())
}
```

### Example 3: Making External API Calls

```rust
use axum_oidc_client::extractors::AccessToken;
use reqwest::Client;

async fn fetch_user_data(token: AccessToken) -> Result<String, String> {
    let client = Client::new();

    // Access token is guaranteed to be fresh and valid (auto-refreshed if expired)
    let response = client
        .get("https://api.example.com/user/profile")
        .bearer_auth(&*token)
        .send()
        .await
        .map_err(|e| e.to_string())?;

    response.text().await.map_err(|e| e.to_string())
}
```

### Example 4: Optional Authentication

```rust
use axum_oidc_client::extractors::OptionalAccessToken;

async fn personalized_content(
    OptionalAccessToken(token): OptionalAccessToken
) -> String {
    match token {
        Some(access_token) => {
            // Access token is automatically refreshed if it was expired
            format!("Personalized content for authenticated user")
        }
        None => {
            format!("Public content")
        }
    }
}
```

## Configuration Requirements

### 1. Request Refresh Token Scope

To enable ID token and access token refresh, you must request the appropriate scope from your OAuth2 provider:

```rust
use axum_oidc_client::auth_builder::OAuthConfigurationBuilder;

let config = OAuthConfigurationBuilder::default()
    // ... other config ...
    .with_scopes(vec![
        "openid",
        "email",
        "profile",
        "offline_access"  // Required for refresh tokens on most providers
    ])
    .build()?;
```

#### Provider-Specific Scopes

**Most OAuth2 Providers (Keycloak, Auth0, Azure AD, etc.):**

```rust
.with_scopes(vec!["openid", "email", "offline_access"])
```

**Google:**

```rust
// Google issues a refresh token only with access_type=offline (and, after the
// first consent, prompt=consent). The library does not add them: set them yourself.
.with_scopes(vec!["openid", "email", "profile"])
.with_extra_auth_params(vec![("access_type", "offline"), ("prompt", "consent")])
```

**GitHub:**

```rust
// GitHub doesn't expire tokens by default, but supports refresh (GitHub Apps
// with expiring user tokens). Token errors arrive with `200` (see below).
.with_scopes(vec!["read:user", "user:email"])
```

### 2. Verify Provider Support

Ensure your OAuth2 provider supports refresh tokens. Check the provider's documentation:

- Does it support the `refresh_token` grant type?
- Does it return a `refresh_token` in the token response?
- What is the refresh token lifetime?

### 3. Configure Token Expiration

Set appropriate expiration times in your configuration:

```rust
let config = OAuthConfigurationBuilder::default()
    // ... other config ...
    .with_session_max_age(1800)     // Session valid for 1800 seconds (30 minutes)
    .with_token_max_age(300)      // Force token refresh after 5 minutes
    .build()?;
```

> **Warning — `token_max_age` and providers that restrict early refresh.** `token_max_age` makes the library
> refresh *before* the provider's own `expires_in`. Some providers reject a refresh token used that early.
> Rauthy 0.38.1+ does not accept a refresh token before `min(access token exp − 150 s, iat + 70 % of the access
> token lifetime)` (1260 s for a 1800 s access token); an early use is answered `400` `invalid_grant` ("Token is
> not valid yet") and revokes the refresh token, the access token **and the session**, so the user is logged
> out. With Rauthy, leave `token_max_age` unset (the library then refreshes at `expires_in − 1`) or keep it above
> that point. The `www-server` example used `token_max_age(300)` and logged users out on Rauthy 0.38.1+; it no
> longer sets it.

## Refresh Token Response

When ID token and access token are refreshed, the provider returns a response like:

```json
{
  "access_token": "new_access_token_here",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "new_refresh_token_here",
  "id_token": "new_id_token_here",
  "scope": "openid email profile"
}
```

The library automatically updates the session with:

- **`access_token`** - Always updated with the new access token
- **`id_token`** - Updated with new ID token if provider returns it (optional). The new
  token is validated first: `iss`, `aud` / `azp` and `exp` as at login, and its `sub`
  must match the original ID token's `sub` (OpenID Connect Core 1.0 §12.2). The `sub`
  check is skipped when the stored ID token has no `sub`. The login nonce is not
  checked on refresh.
- **`refresh_token`** - Updated if provider returns a new refresh token (optional)
- **`expires`** - Calculated from `expires_in` and `token_max_age`, as at login. When the
  provider omits `expires_in` (it is only RECOMMENDED by RFC 6749 §5.1) and no `token_max_age`
  is set, `expires` becomes `None` and the tokens are not refreshed again. For such providers,
  set `token_max_age` to keep refreshing periodically.
- **`scope`** - Updated if provider returns it (optional)

## Error Handling

### When Refresh Fails

If ID token and access token refresh fails (e.g., refresh token expired or revoked), the extractor:

1. **Rejects the request** with a generic message (details are logged):
   - `401 Unauthorized` when the token endpoint rejects the refresh token (any `4xx`, see
     below): log in again;
   - `401 Unauthorized` when the refresh response carries an ID token that fails validation
     (wrong client or issuer, expired, or a different `sub`): log in again. The provider may
     already have rotated the refresh token, so the session cannot be refreshed safely any more;
   - in both `401` cases the session is removed from the cache, so later requests fail fast
     instead of retrying the refresh, and the removal is logged at `warn` ("session dropped after
     a failed token refresh");
   - `502 Bad Gateway` for provider-side failures (network error, timeout, `5xx`, `407`, `408`,
     `429`, an RFC client-level error such as `invalid_client`): the session is kept and a later
     request retries the refresh.
2. **Prevents handler execution** - your route handler is never called with invalid/expired tokens

One failure does not reject the request: when the provider has issued new tokens but the cache
cannot store them, the request uses the new (valid) tokens and the failure is logged at `error`
("refreshed tokens could not be stored"). The write may not have been applied: with a provider
that rotates refresh tokens, the stored session may then hold a refresh token that is already
spent, so its next refresh fails and the user has to log in again.

The library does **not** redirect to the provider automatically. To send users to the login page
instead of returning 401, use an optional extractor and redirect yourself:

```rust
use axum::response::{IntoResponse, Redirect, Response};
use axum_oidc_client::extractors::OptionalAuthSession;

async fn dashboard(OptionalAuthSession(session): OptionalAuthSession) -> Response {
    match session {
        Some(session) => format!("Hello! Token type: {}", session.token_type).into_response(),
        // Not logged in, or the session expired and could not be refreshed
        None => Redirect::to("/auth?redirect=/dashboard").into_response(),
    }
}
```

**Which answers count as a dead refresh token.** Any `4xx` answer from the token endpoint to a
refresh request removes the session from the cache: the refresh token can never work again, so
later requests fail fast with "session expired" instead of retrying the refresh. RFC 6749 answers a
dead refresh token with `400` `invalid_grant`, but providers differ:

| Provider | Dead refresh token (expired, revoked, already used) |
| -------- | --------------------------------------------------- |
| Okta, Microsoft Entra, Keycloak, Google | `400` `{"error":"invalid_grant", …}` |
| Auth0 | `403` `{"error":"invalid_grant","error_description":"Unknown or invalid refresh token."}` |
| Rauthy 0.38 | `400` `{"timestamp":…,"error":"invalid_grant","message":"…"}` (observed for a refresh token used before its `nbf` and for a malformed one) |
| Rauthy 0.37 | Own format `{"timestamp":…,"error":"<type>","message":"…"}`: `404` `NotFound` (rotated, revoked, logged out), `401` `JwtToken` or `403` `Forbidden` (expired), `401` `Unauthorized` (bad signature) |
| GitHub | **`200`** `{"error":"bad_refresh_token", …}` |
| Slack | **`200`** `{"ok":false,"error":"invalid_refresh_token"}` (also `token_revoked`, `token_expired`, `invalid_grant`) |

**Errors sent with `200`.** GitHub and Slack answer token requests with `200 OK` and an error body. A
`200` body that is a JSON object without `access_token` and with a string `error` (or `"ok": false`) is
treated as an error. Only codes that mean the refresh token (or, at login, the authorization code) is dead
count as a `400`: `invalid_grant`, GitHub `bad_refresh_token` / `bad_verification_code` /
`unverified_user_email`, Slack `invalid_code` / `invalid_code_verifier` / `invalid_refresh_token` /
`token_revoked` / `token_expired`. Every other code — wrong client credentials, Slack's temporary errors
(`ratelimited`, `internal_error`, …), codes not known to the library — counts as a provider failure: the
session is kept and the request is answered `502`. At login, a dead code is answered `400` ("start the login
again") and anything else `502`.

The session is **kept** (and the request answered `502 Bad Gateway`, not "log in again") for:
a client-level error body — RFC 6749 `invalid_client` (wrong client credentials),
`unauthorized_client` or `unsupported_grant_type` (refresh grant not allowed for the client), or a
provider's equivalent (GitHub `incorrect_client_credentials` / `redirect_uri_mismatch`, Slack and
Salesforce `invalid_client_id`, Slack `bad_client_secret`, `bad_redirect_uri`, …) — on any status, `407 Proxy Authentication Required`, `408 Request Timeout` and `429 Too Many Requests`, every
`5xx`, and network errors or timeouts.

Trade-off: a `4xx` that is not about the refresh token also logs the user out, for example
Rauthy's answer to a wrong client secret (`401` `Unauthorized`, no RFC client-level code) or a proxy
answering `403` / `404` in front of the token endpoint. With a wrong client secret the next login
fails as well, so check the provider configuration.

The `Optional*` extractors never reject: they return `None` for every failure. "Not logged in"
outcomes are silent; anything else (cache outage, missing `AuthenticationLayer`, provider
failure) is logged at `warn`, so a misconfiguration does not just look like anonymous users.

### Common Refresh Failures

| Error Condition  | Cause                      | Solution                      |
| ---------------- | -------------------------- | ----------------------------- |
| `invalid_grant` / any `4xx` | Refresh token expired, revoked or already used | User must re-authenticate |
| `invalid_client` | Client credentials wrong   | Check configuration           |
| `200` `incorrect_client_credentials` (GitHub), `bad_client_secret` / `invalid_client_id` (Slack) | Client credentials wrong | Check configuration (`502`, the session is kept) |
| `200` `ratelimited` / `internal_error` (Slack) | Temporary provider error | None: a later request retries (`502`, the session is kept) |
| `unauthorized_client` / `unsupported_grant_type` | Refresh grant not allowed for the client | Enable the refresh-token grant for the client |
| Rauthy `401` `Unauthorized` "Invalid 'client_secret'" | Client secret wrong | Check configuration (users are logged out, see above) |
| Network timeout  | Provider unreachable       | Check network/provider status |
| Cache error      | Can't save updated session | Check cache connection (the request still succeeds; with a rotating provider the next refresh may fail) |

## Best Practices

### 1. Use Appropriate Extractors

Choose the right extractor for your use case:

```rust
// Need full session info? Use AuthSession
async fn dashboard(session: AuthSession) -> String { /* ... */ }

// Only need access token for API calls? Use AccessToken (more efficient)
async fn api_call(token: AccessToken) -> String { /* ... */ }

// Optional authentication? Use Optional variants
async fn home(OptionalIdToken(token): OptionalIdToken) -> String { /* ... */ }
```

### 2. Set Reasonable Token Lifetimes

Balance security and user experience:

```rust
.with_session_max_age(1800)    // 1800 seconds (30 minutes) - good balance
.with_token_max_age(300)     // 5 minutes - force frequent refresh
```

Some providers reject a refresh that comes before their own `expires_in` (Rauthy 0.38.1+, see the warning in
[Configure Token Expiration](#3-configure-token-expiration)); leave `token_max_age` unset for those.

**Short lifetimes (< 5 min):**

- ✅ Better security
- ❌ More refresh requests
- ❌ Higher load on provider

**Long lifetimes (> 60 min):**

- ✅ Fewer refresh requests
- ✅ Better performance
- ❌ Longer exposure if token leaked

### 3. Monitor Refresh Failures

The library logs refresh outcomes with `tracing` (no token values, no session ids). Watch for:

| Level   | Message                                              | Meaning                                                    |
| ------- | ---------------------------------------------------- | ---------------------------------------------------------- |
| `warn`  | `session dropped after a failed token refresh`       | The token endpoint rejected the refresh token (`4xx`) or the refreshed ID token was rejected: the user must log in again |
| `error` | `refreshed tokens could not be stored`               | Cache failure after a successful refresh: with a rotating provider, the next refresh may fail |
| `error` | `request failed`, with `token refresh task failed`   | The background refresh task panicked (answered with `500`; the panic itself goes to the panic hook) |

The first two are logged even when the request that started the refresh was cancelled, and they
carry the request's tracing span, so they stay attributed to the request.

### 4. Handle Provider Outages

If the token endpoint is unavailable:

- Users with valid tokens continue working
- Users with expired tokens must wait for provider recovery
- Consider implementing retry logic for transient failures

### 5. Cache Configuration

Ensure your cache can handle concurrent updates:

```rust
use axum_oidc_client::cache::{TwoTierAuthCache, config::TwoTierCacheConfig};

// L1-only in-memory cache (requires `moka-cache` feature, enabled by default)
let cache = Arc::new(
    TwoTierAuthCache::new(None, TwoTierCacheConfig::default())
        .expect("failed to build cache")
);

// Two-tier: Moka L1 + Redis L2 (requires both `moka-cache` and `redis` features)
let redis = Arc::new(axum_oidc_client::redis::AuthCache::new("redis://127.0.0.1/", 3600)?);
let cache = Arc::new(
    TwoTierAuthCache::new(Some(redis), TwoTierCacheConfig::default())
        .expect("failed to build cache")
);
```

## Debugging Token Refresh

### Enable Logging

```rust
use tracing_subscriber;

tracing_subscriber::fmt::init();
```

This will log refresh attempts and failures.

### Check Refresh Token in Session

```rust
async fn debug_session(session: AuthSession) -> String {
    let now = time::OffsetDateTime::now_utc();
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    let is_expired = session.expires
        .map(|e| e <= now)
        .unwrap_or(false);
    format!(
        "Session Debug:\n\
         Current Time: {}\n\
         Expires: {}\n\
         Is Expired: {}\n\
         Has Refresh Token: {}",
        now,
        expires,
        is_expired,
        session.refresh_token.is_some()
    )
}
```

### Test Refresh Flow

```rust
// 1. Authenticate and get initial tokens
// 2. Wait for tokens to expire (or manually set short lifetime)
// 3. Make another request
// 4. Verify new ID token and access token were issued

async fn test_refresh(session: AuthSession) -> String {
    // Check expiration and tokens
    // If you see a newer expiration time than initial auth,
    // ID token and access token refresh is working
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    format!("Expires: {} | Token: {}",
        expires,
        &session.access_token[..20.min(session.access_token.len())]
    )
}
```

## Performance Considerations

### Caching Strategy

- ✅ Refreshed ID tokens and access tokens in sessions are immediately saved to cache
- ✅ Subsequent requests use the cached refreshed tokens
- ✅ No redundant refresh requests for the same session

### Network Overhead

Each ID token and access token refresh requires:

1. POST request to token endpoint with refresh token (~100-500ms)
2. Cache update operation to save new tokens (~1-10ms)

### Optimization Tips

1. **Use token_max_age wisely** - Don't force ID token and access token refresh too frequently
2. **Use specific extractors** - `AccessToken` or `IdToken` are lighter than full `AuthSession`
3. **Monitor refresh frequency** - High frequency may indicate misconfiguration

## Security Considerations

### Refresh Token Storage

- ✅ Refresh tokens stored in server-side cache only (used to obtain new ID tokens and access tokens)
- ✅ Never exposed to client (browser)
- ✅ Session ID encrypted in cookie, not the tokens themselves
- ✅ Refresh tokens deleted when user logs out

### Token Rotation

Some providers issue new refresh tokens on each ID token and access token refresh:

- ✅ Library automatically updates to new refresh token when provided
- ✅ Old refresh token is discarded
- ✅ Provides additional security through refresh token rotation

### Concurrent Requests

With rotation, a refresh token can be used only once. When several requests for the same
session arrive with an expired access token (e.g. a page loading many resources), only one of
them refreshes: the others wait for it and then reuse the refreshed session from the cache. Without
this, the second refresh would send the already-rotated token, get `invalid_grant`, and log the
user out.

A refresh that has started is not cancelled with its request. It runs in a background task that
holds the per-session lock until the new tokens are saved, so a client that disconnects (page
navigation, aborted `fetch`) cannot lose a refresh token the provider has just rotated; requests
waiting on the lock then reuse the saved session. While a refresh runs, a logout or re-login of
the same session waits for it. Each refresh's token request is bounded by the HTTP timeouts
(`OAuthConfigurationBuilder::with_http_timeouts`, default 10 s connect / 30 s total); its cache
reads and writes are bounded only by the cache backend. Requests queued on the same session run
one after another, so after a failed refresh (`502`, session kept) each queued request tries again,
and a logout queued behind them waits for all of them. A server shutdown can still abort a refresh
in flight.

> **Multiple replicas:** before refreshing, the session is re-read from the shared store
> (`AuthCache::reload_auth_session`), bypassing a replica's in-process copy. A session another
> replica has already refreshed is reused, and otherwise the refresh uses the latest stored refresh
> token, so a replica never sends a refresh token whose rotation another replica had already
> stored before the re-read. Replicas may hold different access and ID tokens for the same
> session; each stays valid until it expires.
>
> Refresh coordination itself is per process, so two replicas that refresh the same session at the
> same moment both call the token endpoint. When the loser gets `invalid_grant`, it re-reads the
> session once more and keeps it if the winner has **already stored** a live session with a new
> refresh token, instead of logging the user out. If the winner has not stored it yet (its token
> response or ID-token validation is still in progress), the loser still drops the session and the
> winner's write is then discarded, so the user logs in again. Providers with refresh-token reuse detection revoke
> the whole token family on the loser's request, which no client-side check can undo: use sticky
> sessions, or configure a short reuse grace period (e.g. Keycloak's "Refresh Token Max Reuse",
> Auth0's "Reuse Interval"), if this matters for you.
>
> A logout is different: the post-refresh write is conditional
> (`AuthCache::update_auth_session`), so a refresh that finishes after the session was
> invalidated on another replica discards its tokens instead of writing the session back.

### Scope Changes

If provider reduces granted scopes during refresh:

- ✅ Session is updated with new scope list
- ⚠️ Your application should verify required scopes are present

## Troubleshooting

### Problem: ID tokens and access tokens not refreshing

**Check:**

1. Is `offline_access` (or equivalent) scope requested?
2. Does provider support refresh tokens for obtaining new ID tokens and access tokens?
3. Is refresh token present in session?
4. Are there errors in logs?

**Solution:**

```bash
# Check provider returns refresh token
curl -X POST https://provider.com/token \
  -d grant_type=authorization_code \
  -d code=AUTH_CODE \
  -d client_id=CLIENT_ID \
  -d client_secret=CLIENT_SECRET
# Look for "refresh_token" in response
```

### Problem: Refresh always fails with `invalid_grant`

**Possible Causes:**

1. Refresh token expired (check provider's refresh token lifetime)
2. Refresh token revoked by user or admin
3. Client credentials changed since token was issued

**Solution:**

- User must re-authenticate
- Check provider's refresh token settings

### Problem: High frequency of refresh requests

**Possible Causes:**

1. `token_max_age` set too low, forcing frequent ID token and access token refresh
2. Provider's access token lifetime too short
3. Multiple concurrent requests causing repeated refresh attempts

**Solution:**

```rust
// Increase token_max_age
.with_token_max_age(600)  // 10 minutes instead of 5
```

Or remove `.with_token_max_age(...)` altogether: the library then refreshes at the provider's `expires_in − 1`,
which is the safe choice for providers that reject an early refresh (Rauthy 0.38.1+ needs 70 % of the access
token lifetime to have passed, see [Configure Token Expiration](#3-configure-token-expiration)).

### Problem: Session lost after refresh

**Possible Causes:**

1. Cache connection lost during save of refreshed ID token and access token
2. Serialization error when saving updated session
3. Cache key mismatch

**Solution:**

- Check cache connectivity
- Verify cache configuration
- Check logs for specific errors

## Advanced Topics

### Custom Refresh Logic

Refresh is not done by the cache: the session extractors (`AuthSession`, `AccessToken`, `IdToken`, …) refresh
an expired session themselves, under a per-session lock, and write the result through the `AuthCache` methods
(`reload_auth_session` before spending a refresh token, `update_auth_session` after). A custom cache therefore
only stores sessions; it cannot change when or how tokens are refreshed. To write one, implement the current
`AuthCache` trait — see the skeleton in [DOCUMENTATION.md → `AuthCache` Trait](DOCUMENTATION.md#authcache-trait)
— and override `update_auth_session` (conditional write) and, if it keeps a process-local copy,
`reload_auth_session`.

### Monitoring Refresh Metrics

Track ID token and access token refresh operations:

```rust
// Implement custom metrics in your cache implementation
// Track:
// - Number of ID token and access token refreshes per hour
// - Refresh success/failure rate
// - Average refresh latency
```

## Summary

The automatic ID token and access token refresh feature in `axum-oidc-client`:

- ✅ Works transparently without code changes
- ✅ Handles expired ID tokens and access tokens automatically
- ✅ Updates sessions with refreshed tokens atomically in cache
- ✅ Supports all OAuth2 providers that support refresh tokens
- ✅ Provides robust error handling
- ✅ Optimized for performance and security

Your application code never needs to manually check expiration or refresh ID tokens and access tokens - the library handles it all automatically when you use the provided extractors.
