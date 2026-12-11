# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.8.0] - 2026-12-11

A security and reliability release with many breaking changes. Read **Breaking**
before upgrading. After the upgrade, every user has to log in again once.

### Breaking

Configuration:

- **`session_max_age` is in seconds** (was minutes), like `token_max_age`. Multiply
  existing values by 60: `.with_session_max_age(30)` → `.with_session_max_age(1800)`.
  The maximum is `MAX_SESSION_MAX_AGE_SECONDS`.
- **Private cookie key**: `with_private_cookie_key` needs at least 32 bytes
  (`MIN_PRIVATE_COOKIE_KEY_LEN`), and the cookie key is now derived with HKDF. Cookies
  from earlier versions can't be decrypted any more, so users log in again once. All
  replicas must share the key.
- **`JwtConfigurationBuilder::build` requires an audience and an issuer**: add
  `with_audience(..)`. With `with_jwks_uri` / `with_decoding_key`, also add
  `with_expected_issuer(..)`. To opt out, call
  `with_insecure_skip_audience_validation()` / `with_insecure_skip_issuer_validation()`.
- **Google**: `access_type=offline` and `prompt=consent` are no longer sent by default.
  To get a refresh token, add
  `.with_extra_auth_params(vec![("access_type", "offline"), ("prompt", "consent")])`.
- **Stricter validation.** These now return `Error::InvalidConfiguration`:
  - `OAuthConfigurationBuilder::build`: `session_max_age` outside 1 s … 1 year,
    `token_max_age` outside 1 s … 1 year, a `base_path` that is empty, `/`, or does
    not start with `/`, a `logout_callback_uri` that is not an absolute URL, and zero
    HTTP timeouts.
  - `JwtConfigurationBuilder::build`: a key set with no key usable for the configured
    algorithm; `jwks_max_age` that is zero or below `jwks_min_refresh_interval`;
    `jwks_stale_grace` above `jwks_max_age`; zero HTTP timeouts. With the default
    `max_age` (300 s), a `with_jwks_min_refresh_interval` above 300 s also needs a
    larger `with_jwks_max_age`.
  - `TwoTierAuthCache::new`: with L1 enabled, an `l1_max_capacity` of 0, or an
    `l1_ttl_sec` / `l1_time_to_idle_sec` of 0 or above `MAX_L1_TTL_SECONDS`.
  - `redis::AuthCache::new`: `ttl_sec = 0`.
  - `SqlAuthCache::new`: `cleanup_interval_sec = 0`, a non-positive
    `session_ttl_sec` / `code_verifier_ttl_sec`, a `table_name` other than
    `[A-Za-z_][A-Za-z0-9_]*` (optionally `schema.table`), and table or index names
    over MySQL's 64-byte identifier limit.
  - `extend_auth_session` with a non-positive TTL, on every built-in cache.

Cargo features:

- **`server` no longer enables `tokio/full`**, only `rt` and `sync`. An application
  that got its runtime features through `axum-oidc-client` must enable them itself,
  e.g. `tokio = { version = "1", features = ["full"] }` (as the README shows).
- **Axum's default features are no longer enabled.** An `axum = "0.8"` dependency
  with default features (the usual setup) is unaffected. An application that turned
  them off must enable the ones it uses (`http1`, `tokio`, `json`, …).
- **Optional dependencies are no longer features**: `axum`, `axum-extra`, `http`,
  `pkce-std`, `time`, `tower`, `tracing` and `uuid` can't be enabled by name any
  more. Use `server` / `authentication`.

HTTP behaviour:

- **Logout requires `POST`**: `<base_path>/logout` answers `405` (`Allow: POST`) to
  any other method. Replace `<a href="/auth/logout">` links with
  `<form method="post" action="/auth/logout"><button>Logout</button></form>`.
- **Custom `LogoutHandler`s run under the per-session lock.** A handler that calls a
  session extractor (`AuthSession`, `AccessToken`, `IdToken`, …) deadlocks when the
  token needs a refresh. Read what it needs from the request or the cache instead.
- **Login CSRF protection**: `GET <base_path>` sets an `AUTH_STATE` cookie, and the
  callback answers `400` without a matching one. Logins in progress during the upgrade
  fail once and must be restarted.
- **`JwtClaims` can answer `503`** when the cached JWKS is stale past its grace period
  and cannot be refreshed. `OptionalJwtClaims` yields `None`.
- **Error responses**: token-endpoint errors no longer pass the provider's status
  through. `Error::BadRequest` stays `400`, and the other token-endpoint variants
  (`Unauthorized`, `Forbidden`, `NotFound`, `TooManyRequests`, `InternalServerError`,
  `BadGateway`, `ServiceUnavailable`, `UnknownStatusCode`) answer `502`. Every response
  body is now a generic message. `Error::InvalidCodeResponse` answers `400` instead of
  `500`.
- **`AuthSession` needs `AuthenticationLayer`**: the extractor uses a resolver that
  the layer registers. A setup that put the cache, configuration and client into the
  request extensions by hand now gets `500` (`AuthCacheNotConfigured`).
- **Log targets**: code that moved to the `oidc-session-*` crates logs under their
  targets. `RUST_LOG=axum_oidc_client=warn` no longer shows `Error` response logs
  (`oidc_session_core`) or SQL cache logs (`oidc_session_sqlx_cache`), so add those
  targets to the filter.

Infrastructure:

- **Redis 6.2 or later** (`GETDEL`, `SET … XX KEEPTTL`). On older servers every login
  fails at the callback.
- **MySQL**: `CREATE TABLE IF NOT EXISTS` doesn't change existing tables. Migrate them
  by hand:

  ```sql
  ALTER TABLE oidc_cache MODIFY cache_key VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;
  ALTER TABLE oidc_cache MODIFY cache_value MEDIUMTEXT NOT NULL;
  ```

Rust API:

- **Fallible constructors**: `AuthenticationLayer::new` / `with_logout_handler` (and
  the `AuthLayer` alias) and `redis::AuthCache::new` return `Result<Self, Error>`
  instead of panicking.
- **`AuthCache::extend_auth_session` returns `Result<bool, Error>`**: `false` when the
  session doesn't exist or has expired. Implementations must not revive expired
  sessions.
- **`AuthSession.id_token` and `AccessTokenResponse.id_token` are `Option<String>`**
  (`None` for plain OAuth2). Sessions cached by earlier versions still deserialize. The
  `IdToken` extractor answers `500` when there is no ID token.
- **`AuthSession.expires` is `Option<time::OffsetDateTime>`** (was
  `chrono::DateTime<Local>`), and so is the return type of `calculate_token_expiration`.
  It is still serialized as RFC 3339, so cached sessions stay compatible.
- **`AuthSession::new(&AccessTokenResponse, &OAuthConfiguration)` removed** (only the
  crate itself used it).
- **New `Error` variants**: `InvalidConfiguration`, `AuthorizationFailed`,
  `InvalidIdToken`, `MissingIdToken`, `InvalidState`. With the `wasm` feature, `Error`
  now has every variant of the `server` build. An exhaustive `match` needs new arms.
- **New public fields** (struct literals must set them; builders are unaffected):
  `OAuthConfiguration::{issuer, http_timeouts, logout_callback_uri, extra_auth_params,
  danger_accept_invalid_certs, client_auth_method}`, `Jwk::key_use`,
  `SqlCacheConfig::session_ttl_sec`.
- **`SqlCacheConfig` is `#[non_exhaustive]`**, so new optional fields don't break
  callers, but outside the crate it can't be built with a struct expression (not even
  `..Default::default()`). Start from the default instead:

  ```rust
  let mut config = SqlCacheConfig::default();
  config.connection_string = "postgresql://user:pass@localhost/mydb".to_string();
  config.max_connections = 20;
  ```

- **`sql_cache::schema` removed**: its DDL constants had drifted from what
  `SqlAuthCache::init_schema` creates. Call `init_schema`; the `sql_cache` module docs
  show its DDL.
- **`extractors::{JwtClaims, OptionalJwtClaims}` need the `jwt` feature**. They
  re-export `jwt::JwtClaims` / `jwt::OptionalJwtClaims`.
- **Router internals**: `handle_callback` returns `Ok(response)` with the error status
  when the callback fails (so it can clear `AUTH_STATE`); `handle_auth` takes a fourth
  argument, `previous_session: Option<String>`.
- **`jsonwebtoken` 12**: `DecodingKey::from_secret` / `EncodingKey::from_secret`
  return `Result` (empty HMAC keys are rejected), and `Algorithm` is
  `#[non_exhaustive]`.

### Security

- **Forgeable cookies**: `with_private_cookie_key` zero-padded the key and used it raw,
  so any key of 32 bytes or fewer (including every documented example) produced an
  all-zero AES-GCM key. Anyone could decrypt and forge `AUTH_SESSION` / `AUTH_STATE`.
  The key is now derived with HKDF-SHA256.
- **Login CSRF**: the OAuth `state` was checked only against the server cache, so a
  victim could be logged into an attacker's account. The state is now also bound to a
  private `AUTH_STATE` cookie (`HttpOnly`, `Secure`, `SameSite=Lax`, scoped to the
  `redirect_uri` path, 10 minutes) and compared in constant time.
- **ID token not validated, no `nonce`**: with the `openid` scope, login now sends a
  `nonce`, and the callback checks the ID token's `nonce`, `aud`, `azp`, `exp` and (when
  known) `iss`. A failure is `Error::InvalidIdToken` (`401`). A refreshed ID token is
  validated too, including that its `sub` matches; a failure drops the session.
- **Open redirect after login**: inputs such as `/\evil.com` or `/%2e%2e//evil.com`
  got past the `redirect` check. A single sanitiser now keeps every redirect target on
  the same origin.
- **`JwtLayer` validation**: `iss` was never checked, a missing `aud` claim was
  accepted, and `nbf` was ignored. The issuer is now validated whenever it is known,
  tokens without `aud` are rejected when an audience is configured, and `nbf` is
  validated (60 s leeway; `with_nbf_validation(false)` turns it off).
- **Removed JWKS keys stayed trusted forever**: key sets now expire after
  `with_jwks_max_age` (default 300 s). If the refresh fails, a stale set is used for
  `with_jwks_stale_grace`, then tokens are rejected (fail closed, `503`). A refreshed
  set must contain a key usable for the configured algorithm.
- **Unthrottled JWKS refresh**: tokens with random `kid`s triggered one outbound
  request each. Refreshes are now single-flight, shared by all clones, limited to one
  per `with_jwks_min_refresh_interval` (default 60 s), and not aborted by cancelled
  requests.
- **Discovered issuer not checked**: `with_issuer` accepted any `issuer` in the
  discovery document. It must now match the requested URL (a trailing `/` difference is
  allowed). Templated issuers (Entra `/common`) need `with_jwks_uri` +
  `with_expected_issuer`.
- **No HTTP timeouts**: a provider that never answered hung requests (and the JWKS
  refresh lock). Default 10 s connect / 30 s total, configurable with `with_http_timeouts`
  (`HttpTimeouts`).
- **Logout undone by an in-flight refresh**: logout and re-login now take the
  per-session lock, and the refresh writes back with `update_auth_session`, so a session
  that is gone stays gone (also across replicas with the built-in caches).
- **Internal details in error responses**: provider bodies, cache and database errors
  and URLs were echoed to clients. Responses are now generic; the details go to
  `tracing` (`error` for 5xx, `warn` for 4xx).
- **`Debug` leaked secrets**: `AuthSession`, `AccessTokenResponse`,
  `RefreshTokenResponse` (tokens), `SqlCacheConfig` (`connection_string`),
  `OAuthConfigurationBuilder` (`client_secret`) and `Jwk` (`k`) now print `[redacted]`.
- **Logout CSRF**: logout is now `POST`-only (see Breaking).

### Added

- **`oidc-session-*` crates**: the session types and cache backends are now separate
  crates, versioned and released together with `axum-oidc-client`, so an application or
  a third-party backend can depend on just what it needs:
  - `oidc-session-core`: `AuthSession`, the `AuthCache` trait, `Error`, `redact`. No
    web-framework dependency; the `axum` feature adds `IntoResponse` and the
    `AuthSession` extractor.
  - `oidc-session-moka-cache`: Moka L1 and `TwoTierAuthCache`.
  - `oidc-session-redis-cache`: Redis (features `rustls` / `native-tls`).
  - `oidc-session-sqlx-cache`: SQL (features `postgres` / `mysql` / `sqlite`).
  - `oidc-session-hiqlite-cache`: `HiqliteAuthCache`, a new backend on [Hiqlite](https://crates.io/crates/hiqlite)
    (embedded, Raft-replicated SQLite on disk), meant as the shared L2 behind
    `TwoTierAuthCache`. It is not behind an `axum-oidc-client` feature, so depend on it
    directly. Its default `auto-heal` feature lets a node recover after an unclean stop
    (`kill -9`, a crash) instead of refusing to start. It is not pure Rust (SQLite is C),
    and the database file doesn't shrink after deletes.

  `axum-oidc-client` keeps all its features and public paths, which now re-export these
  crates (pinned by `tests/public_paths.rs`).
- **`ClientAuthMethod`** / `with_client_auth_method`: `SecretBasic` (default) or
  `SecretPost` (for providers such as Apple and LinkedIn). With `with_issuer`,
  `SecretPost` is picked automatically when discovery advertises only that method.
- **`with_extra_auth_params`**: provider-specific authorization parameters. Parameters
  the library sets itself (including `nonce`) are rejected.
- **Logout redirect**: `POST <base_path>/logout?redirect=/path` returns the user to a
  sanitized same-origin path. With `OidcLogoutHandler`, set `with_logout_callback_uri`
  (registered at the provider); the new `<base_path>/logout/callback` route forwards to
  the path.
- **`OidcLogoutHandler::from_discovery()`**: uses the discovered `end_session_endpoint`.
- **EdDSA (Ed25519) JWKS keys** (`kty: "OKP"`), e.g. Rauthy's default.
- **`JwtConfigurationBuilder`**: `with_expected_issuer`,
  `with_insecure_skip_audience_validation`, `with_insecure_skip_issuer_validation`,
  `with_jwks_max_age`, `with_jwks_min_refresh_interval`, `with_jwks_stale_grace`,
  `with_nbf_validation`. `OAuthConfigurationBuilder` gets `with_expected_issuer`.
  Both get `with_http_timeouts` and `with_danger_accept_invalid_certs` (local
  development against self-signed providers only).
- **`AuthCache` methods** `take_code_verifier` (single use), `update_auth_session`
  (replace only if it still exists) and `reload_auth_session` (read from the source of
  truth). The defaults aren't atomic; the Redis, SQL and two-tier caches override them
  atomically. Custom caches keep compiling but should override the first two.
- **`jwt::JwtClaims` / `jwt::OptionalJwtClaims`**: need only `server` + `jwt`, not
  `authentication`.
- **`SqlCacheConfig::postgres_autovacuum`** / `PostgresAutovacuum` (with
  `aggressive()`): per-table autovacuum tuning for the PostgreSQL cache table, applied
  by `init_schema()`. MySQL and SQLite ignore it. Setting it back to `None` doesn't undo
  an earlier `ALTER TABLE`.
- **`SqlCacheConfig::session_ttl_sec`** (default 3600 s): the lifetime of a session
  row.
- **Public constants**: `MAX_TOKEN_LIFETIME_SECONDS`, `MAX_SESSION_MAX_AGE_SECONDS`,
  `MIN_PRIVATE_COOKIE_KEY_LEN`, `cache::config::MAX_L1_TTL_SECONDS`,
  `two_tier::CODE_VERIFIER_TTL`, `router::STATE_KEY`, plus the
  `router::handle_logout_callback` module.
- **Provider docs**: Slack (not tested against Slack), Rauthy, and Microsoft Entra ID
  autodiscovery and multi-tenant setup in `PROVIDER_EXAMPLES.md`.
- **Examples**: `make stop`; `www-server` accepts `--extra-auth-params` /
  `OAUTH_EXTRA_AUTH_PARAMS`, shuts down gracefully on Ctrl-C / SIGTERM, and has a
  Hiqlite cache (`cache-hiqlite`, `cache-l1-hiqlite`: an embedded node, no database
  server) with `make hiqlite-up` / `-down` / `-destroy` / `-logs` / `-ps`. The
  PostgreSQL, MySQL and SQLite Docker stacks no longer run nightly maintenance
  containers (`pg-vacuum-cron`, `mysql-optimize-cron`, `sqlite-vacuum-cron`, and
  `VACUUM_SCHEDULE` / `OPTIMIZE_SCHEDULE`): the cache deletes expired rows itself;
  `make pg-vacuum` (now working) / `mysql-optimize` / `sqlite-vacuum` run on demand.
  In the SQLite stack `www-server` (uid 1000) is the only writer, and the Redis stack
  has no volume.

### Changed

- **Token refresh failures**: a refresh token the provider rejects for good (any `4xx`
  except client-level errors, `407`, `408`, `429`) now drops the session and answers
  `401`. Every other failure answers `502` and keeps the session. Before it drops a
  session, the middleware re-reads it in case another replica has already refreshed it.
  Details per provider are in `TOKEN_REFRESH.md`.
- **`JwtClaims` `401`s carry `WWW-Authenticate`** (RFC 6750 §3).
- **Login redirects with `303 See Other`** instead of `307`, as does
  `OidcLogoutHandler`, so a `POST` body is never re-sent to the provider.
- **Moka L1 uses LRU eviction** instead of TinyLFU, so new sessions are always admitted.
  In L1-only mode, PKCE verifiers live in a separate cache, so a flood of logins can't
  evict sessions; up to twice `l1_max_capacity` entries can be held.
- **Dependencies**: `jsonwebtoken` 12, `base64` 0.23, `chrono` → `time`; removed
  `urlencoding` and `rand`; `axum-extra`, `pkce-std`, `uuid` and `serde_html_form` are
  only pulled in by `authentication`, and `tokio-util` only by `sql-cache-*`. Smaller
  builds: `tokio` and `futures-util` only come with `server` (none of them in `wasm`
  builds), and the SQL and Redis caches turn off the `sqlx` defaults (no
  `sqlx-macros`) and the `redis` defaults. `cargo audit` is clean.
- **Docs**: README examples are compiled as doctests, `cargo doc` builds without
  warnings for every feature combination, and docs.rs builds with `full`. Many
  corrections: units (`token_max_age` and `session_max_age` are in seconds), builder
  examples that failed at `build()`, the `AuthCache` trait, `OidcClaims` field types,
  the `redis` feature (no TLS: use `redis-rustls` / `redis-native-tls`), and extractors
  (they answer `401`, they don't redirect).
- **Development**: `deny.toml` (`cargo deny check`), committed `Cargo.lock`, one SQL
  cache test suite for SQLite, Postgres and MySQL (`testcontainers`, `--ignored`),
  and the devcontainer on Rauthy 0.38.2 with port 8080 published. Rauthy 0.38 storage
  is not backwards compatible: reset the `rauthy-data` / `rauthy-tls` volumes (see
  `.devcontainer/README.md`).

### Deprecated

- **`Jwks::first_decoding_key`**: it ignores `kid`, `use`, `kty` and `alg`, so it must
  not be used for verification. Use `Jwks::signing_keys(kid, algorithm)`.

### Fixed

Token refresh and sessions:

- **Concurrent refreshes** of the same session all called the token endpoint, so with
  rotating refresh tokens users were logged out at random. Refreshes are now serialised
  per session; across replicas the decision re-reads the shared store
  (`reload_auth_session`).
- **A cancelled request could lose a rotated refresh token.** The refresh now runs in a
  spawned task that holds the session lock until the session is stored.
- **Refreshed tokens were discarded** when the cache write failed (`500`). The request
  now uses them and logs the error.
- **No `expires_in` caused a refresh on every request**: the expiry is now recalculated
  as at login (`token_max_age`, or no further refreshes).
- **Token-endpoint errors sent with `200`** (GitHub, Slack) were decoded as tokens.
  They are now recognised: dead code or refresh token → `400` / session dropped,
  anything else → `502`.
- **Callback errors were `500`**: provider outages now answer `502`, and an OAuth error
  redirect (`?error=access_denied`) answers `Error::AuthorizationFailed` (`403` /
  `400`) and drops the verifier.
- **Session lifetime at login** used the backend TTL instead of `session_max_age`.
- **Re-login left the previous session in the cache.** It is now invalidated.
- **Session cookie**: it is no longer renewed for a dead session, nor overwritten when
  the handler set or removed it.
- **A failed session extension replaced the handler's response** with `500`. The
  response is now kept and the error logged.
- **Logout during a cache outage** kept the cookie. It is now always cleared.
- **Plain OAuth2 providers (GitHub)**: `id_token` is optional without `openid`, and
  token requests send `Accept: application/json`.
- **Token endpoint client authentication**: credentials are form-urlencoded before
  Basic encoding (RFC 6749 §2.3.1), and public clients send no `Authorization` header.
- **Out-of-range values panicked**: provider `expires_in` / `token_max_age` are clamped
  to 1 s … 1 year, and bad `session_max_age` values are rejected (see Breaking).
- **Optional extractors** hid cache and configuration errors. They still return `None`
  but log at `warn`.
- **Non-integer NumericDate claims** (`"exp": 1700000000.5`) are accepted and floored.
- **Logout pages**: redirect URLs are HTML-escaped, and the end-session URL is built
  correctly when the endpoint has a query string.

JWT:

- **Nested `JwtLayer`s** leaked the outer layer's claims past a rejecting inner layer.
- **`JwtLayer` panicked** in front of `concurrency_limit` / `buffer` (it called an
  un-polled clone of the inner service).
- **Key selection**: tokens without a `kid` are tried against every compatible key; a
  failed refresh no longer rejects a token the cached keys accept; `enc` keys and keys
  of another `alg` / `kty` are never used; `Jwks::decoding_key_for_kid` no longer falls
  back to the first key for an unknown `kid`.
- **`Bearer`** is matched case-insensitively.
- **Symmetric (`oct`) keys** are decoded as base64url (RFC 7518).

Caches:

- **Moka L1** served sessions past `session_max_age`, refused new sessions when full,
  let a concurrent extension undo a logout, and, in two-tier mode, could overwrite a
  newer session with a stale L2 read, evicted L1 on every extension, and kept PKCE
  verifiers in L1 only (callbacks on another replica failed).
- **Redis** opened a connection per operation (now one shared `ConnectionManager`),
  never extended sessions (`EXPIRE` on the wrong key), and deleted the session for a
  TTL ≤ 0.
- **SQL** revived expired sessions, used the token expiry as the row lifetime, let the
  cleanup task outlive the cache (`shutdown()` didn't wait for it), and could overflow
  the expiry arithmetic. MySQL: case-insensitive keys (now `utf8mb4_bin`), `TEXT` too
  small for large sessions (now `MEDIUMTEXT`), index names over 64 bytes, and swallowed
  index-creation errors.

Examples:

- **`www-server`**: logout uses a `POST` form, the logout callback is sent only when
  `OAUTH_LOGOUT_CALLBACK_URI` is set, `PRIVATE_COOKIE_KEY` is required (the default was
  too short), and `token_max_age(300)` was removed (it logged users out on Rauthy
  0.38.1+; see `TOKEN_REFRESH.md`).
- **`api-server`** falls back to `OAUTH_CLIENT_ID` when `API_OAUTH_AUDIENCE` is unset,
  instead of skipping audience validation.
- **`make run` / `make dev`** left servers running after Ctrl-C.
- **Env file**: the docs now say `examples/.env.local`, which `www-server` also reads
  from its own directory.

## [0.7.0] - 2026-06-04

### Added

- **`OAuthConfigurationBuilder::with_audience(&str)`** and
  **`OAuthConfiguration::audience`**: an optional `audience` parameter on the
  authorization request, for providers such as Auth0 that need an API identifier.

### Breaking

- `OAuthConfiguration` gained a public `audience` field. Struct literals must set it
  (`audience: None` keeps the old behaviour). Builder-based configuration is unaffected.

## [0.6.1] - 2026-06-02

### Changed

- `reqwest` and `redis` are kept out of the public API, so their major updates stay
  internal.
- Dependency requirements relaxed to compatible ranges, so patch updates don't need a
  crate release.
- The `wasm` feature no longer depends on `getrandom` directly; applications choose
  their own wasm random source.
- Dependency updates, including `reqwest` 0.13, `axum-extra` 0.12, `serde_html_form`
  0.4, `rand` 0.10, `redis` 1.2, `sqlx` 0.9 and `jsonwebtoken` 10.4.

## [0.6.0] - 2026-05-26

### Added

- **`server` feature** *(default)*: gates the Axum/server-side dependencies, so WASM
  and library-only users can opt out.
- **`wasm` feature**: JS-backed random source and `jwt` support for
  `wasm32-unknown-unknown`. Don't combine it with `server`.
- **reqwest TLS features** (enable exactly one): `reqwest-rustls-tls` *(default)*,
  `reqwest-native-tls`, `reqwest-native-tls-vendored`.

### Changed

- **`default`** is now `["server", "authentication", "jwt", "moka-cache",
  "reqwest-rustls-tls"]`. Server applications are unaffected (the new features were
  previously always on).
- **`full`** now includes `reqwest-rustls-tls`.

## [0.5.0] - 2026-04-15

### Added

- **`OAuthConfigurationBuilder::with_token_request_redirect_uri(bool)`** and
  **`OAuthConfiguration::token_request_redirect_uri`**: whether `redirect_uri` is sent
  in the token exchange ([RFC 6749 §4.1.3](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3)).
  Default `true`; set `false` for providers such as Okta.
- **`full` feature**: `["authentication", "jwt", "moka-cache", "redis", "redis-rustls",
  "sql-cache-all"]`.

## [0.4.0] - 2026-04-08

### Added

- **`jwt` module** (default feature): `JwtLayer<C>`, `JwtConfiguration<C>`,
  `JwtConfigurationBuilder<C>` (key from a secret, OIDC discovery or a JWKS URI),
  `OidcClaims`, `Jwk` / `Jwks`, `decode_jwt`, `decode_jwt_unverified`.
- **`JwtClaims<C>` / `OptionalJwtClaims<C>`** extractors: `401` or `None` when no
  claims were injected.
- **`authentication` and `jwt` features** in `default`; every cache feature implies
  `authentication`.

### Changed

- **Module restructure**: authentication code moved under `src/authentication/`, with
  the old paths kept as aliases (`auth`, `auth_builder`, `auth_cache`, `auth_session`,
  `cache`, `sql_cache`, `logout`).
- **`AuthLayer` renamed to `AuthenticationLayer`** (`AuthLayer` stays as an alias).
- **Edition 2024.**

### Fixed

- **`MissingCodeVerifier`** answers `400` instead of redirecting to
  `/MissingCodeVerifier`.
- **`TwoTierAuthCache` code verifiers** are written to L2 too, so callbacks handled by
  another instance no longer fail PKCE.

## [0.3.0] - 2026-03-25

### Added

- **SQL cache backend** (`sql_cache`): `SqlAuthCache` / `SqlCacheConfig` for
  PostgreSQL, MySQL and SQLite (features `sql-cache-postgres`, `sql-cache-mysql`,
  `sql-cache-sqlite`, `sql-cache-all`), with lazy expiry and a background cleanup task
  (`SqlAuthCache::shutdown()`). Usable as the L2 of `TwoTierAuthCache`. SQLite creates
  the database file if it is missing.
- **OIDC discovery**: `OAuthConfigurationBuilder::with_issuer(issuer).await?` fills in
  the endpoints, scopes (intersected with `scopes_supported`) and the code challenge
  method (S256 preferred). Explicit setters take precedence.
- **`http_client::build_http_client`**: one HTTP client builder (optional custom CA)
  that returns an error instead of panicking.
- **Single-use code verifier**: removed from the cache before the token exchange.

### Changed

- **PostgreSQL cache table is `UNLOGGED`** (faster writes, not crash-safe).
- **`AuthLayer` renamed to `AuthenticationLayer`** (`AuthLayer` stays as an alias).

### Fixed

- **Example Docker stacks**: deprecated MySQL options and healthcheck; the cron
  sidecars run their jobs unprivileged.

### Documentation

- **PostgreSQL `VACUUM` guidance** in `sql_cache`: autovacuum tuning, `VACUUM
  ANALYZE` scheduling, and the `UNLOGGED` trade-off.

## [0.2.1] - 2026-03-04

### Added

- **`Error` implements `Display` and `std::error::Error`**, so it works with `?`,
  `Box<dyn Error>` and `thiserror`.

### Changed

- **Doc examples**: token truncation that could panic on multi-byte characters, and
  builder snippets that didn't compile as doctests.

## [0.2.0] - 2026-03-04

### Added

- **`TwoTierAuthCache`** (`moka-cache` feature): an in-process
  [Moka](https://crates.io/crates/moka) L1 in front of any `AuthCache` L2 (e.g. Redis),
  cache-aside. Also works L1-only or L2-only. Tuned with `TwoTierCacheConfig`
  (`l1_max_capacity`, `l1_ttl_sec`, `l1_time_to_idle_sec`, `enable_l1`).

### Changed

- **Feature `moka` renamed to `moka-cache`**, now a default feature.

## [0.1.2] - 2026-02-26

### Changed

- **Breaking**: `expires_in`, `refresh_token` and `scope` are optional in
  `AccessTokenResponse`, `RefreshTokenResponse` and `AuthSession`, as OAuth2/OIDC
  allows. `calculate_token_expiration` takes and returns `Option`. Token refresh is
  skipped when there is no expiry or no refresh token.

## [0.1.1] - 2026

### Added

- **Configurable auth routes base path**: `OAuthConfigurationBuilder::with_base_path()`
  (default `/auth`; trailing slashes are removed).
- **`PROVIDER_EXAMPLES.md`**: Google, GitHub, Keycloak, Microsoft Azure AD, Okta and
  Auth0, with setup steps, environment variables and the right logout handler.

### Fixed

- **Docs**: Google and GitHub examples no longer set an `end_session_endpoint` (neither
  supports OIDC logout).

### Changed

- **Docs**: when to use `DefaultLogoutHandler` vs `OidcLogoutHandler`, OIDC
  RP-Initiated Logout, and custom `LogoutHandler` examples, across README,
  `DOCUMENTATION.md` and `QUICK_REFERENCE.md`.

## [0.1.0] - 2026

### Added

- Initial release
- OAuth2/OIDC authentication support
- PKCE (Proof Key for Code Exchange) implementation
- Automatic token refresh for ID tokens and access tokens
- Pluggable cache backends with Redis support
- Secure session management with encrypted cookies
- Type-safe extractors (AuthSession, AccessToken, IdToken, OptionalAccessToken, OptionalIdToken)
- Logout handlers (DefaultLogoutHandler, OidcLogoutHandler)
- Customizable logout handler trait
- Comprehensive documentation and examples
