# axum-oidc-client API Documentation (v0.8.0)

Complete API documentation and usage guide for the axum-oidc-client library.

## Table of Contents

1. [Overview](#overview)
2. [Core Concepts](#core-concepts)
3. [API Reference](#api-reference)
4. [Usage Patterns](#usage-patterns)
5. [Security Guidelines](#security-guidelines)
6. [Examples](#examples)
7. [Testing](#testing)

## Overview

`axum-oidc-client` is a comprehensive OAuth2/OIDC authentication library for Axum web applications. It provides:

- Full OAuth2 and OpenID Connect protocol support
- PKCE (Proof Key for Code Exchange) for enhanced security
- Automatic ID token and access token refresh using OAuth2 refresh token flow
- Pluggable cache backends with two-tier in-memory (Moka L1) and Redis support
- Encrypted session management
- Type-safe extractors with automatic ID token and access token refresh
- Flexible logout handlers
- Standalone JWT validation via `JwtLayer`, independent of the full OAuth2 session stack

## Feature Flags

### Top-level (default)

| Flag | Default | Description |
|---|---|---|
| `server` | ✅ | Bundles Axum (without its default features), `time`, `http`, `tower`, `tracing`, and tokio (`rt` and `sync` only; the application enables the runtime features it uses, e.g. `full`). Required for running as an HTTP server. Omit when targeting WASM. (`axum-extra`, PKCE and `uuid` come with `authentication`.) |
| `authentication` | ✅ | Full OAuth2/OIDC stack (session management, cache, extractors, logout). Implied by every cache feature. |
| `jwt` | ✅ | JWT validation via `JwtLayer`, `OidcClaims`, `JwtConfiguration`, `JwtConfigurationBuilder`. |

### reqwest TLS backends (exactly one should be enabled)

| Flag | Default | Description |
|---|---|---|
| `reqwest-rustls-tls` | ✅ | rustls TLS for reqwest (recommended). |
| `reqwest-native-tls` | ❌ | System native-tls for reqwest. |
| `reqwest-native-tls-vendored` | ❌ | Vendored native-tls for reqwest. |

### Cache backends (each implies `authentication`)

| Flag | Default | Description |
|---|---|---|
| `moka-cache` | ✅ | Two-tier in-process Moka L1 cache (`TwoTierAuthCache`). |
| `redis` | ❌ | Redis L2 backend without TLS (`redis://`, `redis+unix://`; `rediss://` needs a TLS flag below). |
| `redis-rustls` | ❌ | Redis L2 backend with rustls TLS. |
| `redis-native-tls` | ❌ | Redis L2 backend with native-tls TLS. Mutually exclusive with `redis-rustls`. |
| `sql-cache-postgres` | ❌ | PostgreSQL SQL cache backend. |
| `sql-cache-mysql` | ❌ | MySQL/MariaDB SQL cache backend. |
| `sql-cache-sqlite` | ❌ | SQLite SQL cache backend. |
| `sql-cache-all` | ❌ | All three SQL cache backends. |

### Crates

The cache types live in separate crates that the `axum-oidc-client` features pull in; the public paths of `axum-oidc-client` are unchanged.

| Crate | Role | Pulled in by | Re-exported as |
|---|---|---|---|
| [`oidc-session-core`](https://crates.io/crates/oidc-session-core) | `AuthSession`, the `AuthCache` trait, `Error`, `redact` | always | `authentication::{session, cache}`, `errors` |
| [`oidc-session-moka-cache`](https://crates.io/crates/oidc-session-moka-cache) | Moka L1 and `TwoTierAuthCache` | `moka-cache` | `authentication::moka` (alias `cache`) |
| [`oidc-session-redis-cache`](https://crates.io/crates/oidc-session-redis-cache) | Redis `AuthCache`; features `rustls` / `native-tls` | `redis`, `redis-rustls`, `redis-native-tls` | `authentication::redis` (alias `redis`) |
| [`oidc-session-sqlx-cache`](https://crates.io/crates/oidc-session-sqlx-cache) | SQL `AuthCache`; features `postgres` / `mysql` / `sqlite` | `sql-cache-postgres`, `sql-cache-mysql`, `sql-cache-sqlite` | `authentication::sql_cache` (alias `sql_cache`) |
| [`oidc-session-hiqlite-cache`](https://crates.io/crates/oidc-session-hiqlite-cache) | Hiqlite (Raft-replicated SQLite) `AuthCache`, persisted on disk; best as L2 behind `TwoTierAuthCache` | none: depend on the crate directly | not re-exported |

Most applications only depend on `axum-oidc-client` and enable a cache feature. Depend on a cache crate directly to use a backend without the middleware, or to implement a new backend: implement `oidc_session_core::cache::AuthCache` (see the `MyCache` example further down) and pass it to `AuthenticationLayer`; a backend crate then needs only `oidc-session-core`, not Axum.

### WASM target

| Flag | Default | Description |
|---|---|---|
| `wasm` | ❌ | Enables JWT support without server-side Axum dependencies. Use instead of `default` when targeting `wasm32-unknown-unknown`. Configure any required `getrandom` backend in your final application. The `server` feature must **not** be enabled alongside `wasm`. |

## Core Concepts

### Authentication Flow

1. **User Request** → User accesses a protected route
2. **Auth Check** → The route's extractor (e.g. `AuthSession`) looks up the session; without a valid
   session it rejects with `401 Unauthorized` (the library does not redirect automatically)
3. **Start Login** → The app sends the user to `GET /auth?redirect=/original/path` (e.g. a login link,
   or a redirect from an `OptionalAuthSession` handler), which redirects to the OAuth provider
4. **User Authenticates** → User logs in at provider
5. **Callback** → Provider redirects to `/auth/callback` with code
6. **Token Exchange** → Application exchanges code for tokens (with PKCE)
7. **Session Creation** → Session stored in cache, cookie set
8. **Access Granted** → User lands on the `redirect` path (or `/`)

### Token Refresh Flow

When a token expires, the library automatically handles refresh:

1. **Expiration Detection** → Extractor checks if token is expired
2. **Refresh Request** → Uses refresh token to request new access token
3. **Token Update** → Receives new access token and expiration time
4. **Session Update** → Updates session with new token information
5. **Cache Sync** → Saves updated session to cache
6. **Transparent Access** → Handler receives fresh token automatically

### PKCE (Proof Key for Code Exchange)

PKCE enhances OAuth2 security by:

- Generating a cryptographic random string (code verifier)
- Creating a challenge from the verifier (using S256 or Plain method)
- Sending the challenge during authorization
- Sending the verifier during token exchange
- Provider validates verifier matches challenge

### Cookies

The authentication layer uses two private (encrypted) cookies, both `HttpOnly` and `Secure`:

| Cookie         | Set by          | Path                    | SameSite | Lifetime          | Purpose                                                                 |
| -------------- | --------------- | ----------------------- | -------- | ----------------- | ----------------------------------------------------------------------- |
| `AUTH_STATE`   | `GET /auth`     | path of `redirect_uri`  | `Lax`    | 10 minutes        | Binds an in-flight login to the browser that started it (login CSRF protection). Removed when its own callback completes, successfully or not. |
| `AUTH_SESSION` | `/auth/callback`| `/`                     | `Strict` | `session_max_age`, renewed by each request while the session exists | Identifies the server-side session.                                     |

`AUTH_STATE` must be `SameSite=Lax`: the provider sends the browser back to the callback with a
top-level cross-site redirect, on which browsers drop `Strict` cookies. Its path is the path of
`redirect_uri` (normally `<base_path>/callback`; falls back to `<base_path>/callback` when
`redirect_uri` is not an absolute URL), so it also reaches the callback when the router is nested
or behind a proxy that strips a path prefix.

**When the session no longer exists** (expired, logged out, or replaced by a new login), the
middleware stops renewing `AUTH_SESSION` but does not remove it; it expires on its own (at most
`session_max_age` after its last renewal). Removing it would be unsafe: a request still in flight
with the old cookie while the user logs in again (for example in another tab) would answer with a
removal that deletes the new session cookie. The dead cookie no longer authenticates, with one
exception: with `TwoTierAuthCache` and several replicas, a replica whose L1 still holds a copy of
the session serves one more request with it, whose session extension then evicts the copy (see
the "Multiple replicas" note in the cache section). Until the cookie expires, each request carrying
it costs one session extension (a Redis `EXPIRE` / SQL `UPDATE` that finds nothing) plus one session
read per authentication extractor the handler uses. This only concerns sessions ended early
(re-login, logout elsewhere, a dead refresh token, a cache flush): an idle session and its cookie
expire together. Logout removes the cookie explicitly.

**Known limitation: a renewal in flight during a re-login.** Every request with a live session
renews `AUTH_SESSION` (the auth and logout routes excepted). If such a request has already
extended its session and its response is still on the way (a slow network, or a proxy that
buffers the response before forwarding it) when the user completes a login in another tab, the
login invalidates the old session and sets the new cookie, and the late response then arrives
with the renewed *old* cookie. The browser keeps whichever `Set-Cookie` it applied
last, so the old cookie replaces the new one and the next request finds no session: the user has
to log in once more. There is no security impact (the old session is already invalidated), and the
window is only the time between that request's session extension and its response reaching the
browser. It is accepted rather than fixed: any fix changes the cookie contract or the documented
idle timeout, and re-issuing the new session to a request carrying the old cookie would let a
stolen cookie take over the new session. `tests/release_scenarios.rs` pins the behaviour.

**Logging in again** replaces the browser's session: after a successful callback, the previous
session is removed from the cache. Because `AUTH_SESSION` is `Strict` and usually not sent to the
callback, `GET /auth` records the current session id inside the encrypted `AUTH_STATE` cookie. If
the login is abandoned, the previous session is left untouched.

The callback is rejected with `400 Bad Request` ("Invalid or expired login state") when the
`state` returned by the provider does not match the browser's `AUTH_STATE` cookie. One login can be
in flight per browser: starting a second login (for example in another tab) replaces the cookie
and the first login's callback is then rejected. A rejected callback whose `state` belongs to
another login leaves the cookie in place, so the login in progress can still complete: a stale tab
or a crafted callback link cannot end it.

## API Reference

> **Module restructuring note (v0.4.0):** All authentication-related modules are now organised
> under `authentication/` with backward-compatible re-exports at their original paths. No existing
> code needs to change.
>
> | Old path | New canonical path | Still works? |
> |---|---|---|
> | `auth::AuthenticationLayer` | `authentication::AuthenticationLayer` | ✅ via alias |
> | `auth_builder::OAuthConfigurationBuilder` | `authentication::builder::OAuthConfigurationBuilder` | ✅ via alias |
> | `auth_cache::AuthCache` | `authentication::cache::AuthCache` | ✅ via alias |
> | `auth_session::AuthSession` | `authentication::session::AuthSession` | ✅ via alias |
> | `cache::TwoTierAuthCache` | `authentication::moka::TwoTierAuthCache` | ✅ via alias |
> | `sql_cache::SqlAuthCache` | `authentication::sql_cache::SqlAuthCache` | ✅ via alias |
> | `logout::*` | `authentication::logout::*` | ✅ via alias |

### Module: `sql_cache`

SQL database cache backend implementing [`AuthCache`](crate::auth_cache::AuthCache) via [`sqlx`](https://crates.io/crates/sqlx). Provides PostgreSQL, MySQL/MariaDB, and SQLite backends as an alternative L2 cache to Redis (requires one of the `sql-cache-*` feature flags).

#### `SqlCacheConfig`

```rust
pub struct SqlCacheConfig {
    /// Database connection URL. Examples:
    ///   PostgreSQL: "postgresql://user:pass@host/dbname"
    ///   MySQL:      "mysql://user:pass@host/dbname"
    ///   SQLite:     "sqlite://path/to/file.db" or "sqlite://:memory:"
    pub connection_string: String,        // required — no default
    pub max_connections: u32,             // default: 20
    pub min_connections: u32,             // default: 2
    pub cleanup_interval_sec: u64,        // default: 300 (5 min)
    pub table_name: String,               // default: "oidc_cache"
    pub acquire_timeout_sec: u64,         // default: 30
    pub code_verifier_ttl_sec: i64,       // default: 60
    pub session_ttl_sec: i64,             // default: 3600 (until login sets session_max_age)
    pub postgres_autovacuum: Option<PostgresAutovacuum>, // default: None (PostgreSQL only)
}
```

`SqlCacheConfig` and `PostgresAutovacuum` are `#[non_exhaustive]`, so new optional fields can be
added without a breaking change. Outside the crate they cannot be built with a struct expression
(not even `SqlCacheConfig { .., ..Default::default() }`): start from `Default::default()` and assign
the fields you need:

```rust
let mut config = SqlCacheConfig::default();
config.connection_string = "postgresql://user:pass@localhost/mydb".to_string();
config.max_connections = 20;
```

#### `SqlAuthCache`

```rust
use axum_oidc_client::sql_cache::{SqlAuthCache, SqlCacheConfig};
use std::sync::Arc;

// SQLite — ideal for development and single-instance deployments
let mut config = SqlCacheConfig::default();
config.connection_string = "sqlite://cache.db".to_string();
let cache = Arc::new(SqlAuthCache::new(config).await?);
cache.init_schema().await?;  // creates table + index (idempotent, safe to call on every startup)

// PostgreSQL
let mut config = SqlCacheConfig::default();
config.connection_string = "postgresql://user:pass@localhost/mydb".to_string();
config.max_connections = 20;
let cache = Arc::new(SqlAuthCache::new(config).await?);
cache.init_schema().await?;
```

**Methods:**

| Method                          | Description                                                          |
|---------------------------------|----------------------------------------------------------------------|
| `SqlAuthCache::new(config)`     | Async constructor; starts background cleanup task                    |
| `cache.init_schema()`           | Creates table + index (idempotent; call once on startup)             |
| `cache.shutdown()`              | Gracefully stops the background cleanup task                         |
| `cache.config()`                | Returns a reference to the `SqlCacheConfig` used at construction     |

**Schema** (created by `init_schema()`, table name from `SqlCacheConfig::table_name`):

```sql
-- PostgreSQL
CREATE UNLOGGED TABLE IF NOT EXISTS oidc_cache (
    cache_key   VARCHAR(255) PRIMARY KEY,
    cache_value TEXT         NOT NULL,
    expires_at  BIGINT       NOT NULL   -- Unix timestamp (seconds)
);
CREATE INDEX IF NOT EXISTS idx_oidc_cache_expires ON oidc_cache (expires_at);

-- MySQL / MariaDB and SQLite use a regular (logged) table; on MySQL `cache_value` is MEDIUMTEXT.
```

> **PostgreSQL note:** The table is declared `UNLOGGED` because it holds ephemeral cache data
> (PKCE code verifiers and auth sessions) that does not need to survive a crash or server restart.
> `UNLOGGED` tables bypass WAL writes, giving significantly higher write throughput and lower I/O.
> The trade-off — the table is truncated automatically on crash recovery — is acceptable for a
> cache: on restart the application simply re-authenticates any affected sessions.

**Key prefixes used internally:**

| Prefix      | Entry type              |
|-------------|-------------------------|
| `cv:`       | PKCE code verifiers     |
| `session:`  | Auth sessions (JSON)    |

**TTL management:**
- All reads include `AND expires_at > <now>` so expired rows are never returned (lazy deletion).
- A background Tokio task purges expired rows in batches of 1 000 rows at `cleanup_interval_sec` intervals. Stop it with `cache.shutdown().await`.

**PostgreSQL: VACUUM after bulk deletes (recommended):**

PostgreSQL uses MVCC (Multi-Version Concurrency Control): a `DELETE` statement does not immediately
free disk pages — it marks rows as "dead" tuples that are reclaimed only when a `VACUUM` pass runs
over the table. On a high-churn cache table this can cause table bloat if dead tuples accumulate
faster than `autovacuum` reclaims them.

`autovacuum` (enabled by default in all modern PostgreSQL installations) will eventually reclaim
dead tuples automatically, but for a dedicated cache table with high write/delete throughput it is
good practice to tune it aggressively and/or schedule a manual `VACUUM`:

*1. Tune `autovacuum` per-table.* Set the optional `postgres_autovacuum` field and `init_schema()`
applies it with an idempotent `ALTER TABLE ... SET (...)` (also on a table that already exists).
`None` (the default) leaves the table's autovacuum settings untouched; MySQL and SQLite ignore it.

```rust
use axum_oidc_client::sql_cache::{PostgresAutovacuum, SqlCacheConfig};

let mut config = SqlCacheConfig::default();
config.connection_string = "postgresql://user:pass@localhost/mydb".to_string();
// Vacuum and analyze after 1 % of the rows change (never before 50), 2 ms cost delay:
config.postgres_autovacuum = Some(PostgresAutovacuum::aggressive());

// Or set only what you need; every field is optional:
let mut autovacuum = PostgresAutovacuum::default();
autovacuum.vacuum_scale_factor = Some(0.02);   // 0.0..=100.0 (server default 0.2)
autovacuum.vacuum_threshold = Some(100);       // 0..=2147483647 (server default 50)
autovacuum.analyze_scale_factor = Some(0.02);  // 0.0..=100.0 (server default 0.1)
autovacuum.analyze_threshold = Some(100);      // 0..=2147483647 (server default 50)
autovacuum.vacuum_cost_delay_ms = Some(2.0);   // 0.0..=100.0 ms
config.postgres_autovacuum = Some(autovacuum);
```

`SqlAuthCache::new` rejects an out-of-range value with `Error::InvalidConfiguration`. Only the
fields you set are changed; setting the field back to `None` later does not undo a previous
`ALTER TABLE`. The role that creates the table owns it, which `ALTER TABLE` needs. The equivalent
SQL, if you prefer to manage it outside the application (run once after `init_schema`, idempotent):

```sql
ALTER TABLE oidc_cache SET (
    autovacuum_vacuum_scale_factor  = 0.01,  -- vacuum after 1 % of rows change (default: 20 %)
    autovacuum_analyze_scale_factor = 0.01,  -- analyze after 1 % of rows change (default: 10 %)
    autovacuum_vacuum_cost_delay    = 2       -- ms; lower = faster vacuum at the cost of more I/O
);
```

*2. Manual `VACUUM` forms — choose the right one for your situation:*

```sql
-- Standard: reclaim dead tuples without locking the table. Safe for production.
VACUUM oidc_cache;

-- Recommended for scheduled maintenance: also refreshes planner statistics.
VACUUM ANALYZE oidc_cache;

-- Full rewrite: maximum space reclamation, but takes an ACCESS EXCLUSIVE lock.
-- Only use during a maintenance window when no live traffic hits the cache.
VACUUM FULL oidc_cache;
```

*3. Schedule via system cron (outside the database):*

```text
# Run VACUUM ANALYZE on the cache table every night at 03:00.
0 3 * * *  psql -U myuser -d mydb -c "VACUUM ANALYZE oidc_cache;"
```

*4. Schedule via `pg_cron` (entirely inside PostgreSQL — no external cron needed):*

```sql
-- Install the extension once per database cluster (superuser required).
CREATE EXTENSION IF NOT EXISTS pg_cron;

-- Schedule VACUUM ANALYZE every night at 03:00 server time.
SELECT cron.schedule(
    'vacuum-oidc-cache',         -- unique job name
    '0 3 * * *',                 -- standard cron expression
    'VACUUM ANALYZE oidc_cache'  -- SQL statement to execute
);

-- Inspect scheduled jobs.
SELECT * FROM cron.job;

-- Remove the job when it is no longer needed.
SELECT cron.unschedule('vacuum-oidc-cache');
```

> **Note:** Because the cache table is declared `UNLOGGED`, PostgreSQL already skips WAL writes
> for all DML. `VACUUM` itself is not WAL-logged either, so the combination of `UNLOGGED` +
> regular `VACUUM` gives the best trade-off between write performance, storage efficiency, and
> query-planner accuracy.

**MySQL / MariaDB: no `VACUUM` equivalent needed:**

InnoDB removes deleted row versions in the background (purge threads), so there is nothing to
schedule and no per-table setting to tune. Space freed by deleted rows is reused by later inserts,
so the table file settles at about the size of the peak number of live rows. It does not shrink
after an unusual spike (for example a mass login followed by mass expiry). If disk usage after such
a spike matters, run `OPTIMIZE TABLE oidc_cache` occasionally, from a maintenance window or a cron
job. For InnoDB it is mapped to `ALTER TABLE ... FORCE`, which rebuilds the table (online, with only
brief exclusive locks) and, with `innodb_file_per_table` enabled, returns space to the operating
system. The library never runs it for you: a rebuild is extra I/O that belongs in your schedule.
The example Docker stack (`examples/docker/docker-compose.mysql.yml`) shows a nightly
`OPTIMIZE TABLE` / `ANALYZE TABLE` sidecar.

**Composing with `TwoTierAuthCache` (Moka L1 + SQL L2):**

```rust
use axum_oidc_client::sql_cache::{SqlAuthCache, SqlCacheConfig};
use axum_oidc_client::cache::{TwoTierAuthCache, config::TwoTierCacheConfig};
use axum_oidc_client::auth_cache::AuthCache;
use std::sync::Arc;

let mut sql_config = SqlCacheConfig::default();
sql_config.connection_string = "postgresql://user:pass@localhost/mydb".to_string();
let sql = Arc::new(SqlAuthCache::new(sql_config).await?);
sql.init_schema().await?;

let cache: Arc<dyn AuthCache + Send + Sync> = Arc::new(
    TwoTierAuthCache::new(
        Some(sql as Arc<dyn AuthCache + Send + Sync>),
        TwoTierCacheConfig::default(),
    )?
);
```

**Database-specific notes:**

| Database      | Feature flag          | UPSERT syntax                                | Notes                                                         |
|---------------|-----------------------|----------------------------------------------|---------------------------------------------------------------|
| PostgreSQL    | `sql-cache-postgres`  | `INSERT … ON CONFLICT … DO UPDATE`           | Uses `UNLOGGED TABLE` — no WAL writes, higher write throughput|
| MySQL/MariaDB | `sql-cache-mysql`     | `INSERT … ON DUPLICATE KEY UPDATE`           | Use InnoDB engine; utf8mb4 charset                            |
| SQLite        | `sql-cache-sqlite`    | `INSERT OR REPLACE INTO …`                   | Enable WAL mode for better concurrency in prod                |

### Module: `cache`

Two-tier authentication cache combining a fast in-process [Moka](https://crates.io/crates/moka) L1 cache with any `AuthCache` implementation as the L2 backend (requires the `moka-cache` feature, **enabled by default**).

#### `TwoTierAuthCache`

```rust
use axum_oidc_client::cache::{TwoTierAuthCache, config::TwoTierCacheConfig};
use axum_oidc_client::auth_cache::AuthCache;
use std::sync::Arc;

// L1-only (pure in-memory, no external dependency)
let cache: Arc<dyn AuthCache + Send + Sync> = Arc::new(
    TwoTierAuthCache::new(None, TwoTierCacheConfig::default())?
);

// Two-tier: Moka L1 + Redis L2 (requires both `moka-cache` and `redis` features)
let redis = Arc::new(axum_oidc_client::redis::AuthCache::new("redis://127.0.0.1/", 3600)?);
let cache: Arc<dyn AuthCache + Send + Sync> = Arc::new(
    TwoTierAuthCache::new(Some(redis), TwoTierCacheConfig {
        l1_max_capacity: 10_000,
        l1_ttl_sec: 3600,
        l1_time_to_idle_sec: Some(1800),
        enable_l1: true,
    })?
);
```

**Cache-aside behaviour:**

| Operation  | L1 (Moka)                         | L2 (backend)                            |
|------------|-----------------------------------|-----------------------------------------|
| Read (auth session) | Check first; on miss, read L2 | Read on L1 miss; populates L1      |
| Read (code verifier) | Only in L1-only mode (separate verifier cache) | Read when present |
| Write (auth session) | Write                   | Write first (source of truth)           |
| Write (code verifier) | Only in L1-only mode (60 s) | Write when present                 |
| Invalidate | Remove                            | Remove                                  |
| Extend (auth session) | If L2 extended: set the entry's lifetime to `ttl` (an entry past it is a miss); remove if L2 reports it gone | Extend first (source of truth) |
| Reload (auth session, before a refresh) | Replace with the L2 session; remove if L2 has none | Read (source of truth) |

> **Multiple replicas:** L1 is local to each process. A logout or token
> refresh on one replica updates L2 and that replica's L1 only; another
> replica keeps serving its own L1 copy (each request renews its TTL).
> Replicas may therefore hold different access and ID tokens for the same
> session, each valid until it expires. Before refreshing an expired access
> token, the middleware re-reads the session from L2
> (`AuthCache::reload_auth_session`): a session another replica has already
> refreshed is reused, otherwise the refresh uses the latest refresh token in
> L2. A logout elsewhere is detected by the next session extension, which
> finds the session gone from L2 and evicts the copy; that response does not
> renew the session cookie.

> **Note:** PKCE code verifiers are short-lived (60 s), single-use values.
> When an L2 backend is present they are stored **only in L2**, so a login
> started on one instance can be completed on another and a consumed verifier
> is gone on every instance. In L1-only mode they live in L1 for 60 s (capped
> by `l1_ttl_sec`; a shorter `l1_time_to_idle_sec` limits the time to complete
> the login), in a cache of their own with the same capacity as the session
> cache: login
> requests need no authentication, so a flood of them evicts other pending
> logins (whose callback then answers "start the login again"), never
> sessions. Rate-limit the login route to protect pending logins too.

#### `TwoTierCacheConfig`

Configuration struct to tune L1 behaviour:

```rust
pub struct TwoTierCacheConfig {
    /// Maximum number of entries in the Moka L1 cache (LRU eviction; must be > 0).
    /// Default: 10_000
    pub l1_max_capacity: u64,
    /// Time-to-live per entry in seconds. Default: 3600
    pub l1_ttl_sec: u64,
    /// Optional idle-eviction timeout in seconds. Default: None
    pub l1_time_to_idle_sec: Option<u64>,
    /// Set to false to bypass Moka entirely (useful for testing). Default: true
    pub enable_l1: bool,
}
```

> **Session lifetime in L1:** each L1 entry keeps the lifetime given by the last
> `extend_auth_session` (`session_max_age`, renewed by every request) and is never
> served past it, in L1-only and two-tier mode alike. `l1_ttl_sec` /
> `l1_time_to_idle_sec` bound the entry as well: in **L1-only mode** keep
> `l1_ttl_sec` (and `l1_time_to_idle_sec`) at or above `session_max_age`, or idle
> sessions end earlier than `session_max_age`.

> **Capacity:** L1 uses LRU eviction. When `l1_max_capacity` is reached, a new
> entry is always stored and the least-recently-used one is evicted. In
> L1-only mode an evicted session is lost (the user must log in again), so size
> `l1_max_capacity` above the expected number of concurrent sessions. PKCE
> verifiers of logins in progress use a separate cache of the same capacity in
> that mode. In two-tier mode an evicted entry is re-read from L2.
> `TwoTierAuthCache::new` rejects `l1_max_capacity: 0` when L1 is enabled.

### Module: `auth`

Core authentication types and middleware.

#### `AuthenticationLayer`

Tower layer that adds OAuth2 authentication to your Axum application.

```rust
pub struct AuthenticationLayer {
    configuration: Arc<OAuthConfiguration>,
    cache: Arc<dyn AuthCache + Send + Sync>,
    logout_handler: Arc<dyn LogoutHandler>,
}

/// Backward-compatible type alias — existing code using `AuthLayer` continues to compile.
/// `AuthLayer` and `AuthenticationLayer` are identical; use whichever you prefer.
pub type AuthLayer = AuthenticationLayer;

impl AuthenticationLayer {
    pub fn new(
        configuration: Arc<OAuthConfiguration>,
        cache: Arc<dyn AuthCache + Send + Sync>,
        logout_handler: Arc<dyn LogoutHandler>,
    ) -> Result<Self, Error>
}
```

**Usage:**

```rust
let layer = AuthenticationLayer::new(config, cache, logout_handler)?; // fails if the HTTP client can't be built (e.g. bad custom_ca_cert)
// AuthLayer is a backward-compatible alias: AuthLayer::new(…) also works.
app.layer(layer)
```

**Methods:**

- `new()` - Create a new `AuthenticationLayer`
- `with_logout_handler()` - Alias for `new()` (backwards compatibility)

#### `OAuthConfiguration`

OAuth2/OIDC configuration container.

**Fields:**

- `private_cookie_key: Key` - Session encryption key
- `client_id: String` - OAuth2 client identifier
- `base_path: String` - Base path for authentication routes (default: "/auth")
- `client_secret: String` - OAuth2 client secret
- `audience: Option<String>` - Optional `audience` query parameter sent to the authorization endpoint
- `redirect_uri: String` - Callback URI
- `authorization_endpoint: String` - Provider's auth endpoint
- `token_endpoint: String` - Provider's token endpoint
- `end_session_endpoint: Option<String>` - OIDC logout endpoint
- `post_logout_redirect_uri: String` - Post-logout redirect
- `scopes: String` - Requested scopes (space-separated)
- `code_challenge_method: CodeChallengeMethod` - PKCE method
- `custom_ca_cert: Option<String>` - Custom CA certificate path
- `http_timeouts: HttpTimeouts` - Connect (default 10 s) and total (default 30 s) timeouts of outbound requests
- `session_max_age: i64` - Session duration (seconds)
- `token_max_age: Option<i64>` - Token duration (seconds)

#### `CodeChallengeMethod`

PKCE code challenge methods.

```rust
pub enum CodeChallengeMethod {
    S256,   // SHA-256 (recommended)
    Plain,  // Plain text (not recommended)
}
```

#### `LogoutHandler` Trait

Customize logout behavior.

```rust
pub trait LogoutHandler: Send + Sync {
    fn handle_logout<'a>(
        &'a self,
        parts: &'a mut Parts,
        configuration: Arc<OAuthConfiguration>,
        cache: Arc<dyn AuthCache + Send + Sync>,
    ) -> BoxFuture<'a, Result<Response, Error>>;
}
```

**Implementations:**

- `DefaultLogoutHandler` - Simple logout with redirect
- `OidcLogoutHandler` - OIDC logout with provider notification

### Module: `auth_builder`

Builder pattern for OAuth configuration.

#### `OAuthConfigurationBuilder`

Fluent API for building configurations.

**Methods:**

| Method                               | Required | Description                                        |
| ------------------------------------ | -------- | -------------------------------------------------- |
| `with_issuer(url).await?`            | No*      | OIDC auto-discovery: populates `authorization_endpoint`, `token_endpoint`, and `end_session_endpoint` from the provider's discovery document, and selects `client_secret_post` when the document advertises it without `client_secret_basic`. Fails if the document's `issuer` differs from `url` (a trailing `/` is tolerated) |
| `with_client_id(id)`                 | Yes      | Set OAuth2 client ID                               |
| `with_client_secret(secret)`         | Yes      | Set OAuth2 client secret                           |
| `with_audience(audience)`            | No       | Set optional authorization-request audience/resource identifier |
| `with_extra_auth_params(vec![(k, v)])` | No     | Add provider-specific authorization-request parameters (e.g. Google `access_type=offline`, `prompt=consent`); library-set parameters are rejected |
| `with_redirect_uri(uri)`             | Yes      | Set callback URI                                   |
| `with_authorization_endpoint(url)`   | Yes*     | Set auth endpoint (not required when using `with_issuer`) |
| `with_token_endpoint(url)`           | Yes*     | Set token endpoint (not required when using `with_issuer`) |
| `with_private_cookie_key(key)`       | Yes      | Set session encryption key                         |
| `with_session_max_age(seconds)`      | Yes      | Set session duration                               |
| `with_scopes(scopes)`                | No       | Set OAuth scopes (default: openid, email, profile) |
| `with_code_challenge_method(method)` | No       | Set PKCE method (default: S256)                    |
| `with_client_auth_method(method)`    | No       | Token-endpoint client authentication: `SecretBasic` (default) or `SecretPost` (credentials in the request body; for providers that only accept it, e.g. Apple, LinkedIn). An explicit setting wins over discovery |
| `with_end_session_endpoint(url)`     | No       | Set OIDC logout endpoint                           |
| `with_post_logout_redirect_uri(uri)` | Yes      | Set post-logout redirect (`build()` fails without it) |
| `with_logout_callback_uri(uri)`      | No       | OIDC logout callback (absolute URL). When set, `OidcLogoutHandler` sends it to the provider **instead of** `post_logout_redirect_uri`, so register it there; needed for `?redirect=` to survive a provider logout |
| `with_custom_ca_cert(path)`          | No       | Set custom CA certificate                          |
| `with_http_timeouts(connect, total)` | No       | Outbound request timeouts (default: 10 s / 30 s)   |
| `with_expected_issuer(issuer)`       | No       | Issuer the ID token's `iss` must equal (set by `with_issuer`) |
| `with_token_max_age(seconds)`        | No       | Set token max age                                  |
| `with_token_request_redirect_uri(bool)` | No    | Include `redirect_uri` in the token request (default: `true`; set `false` for providers that reject it) |
| `build()`                            | -        | Build the configuration                            |

> *When `with_issuer` is used, `with_authorization_endpoint` and `with_token_endpoint` are not
> required because the endpoints are populated automatically from the provider's OIDC discovery
> document. You may still call them explicitly to override individual values if needed.

**OIDC Auto-Discovery Example:**

Use `with_issuer` to automatically populate `authorization_endpoint`, `token_endpoint`, and
`end_session_endpoint` from the provider's `/.well-known/openid-configuration` document:

```rust
// Auto-populate authorization_endpoint, token_endpoint, end_session_endpoint
let config = OAuthConfigurationBuilder::default()
    .with_issuer("https://accounts.google.com").await?
    .with_client_id("your-client-id")
    .with_client_secret("your-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key(&env::var("COOKIE_KEY")?)
    .with_session_max_age(1800)
    .build()?;
```

**Manual Endpoint Example:**

```rust
let config = OAuthConfigurationBuilder::default()
    .with_client_id("client-id")
    .with_client_secret("client-secret")
    .with_audience("https://api.example.com") // Optional: request an API/resource audience
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_authorization_endpoint("https://provider.com/oauth/authorize")
    .with_token_endpoint("https://provider.com/oauth/token")
    .with_private_cookie_key("your-secret-key-at-least-32-bytes")
    .with_session_max_age(1800)
    .with_base_path("/auth")  // Optional, default is "/auth"
    .build()?;
```

`with_audience(...)` affects the OAuth/OIDC authorization redirect by adding an `audience` query parameter. It is separate from `JwtConfigurationBuilder::with_audience(...)`, which validates the `aud` claim on incoming bearer tokens.

**Custom Base Path Example:**

```rust
let config = OAuthConfigurationBuilder::default()
    .with_base_path("/api/auth")  // Custom base path
    .with_redirect_uri("http://localhost:8080/api/auth/callback")  // Match base_path
    // ... other config
    .build()?;
```

**Nested routers and reverse proxies:** `base_path` is the path the middleware *sees*. If the
router is mounted with `Router::nest("/app", …)`, or a reverse proxy strips a path prefix before
forwarding, the browser uses a longer public path. Keep `base_path` as seen by the middleware and
set `redirect_uri` to the public URL:

```rust
// Public URL: https://example.com/app/auth/callback
// The middleware sees /auth/callback (nested under /app, or prefix stripped by the proxy).
let config = OAuthConfigurationBuilder::default()
    .with_base_path("/auth")
    .with_redirect_uri("https://example.com/app/auth/callback")
    // ... other config
    .build()?;
```

The login-state cookie is scoped to the path of `redirect_uri`, so the browser sends it to the
public callback. `build()` logs a warning when the `redirect_uri` path does not end with
`<base_path>/callback`, which usually means the callback route will never be reached.

### Module: `auth_cache`

Cache trait and implementations.

#### `AuthCache` Trait

**Trait** (methods return `BoxFuture`; no `async_trait` needed):

- `get_code_verifier(state)` / `set_code_verifier(state, verifier)` / `invalidate_code_verifier(state)`: PKCE code verifiers (short-lived, about 60 s).
- `take_code_verifier(state)`: return the verifier and remove it (single use). The default reads then deletes; override it atomically.
- `get_auth_session(id)` / `set_auth_session(id, session)` / `invalidate_auth_session(id)`: sessions. Never return an expired session.
- `reload_auth_session(id)`: read a session from the source of truth, bypassing any process-local copy, and update that copy; called before a refresh token is spent. The default calls `get_auth_session`, which is correct without a local tier; override it if your cache keeps one in front of a shared store.
- `update_auth_session(id, session)`: replace a session only if it still exists, keeping its TTL. The default reads then writes; override it atomically.
- `extend_auth_session(id, ttl)`: extend a live session to `ttl` seconds (`ttl > 0`). Return `false` for a missing or expired session; never revive it.

See **Custom Implementation** below for a skeleton.

**Built-in Implementations:**

**Two-Tier Cache** (requires `moka-cache` feature, **enabled by default**):

```rust
use axum_oidc_client::cache::{TwoTierAuthCache, config::TwoTierCacheConfig};

// L1-only
let cache = TwoTierAuthCache::new(None, TwoTierCacheConfig::default())?;
```

**SQL Cache** (requires a `sql-cache-*` feature):

```rust
use axum_oidc_client::sql_cache::{SqlAuthCache, SqlCacheConfig};

let mut config = SqlCacheConfig::default();
config.connection_string = "sqlite://:memory:".to_string();
let cache = SqlAuthCache::new(config).await?;
cache.init_schema().await?;
```

**Redis Cache** (requires `redis` feature):

```rust
use axum_oidc_client::redis::AuthCache;

let cache = AuthCache::new("redis://127.0.0.1/", 3600)?;
```

Requires **Redis 6.2 or later**: PKCE verifiers are consumed atomically with `GETDEL` (6.2), and
sessions are updated with `SET … XX KEEPTTL` (6.0). On older servers logins fail at the callback
and token refreshes fail with a cache error.

**Custom Implementation:**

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

### Module: `auth_session`

Session management and token storage.

#### `AuthSession`

Contains authenticated user's session data.

**Fields:**

```rust
pub struct AuthSession {
    pub id_token: Option<String>, // None for plain OAuth2 providers
    pub access_token: String,
    pub token_type: String,
    /// None if the provider did not issue a refresh token
    pub refresh_token: Option<String>,
    /// None if the provider did not return a scope
    pub scope: Option<String>,
    /// None if neither `expires_in` nor `token_max_age` were available when the tokens
    /// were last issued (login or last refresh). When None, token refresh is disabled.
    pub expires: Option<time::OffsetDateTime>,
}
```

**Auto-Refresh:**
The `AuthSession` extractor automatically refreshes expired tokens when used in route handlers. If the session's access token has expired and a `refresh_token` is present, the extractor:

1. Uses the refresh token to obtain a new access token
2. Updates all token fields (`access_token`, `id_token` if provided, `expires` if new expiry info is returned)
3. Saves the updated session to cache
4. Returns the refreshed session to your handler

When `expires` is `None`, the refresh logic is skipped (no expiry info was available at session creation).
When `refresh_token` is `None`, expired sessions require re-authentication.

This means you never need to manually check expiration or refresh tokens.

**Usage as Extractor:**

```rust
async fn protected(session: AuthSession) -> String {
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    let scope = session.scope.as_deref().unwrap_or("(none)");
    format!("Token expires: {} | Scopes: {}", expires, scope)
}
```

### Module: `extractors`

Type-safe extractors for route handlers with automatic ID token and access token refresh support.

All OAuth2/OIDC session extractors automatically check token expiration and refresh ID tokens and
access tokens when needed, providing seamless token management without manual intervention.

For stateless JWT validation (without a full OAuth2 session), see the
[`JwtClaims<C>`](#jwtclaimsc) and [`OptionalJwtClaims<C>`](#optionaljwtclaimsc) extractors below,
which are populated by [`JwtLayer`](#jwtlayerc).

#### `AuthSession`

Requires authentication. Rejects with `401 Unauthorized` if not authenticated (no automatic redirect). Automatically refreshes expired ID token and access token.

```rust
async fn protected_route(session: AuthSession) -> String {
    // ID token and access token are automatically refreshed if expired
    format!("Hello! Your token: {}", session.access_token)
}
```

#### `AccessToken`

Extracts only the access token with automatic refresh if expired.

```rust
use axum_oidc_client::extractors::AccessToken;

async fn api_call(token: AccessToken) -> String {
    // Access token is automatically refreshed if expired
    format!("API call with: {}", *token)
}
```

#### `IdToken`

Extracts only the ID token with automatic refresh if expired.

Plain OAuth2 providers (e.g. GitHub) issue no ID token; then `AuthSession.id_token` is `None` and
`IdToken` rejects with `500 Internal Server Error` (`Error::MissingIdToken`) — use
`OptionalIdToken` if your app must work with such providers.

```rust
use axum_oidc_client::extractors::IdToken;

async fn user_info(token: IdToken) -> String {
    // ID token is automatically refreshed if expired
    format!("User ID: {}", *token)
}
```

#### `OptionalAccessToken`

Optional access token for public routes with automatic refresh if expired.

```rust
use axum_oidc_client::extractors::OptionalAccessToken;

async fn maybe_protected(OptionalAccessToken(token): OptionalAccessToken) -> String {
    match token {
        Some(access_token) => format!("Authenticated with: {}", access_token),
        None => format!("Public access"),
    }
}
```

#### `OptionalIdToken`

Optional ID token for public routes with automatic refresh if expired.

```rust
use axum_oidc_client::extractors::OptionalIdToken;

async fn public_route(OptionalIdToken(token): OptionalIdToken) -> String {
    match token {
        Some(id_token) => format!("Welcome back!"),
        None => format!("Please log in"),
    }
}
```

#### `JwtClaims<C>`

Extracts decoded JWT claims that were injected into the request extensions by [`JwtLayer<C>`](#jwtlayerc). Returns `401 Unauthorized` when the extension is absent (i.e. no valid Bearer token was presented, or `JwtLayer` was not applied to the route).

The `401` carries a `WWW-Authenticate` challenge (RFC 6750 §3): `Bearer` when the request had no
Bearer token, `Bearer error="invalid_token"` when a token was sent but not accepted. The response
body never includes the validation error.

When the token could not be checked because no usable JWKS key set was available (the cached set is
stale, past its grace period, and the provider cannot be reached), `JwtClaims<C>` answers
`503 Service Unavailable` instead, without a `WWW-Authenticate` challenge. `OptionalJwtClaims<C>`
still yields `None` in that case, and logs a warning.

Requires the `server` and `jwt` feature flags (both **enabled by default**); `authentication` is not needed.

```rust
use axum_oidc_client::jwt::JwtClaims; // or extractors::JwtClaims with `authentication`
use axum_oidc_client::jwt::OidcClaims;

async fn handler(JwtClaims(claims): JwtClaims<OidcClaims>) -> String {
    format!("sub: {}", claims.sub)
}
```

#### `OptionalJwtClaims<C>`

Same as `JwtClaims<C>` but returns `None` instead of rejecting the request when no valid token is
present. Suitable for public routes that show enriched content to authenticated callers.

Requires the `server` and `jwt` feature flags (both **enabled by default**); `authentication` is not needed.

```rust
use axum_oidc_client::jwt::OptionalJwtClaims; // or extractors::OptionalJwtClaims
use axum_oidc_client::jwt::OidcClaims;

async fn handler(OptionalJwtClaims(claims): OptionalJwtClaims<OidcClaims>) -> String {
    match claims {
        Some(c) => format!("Hello, {}!", c.sub),
        None    => "Hello, anonymous!".to_string(),
    }
}
```

### Module: `jwt`

Standalone JWT validation layer, independent of the full OAuth2/OIDC session stack. Requires the
`jwt` feature flag (**enabled by default**).

All types in `jwt::oidc` are re-exported directly from `jwt` for convenience (e.g.
`axum_oidc_client::jwt::OidcClaims`).

#### `JwtConfiguration<C>`

```rust
pub struct JwtConfiguration<C: DeserializeOwned> { /* opaque */ }
```

Holds the decoding key, validation settings (algorithm, audience, expiry), and an optional JWKS
fetched from a remote endpoint. Built exclusively via [`JwtConfigurationBuilder<C>`](#jwtconfigurationbuilderc).

#### `JwtConfigurationBuilder<C>`

Fluent builder for `JwtConfiguration<C>`. The default builder targets RS256 with `exp` validation
enabled. JWKS keys with `kty: "OKP"` and `crv: "Ed25519"` are supported; select
`Algorithm::EdDSA` for EdDSA-signed tokens.

**Methods:**

| Method | Description |
|---|---|
| `new()` | Default builder (RS256, `exp` validation enabled). |
| `with_custom_ca_cert(path)` | Trust a custom CA certificate for HTTPS requests (e.g. self-signed IdP). |
| `with_http_timeouts(connect, total)` | Connect and total timeouts of discovery and JWKS requests (default: 10 s / 30 s). Call before `with_issuer` / `with_jwks_uri`. |
| `with_decoding_key(key)` | Provide the decoding key directly (`DecodingKey` from `jsonwebtoken`). Use for HS256 shared secrets or an explicit RSA/EC/Ed25519 PEM. |
| `with_issuer(url).await?` | Perform OIDC discovery against `url/.well-known/openid-configuration`, then fetch the advertised JWKS. Populates the key set automatically. Fails if the document's `issuer` differs from `url` (a trailing `/` is tolerated). For multi-tenant endpoints whose document declares a templated issuer (Microsoft Entra `/common`, `/organizations`), use `with_jwks_uri(..)` + `with_expected_issuer(..)` instead; see [PROVIDER_EXAMPLES.md](PROVIDER_EXAMPLES.md#autodiscovery-with_issuer-and-issuer-validation). |
| `with_jwks_uri(url).await?` | Fetch a JWKS directly from `url` without OIDC discovery. |
| `with_audience(vec![...])` | Set one or more expected audience values (`aud` claim). The `aud` claim becomes required. |
| `with_algorithm(alg)` | Override the signature algorithm (default: `Algorithm::RS256`). Use `Algorithm::EdDSA` for Ed25519 keys. |
| `with_exp_validation(bool)` | Enable or disable `exp` claim validation (default: `true`). |
| `with_nbf_validation(bool)` | Enable or disable `nbf` (not-before) validation (default: `true`). Only applies when the token carries `nbf`; a future `nbf` is rejected with 60 s leeway. |
| `with_jwks_min_refresh_interval(Duration)` | Minimum interval between two JWKS refreshes (default: 60 s). Refreshes are single-flight and throttled. |
| `with_jwks_max_age(Duration)` | Maximum age of a cached JWKS key set before it is refreshed before verification (default: 300 s). Must be greater than zero and at least `with_jwks_min_refresh_interval`. If that refresh fails or is throttled, the stale set is still used for the grace period below, then tokens are rejected until a refresh succeeds. |
| `with_jwks_stale_grace(Duration)` | How long past `max_age` a stale key set may still be used when its refresh fails or is throttled (default: the `with_jwks_min_refresh_interval` value, 60 s unless changed). `Duration::ZERO` disables it; must not exceed `with_jwks_max_age`. When the grace period ends, one refresh is attempted even if the minimum refresh interval has not passed. |
| `build()` | Consume the builder and return `Result<JwtConfiguration<C>, Error>`. With a JWKS, fails with `Error::InvalidConfiguration` unless the key set has at least one key usable for the configured algorithm (matching `kty`, `alg`, and not `use: enc`). |

**Examples:**

```rust
use axum_oidc_client::jwt::{JwtConfigurationBuilder, OidcClaims};

// OIDC auto-discovery (most common for production)
let config = JwtConfigurationBuilder::<OidcClaims>::new()
    .with_issuer("https://accounts.google.com").await?
    .with_audience(vec!["my-client-id".to_string()])
    .build()?;

// Direct JWKS URI
let config = JwtConfigurationBuilder::<OidcClaims>::new()
    .with_jwks_uri("https://provider.example.com/.well-known/jwks.json").await?
    .with_audience(vec!["my-client-id".to_string()])
    .with_expected_issuer("https://provider.example.com")
    .build()?;

// Shared secret (HS256)
use jsonwebtoken::{DecodingKey, Algorithm};

let config = JwtConfigurationBuilder::<OidcClaims>::new()
    .with_decoding_key(DecodingKey::from_secret(b"secret").expect("non-empty secret"))
    .with_algorithm(Algorithm::HS256)
    .with_audience(vec!["my-client-id".to_string()])
    .with_expected_issuer("https://issuer.example.com")
    .build()?;
```

**Audience and issuer are required.** `build()` returns `Error::MissingPatameter` unless:

- an audience is set with `with_audience(..)`, or `with_insecure_skip_audience_validation()` is
  called; and
- an issuer is known — discovered by `with_issuer(..)` or set with `with_expected_issuer(..)` — or
  `with_insecure_skip_issuer_validation()` is called.

When an audience is configured, `build()` also adds `aud` to `required_spec_claims`, so a token
without an `aud` claim is rejected even if the claims type would deserialise it (for example
`aud: Option<Value>`). Providers that omit `aud` need an audience mapper, or
`with_insecure_skip_audience_validation()`.

Providers such as Google and Microsoft Entra ID sign tokens for **all** their clients with the same
keys, so a signature check alone would accept tokens issued to other applications. Only skip these
checks when the signing keys are exclusive to your application (e.g. an HS256 secret you own).

#### `JwtLayer<C>`

Tower middleware layer that validates incoming JWTs and makes their decoded claims available to
downstream handlers via request extensions.

**Behaviour:**

1. Extracts the `Authorization: Bearer <token>` header from the incoming request.
2. Removes any claims of type `C` already in the request extensions (see *Nested layers* below).
3. Decodes and validates the token against the `JwtConfiguration<C>` provided at construction.
4. On success, inserts the decoded claims as a request extension (type `C`).
5. On failure (missing header, invalid token, expired token, bad signature, etc.) the layer
   silently continues without inserting the extension — it does **not** short-circuit the request.

**Nested layers:** claims are stored by type only, so when several `JwtLayer<C>` with the same
claims type wrap a route (for example an outer layer for audience `api` on the whole router and an
inner one for `admin-api` on `/admin`), the **innermost** layer decides: a token it rejects reaches
the handler without claims, even if an outer layer accepted it. A token must be valid for the
innermost layer's configuration to be accepted on that route. Layers with different claims types
do not affect each other.

**Signing-key rotation (JWKS-backed configurations):** when a token's `kid` is not in the cached
key set, or verification with the cached key fails, the layer re-fetches the JWKS endpoint. The
new key set replaces the cached one and is shared by every clone of the configuration. Refreshes
are shared by concurrent requests and limited to one per interval (default 60 s, configurable with
`JwtConfigurationBuilder::with_jwks_min_refresh_interval(Duration)`), so tokens with random `kid`s
cannot make the server flood the provider; within the interval the current key set is reused.

Cached key sets also expire: once older than `JwtConfigurationBuilder::with_jwks_max_age(Duration)`
(default 300 s), the set is refreshed before verification, so a key the provider removed stops
being trusted within that age. If the refresh fails or is throttled while the set is stale, the
stale set is still used, with a warning in the logs, for a grace period
(`JwtConfigurationBuilder::with_jwks_stale_grace(Duration)`, default: the minimum refresh interval).
When the grace period ends, one refresh is attempted even if the throttle would forbid it, so a
provider that is back is picked up at once. If that refresh fails too, tokens are rejected (fail
closed) until a refresh succeeds (one attempt per interval), and `JwtClaims<C>` answers `503 Service Unavailable`
rather than `401`: a valid token that cannot be checked during a provider outage is not a bad
token. Failed refreshes are logged at `warn`. A refreshed set with no key usable for the configured
algorithm (for example a transient empty set) counts as a failed refresh: the cached set is kept. Static key sets configured with `with_decoding_key`
are not affected.

Handlers access the claims via the [`JwtClaims<C>`](#jwtclaimsc) extractor (returns 401 if absent)
or [`OptionalJwtClaims<C>`](#optionaljwtclaimsc) (returns `None` if absent).

```rust
use axum::{Router, routing::get};
use axum_oidc_client::jwt::{JwtLayer, JwtConfigurationBuilder, OidcClaims};
use std::sync::Arc;

let config = JwtConfigurationBuilder::<OidcClaims>::new()
    .with_issuer("https://accounts.google.com").await?
    .with_audience(vec!["my-client-id".to_string()])
    .build()?;

let app = Router::new()
    .route("/protected", get(handler))
    .layer(JwtLayer::new(Arc::new(config)));
```

#### `OidcClaims`

Standard OIDC/JWT claims struct. Re-exported as `axum_oidc_client::jwt::OidcClaims`; the
canonical definition lives in `jwt::oidc`.

**Fields:**

| Field | Type | Description |
|---|---|---|
| `sub` | `String` | Subject identifier |
| `iss` | `String` | Issuer (required) |
| `aud` | `Vec<String>` | Audience (required; a bare string is normalised to a one-element list) |
| `exp` | `u64` | Expiration time (Unix timestamp, required; a non-integer value is floored) |
| `iat` | `u64` | Issued-at time (Unix timestamp, required) |
| `nbf` | `Option<u64>` | Not-before time (Unix timestamp) |
| `jti` | `Option<String>` | JWT ID |
| `nonce` | `Option<String>` | Nonce (used in OIDC implicit/hybrid flows) |
| `azp` | `Option<String>` | Authorised party (client ID the token was issued to) |
| `at_hash` | `Option<String>` | Access token hash |
| `c_hash` | `Option<String>` | Authorization code hash |
| `auth_time` | `Option<u64>` | Time of the end-user authentication (Unix timestamp) |
| `email` | `Option<String>` | User's email address |
| `email_verified` | `Option<bool>` | Whether the email has been verified |
| `name` | `Option<String>` | Full display name |
| `given_name` | `Option<String>` | Given (first) name |
| `family_name` | `Option<String>` | Family (last) name |
| `picture` | `Option<String>` | Profile picture URL |
| `locale` | `Option<String>` | BCP 47 locale tag |
| `zoneinfo` | `Option<String>` | IANA time zone |
| `extra` | `HashMap<String, Value>` | Any additional provider-specific claims |

#### `Jwk` / `Jwks`

Public types representing JSON Web Keys fetched from a JWKS endpoint.

- `Jwks` is the top-level container returned by a JWKS endpoint (`{ "keys": [...] }`).
- `Jwk` represents a single key entry.
- `Jwks::decoding_key_for_kid(kid)` returns the `DecodingKey` for the entry whose `kid` field
  matches the supplied key ID (an unknown `kid` is an error; no other key is substituted).
- `Jwks::signing_keys(kid, algorithm)` returns every key that may verify a token signed with
  `algorithm`: the matching `kid`, or all keys for tokens without a `kid`. Keys with
  `"use": "enc"`, a `kty` incompatible with the algorithm (e.g. an EC key for HS256), or a
  different `alg` are skipped. Use this when rotating keys: decode the token header with
  `decode_jwt_unverified` to read `kid`, then select the correct key before full verification.

#### Free functions

```rust
use axum_oidc_client::jwt::{decode_jwt, decode_jwt_unverified, OidcClaims};
use jsonwebtoken::{DecodingKey, Validation};
```

**`decode_jwt`**

```rust
pub fn decode_jwt(
    token: &str,
    key: &DecodingKey,
    validation: &Validation,
) -> Result<TokenData<OidcClaims>, Error>
```

Fully decode and cryptographically verify a JWT. Returns the parsed `Header` and `OidcClaims`
wrapped in `TokenData`, or an `Error` if validation fails.

**`decode_jwt_unverified`**

```rust
pub fn decode_jwt_unverified(
    token: &str,
) -> Result<(Header, OidcClaims), Error>
```

Decode the JWT header and payload **without verifying the signature**. Use this solely to read
metadata (e.g. `kid`, `alg`) before selecting the correct key for full verification. Never use
the returned claims for authorisation decisions.

**Typical key-rotation pattern:**

```rust
use axum_oidc_client::jwt::{decode_jwt_unverified, OidcClaims};

let (header, _unverified) = decode_jwt_unverified(token)?;
if let Some(kid) = &header.kid {
    let key = jwks.decoding_key_for_kid(kid)?;
    let verified = decode_jwt(token, &key, &validation)?;
    // use verified.claims safely
}
```

### Module: `logout`

Logout handler implementations.

#### `DefaultLogoutHandler`

Simple local logout with session cleanup and redirect.

**When to use:**

- The OAuth provider doesn't support OIDC logout (e.g., Google, GitHub)
- You only need to clear the local session without notifying the provider
- You're implementing custom logout logic

```rust
use axum_oidc_client::logout::handle_default_logout::DefaultLogoutHandler;

let handler = Arc::new(DefaultLogoutHandler);
```

**Behavior:**

1. Removes session cookie
2. Deletes session from cache
3. Redirects to `post_logout_redirect_uri` (required in the configuration)

#### `OidcLogoutHandler`

OIDC-compliant logout with provider notification (RP-Initiated Logout).

**When to use:**

- The OAuth provider supports OIDC RP-Initiated Logout (e.g., Keycloak, Azure AD, Okta, Auth0, Rauthy)
- You need to end the session at the provider
- You want single logout across multiple applications

```rust
use axum_oidc_client::logout::handle_oidc_logout::OidcLogoutHandler;

let handler = Arc::new(OidcLogoutHandler::new(
    "https://provider.com/oidc/logout"
));

// Or use the `end_session_endpoint` found by `with_issuer` discovery
// (local-only logout when the provider advertises none):
let handler = Arc::new(OidcLogoutHandler::from_discovery());
```

**Behavior:**

1. Removes session cookie
2. Deletes session from cache
3. Redirects to provider's `end_session_endpoint` with `id_token_hint`
4. Provider logs out user and redirects to `post_logout_redirect_uri`

#### Custom `LogoutHandler`

You can implement the `LogoutHandler` trait to create custom logout behavior:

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
            // Custom logout logic: audit logging, custom redirects, etc.

            // Clean up session (similar to DefaultLogoutHandler)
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

### Module: `errors`

Error types used throughout the library. As of v0.2.1, `Error` implements both `std::fmt::Display` and `std::error::Error`, making it fully composable with standard Rust error-handling idioms (`?`, `Box<dyn std::error::Error>`, etc.).

```rust
pub enum Error {
    // Core errors
    MissingCodeVerifier,
    MissingPatameter(String),
    NotValidUri(String),
    Request(String),
    InvalidCodeResponse(String),
    InvalidTokenResponse(String),
    InvalidResponse(String),
    CacheError(String),
    TokenRefreshFailed(String),
    // HTTP status code errors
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
    InvalidState,
    MissingIdToken,
    InvalidConfiguration(String), // builders only
    AuthorizationFailed(String),  // provider redirected back with ?error=…
    InvalidIdToken(String),       // ID token iss/aud/exp/nonce check failed at login
}
```

**HTTP responses.** When an `Error` is turned into a response (`IntoResponse`), the body is a
fixed, generic message: provider response bodies, cache/database errors, URLs and other internal
details are **never** sent to the client. The full error (its `Display` text) is logged with
`tracing` instead — `error` for 5xx, `warn` for 4xx, `debug` for `SessionNotFound` /
`SessionExpired`.

| Variants                                                                                         | Status |
| ------------------------------------------------------------------------------------------------ | ------ |
| `InvalidResponse`, `Request`, `InvalidTokenResponse`, `CacheError`, `CacheAccessError`, `SessionUpdateFailed`, `InvalidConfiguration`, `MissingIdToken`, `*NotConfigured` | 500    |
| `MissingCodeVerifier`, `MissingPatameter`, `NotValidUri`, `InvalidState`, `InvalidCodeResponse` (malformed callback query) | 400    |
| `AuthorizationFailed` with `access_denied` (user refused the login) / any other provider error    | 403 / 400 |
| `SessionNotFound`, `SessionExpired`, `TokenRefreshFailed`, `TokenRefreshFailedAuth`, `InvalidIdToken` | 401    |
| `BadRequest` (provider's token endpoint answered `400`, e.g. expired or reused code)             | 400    |
| `Unauthorized`, `Forbidden`, `NotFound`, `TooManyRequests`, `InternalServerError`, `BadGateway`, `ServiceUnavailable`, `UnknownStatusCode` (any other provider error) | 502    |

To show your own error pages, match on the `Error` in a custom handler or map responses with a
Tower layer; use `Display` (`err.to_string()`) only for logs.

`Error` implements `std::fmt::Display` (human-readable messages) and `std::error::Error`. The variants hold messages (`String`), not the underlying error values, so `source()` always returns `None`: the cause is already part of the `Display` text.

**Usage example:**

```rust
use axum_oidc_client::errors::Error;

match result {
    Ok(session) => { /* use session */ },
    Err(Error::SessionExpired) => {
        eprintln!("Session expired, redirect to login");
    },
    Err(Error::TokenRefreshFailedAuth(msg)) => {
        eprintln!("Refresh failed: {}", msg);
    },
    Err(e) => {
        // Display impl gives a human-readable message, including the cause
        eprintln!("Auth error: {}", e);
    }
}
```

## Usage Patterns

### Automatic ID Token and Access Token Refresh

The library provides automatic ID token and access token refresh without any manual intervention required.

#### How Token Refresh Works

```rust
use axum_oidc_client::{auth_session::AuthSession, extractors::AccessToken};

// Example 1: Full session with automatic token refresh
async fn dashboard(session: AuthSession) -> String {
    // If ID token and access token expired, they're automatically refreshed before this handler runs
    // You always get valid, fresh tokens
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    format!("Token expires at: {}", expires)
}

// Example 2: Access token only with automatic refresh
async fn api_endpoint(token: AccessToken) -> String {
    // Access token is automatically refreshed if expired
    // You can safely use it for API calls
    call_external_api(&token).await
}
```

#### Refresh Process

When an extractor detects expired ID token and access token:

1. **Check Expiration**: Inspects `session.expires` — if `None`, refresh is skipped entirely; if `Some(t)` and `t <= now`, proceed to refresh
2. **Check Refresh Token**: Inspects `session.refresh_token` — if `None`, the extractor rejects with `401 Unauthorized`; if `Some(token)`, proceed
3. **Refresh Request**: POSTs to token endpoint with refresh token:
   ```
   grant_type=refresh_token
   refresh_token={session.refresh_token}
   client_id={config.client_id}
   ```
4. **Update Session**: Updates session with new tokens:
   - `access_token` - Always updated with new access token
   - `id_token` - Updated with new ID token if provider returns it
   - `refresh_token` - Updated if provider returns new refresh token (token rotation)
   - `expires` - Recalculated from `expires_in` and `token_max_age`, as at login. If the
     provider omits `expires_in` (it is only RECOMMENDED by RFC 6749 §5.1) and no
     `token_max_age` is configured, `expires` becomes `None` and the tokens are not refreshed
     again; set `token_max_age` for such providers to keep refreshing periodically
5. **Save to Cache**: Persists updated session
6. **Return Fresh Tokens**: Handler receives valid ID token and access token

#### Error Handling

If ID token and access token refresh fails (e.g., refresh token expired or revoked):

```rust
// The extractor rejects the request with 401 Unauthorized
async fn protected(session: AuthSession) -> String {
    // If refresh fails, this handler is never called
    format!("Valid session with fresh tokens: {} / {:?}", session.access_token, session.id_token)
}
```

To send users to the login page instead of returning 401, use an optional extractor:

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

### Basic Application

```rust
use axum::{Router, routing::get};
use axum_oidc_client::{
    auth::AuthenticationLayer,
    auth_builder::OAuthConfigurationBuilder,
    auth_cache::AuthCache,
    cache::{TwoTierAuthCache, config::TwoTierCacheConfig},
    logout::handle_default_logout::DefaultLogoutHandler,
};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Build configuration
    let config = OAuthConfigurationBuilder::default()
        .with_client_id(&std::env::var("OAUTH_CLIENT_ID")?)
        .with_client_secret(&std::env::var("OAUTH_CLIENT_SECRET")?)
        .with_audience("https://api.example.com") // Optional: request an API/resource audience
        .with_redirect_uri("http://localhost:8080/auth/callback")
        .with_post_logout_redirect_uri("http://localhost:8080")
        .with_authorization_endpoint("https://provider.com/authorize")
        .with_token_endpoint("https://provider.com/token")
        .with_private_cookie_key(&std::env::var("COOKIE_KEY")?)
        .with_session_max_age(1800)
        .build()?;

    // Create cache — L1-only in-memory (requires `moka-cache` feature, enabled by default).
    // Replace None with Some(redis_cache) to add Redis as L2 backend.
    let cache: Arc<dyn AuthCache + Send + Sync> = Arc::new(
        TwoTierAuthCache::new(None, TwoTierCacheConfig::default())?
    );

    // Create logout handler
    let logout_handler = Arc::new(DefaultLogoutHandler);

    // Build app
    let app = Router::new()
        .route("/", get(home))
        .route("/protected", get(protected))
        .layer(AuthenticationLayer::new(Arc::new(config), cache, logout_handler)?);

    // Start server
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    axum::serve(listener, app).await?;

    Ok(())
}

async fn home() -> &'static str {
    "Home Page"
}

async fn protected(session: axum_oidc_client::auth_session::AuthSession) -> String {
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    format!("Protected! Expires: {}", expires)
}
```

### Public and Protected Routes

```rust
use axum_oidc_client::{
    auth_session::AuthSession,
    extractors::{AccessToken, OptionalIdToken}
};

// Public route with optional auth
async fn home(OptionalIdToken(token): OptionalIdToken) -> Html<String> {
    let content = match token {
        Some(_) => r#"
            <a href="/protected">Go to Protected Area</a>
            <form method="post" action="/auth/logout"><button type="submit">Logout</button></form>
        "#,
        None => r#"
            <a href="/auth">Login</a>
        "#,
    };
    Html(format!("<html><body>{}</body></html>", content))
}

// Protected route - requires auth with full session
async fn protected(session: AuthSession) -> String {
    // ID token and access token automatically refreshed if expired
    format!("Welcome! Token type: {}", session.token_type)
}

// Protected route - requires auth with just access token
async fn api_data(token: AccessToken) -> String {
    // Access token automatically refreshed if expired
    format!("Fetching data with token: {}", *token)
}
```

### Using Different Extractors

```rust
use axum_oidc_client::{
    auth_session::AuthSession,
    extractors::{AccessToken, IdToken, OptionalAccessToken}
};

// Use AuthSession when you need full session info
async fn dashboard(session: AuthSession) -> String {
    let expires = session.expires
        .map(|e| e.to_string())
        .unwrap_or_else(|| "(no expiry)".to_string());
    let scope = session.scope.as_deref().unwrap_or("(none)");
    format!(
        "Session info:\n\
         Token Type: {}\n\
         Expires: {}\n\
         Scopes: {}",
        session.token_type,
        expires,
        scope
    )
}

// Use AccessToken for API calls
async fn external_api(token: AccessToken) -> Result<String, Error> {
    let client = reqwest::Client::new();
    let response = client
        .get("https://api.example.com/data")
        .bearer_auth(&*token)  // Access token is automatically fresh
        .send()
        .await?;
    Ok(response.text().await?)
}

// Use IdToken to get user identity
async fn user_profile(token: IdToken) -> String {
    // Decode ID token to get user info
    format!("User ID token: {}", *token)
}

// Use OptionalAccessToken for mixed public/private content
async fn personalized_content(OptionalAccessToken(token): OptionalAccessToken) -> String {
    if let Some(access_token) = token {
        // User is authenticated, show personalized content
        format!("Personalized content for user")
    } else {
        // User not authenticated, show public content
        format!("Public content")
    }
}
```

### Custom Logout Handler

```rust
use axum_oidc_client::auth::LogoutHandler;
use futures_util::future::BoxFuture;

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
            // Custom logout logic
            // 1. Log the logout event
            println!("User logging out...");

            // 2. Clean up session (similar to default handler)
            // ... session cleanup code ...

            // 3. Redirect to custom location
            Ok(Redirect::to(&self.custom_redirect).into_response())
        })
    }
}
```

### Environment-based Configuration

```rust
use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut builder = OAuthConfigurationBuilder::default()
        .with_client_id(&env::var("OAUTH_CLIENT_ID")?)
        .with_client_secret(&env::var("OAUTH_CLIENT_SECRET")?)
        .with_redirect_uri(&env::var("OAUTH_REDIRECT_URI")?)
        .with_post_logout_redirect_uri(&env::var("OAUTH_POST_LOGOUT_REDIRECT_URI")?)
        .with_authorization_endpoint(&env::var("OAUTH_AUTH_ENDPOINT")?)
        .with_token_endpoint(&env::var("OAUTH_TOKEN_ENDPOINT")?)
        .with_private_cookie_key(&env::var("PRIVATE_COOKIE_KEY")?)
        .with_session_max_age(
            env::var("SESSION_MAX_AGE")?.parse().unwrap_or(1800)
        );

    if let Ok(audience) = env::var("OAUTH_AUDIENCE") {
        builder = builder.with_audience(&audience);
    }

    let config = builder.build()?;

    let cache: Arc<dyn axum_oidc_client::auth_cache::AuthCache + Send + Sync> = Arc::new(
        axum_oidc_client::cache::TwoTierAuthCache::new(
            None,
            axum_oidc_client::cache::config::TwoTierCacheConfig::default(),
        )?
    );

    // ... rest of app setup
    let _ = cache;
    Ok(())
}
```

## Security Guidelines

### 1. PKCE Code Challenge Method

**Always use S256 in production:**

```rust
// ✅ Recommended
.with_code_challenge_method(CodeChallengeMethod::S256)

// ❌ Not recommended for production
.with_code_challenge_method(CodeChallengeMethod::Plain)
```

### 2. Private Cookie Key

**Generate strong random keys:**

```bash
# Generate a secure key
openssl rand -base64 64
```

```rust
// ✅ Good - Use environment variable with generated key
.with_private_cookie_key(&env::var("PRIVATE_COOKIE_KEY")?)

// ❌ Bad - Hardcoded weak key
.with_private_cookie_key("my-secret-key") // rejected by build(): shorter than 32 bytes
```

### 3. HTTPS in Production

**Use HTTPS for all OAuth endpoints:**

```rust
// ✅ Production
.with_redirect_uri("https://myapp.com/auth/callback")
.with_authorization_endpoint("https://provider.com/authorize")

// ⚠️ Development only
.with_redirect_uri("http://localhost:8080/auth/callback")
```

### 4. Session Expiration

**Configure appropriate timeouts:**

```rust
// Balance security and user experience
.with_session_max_age(1800)    // 1800 seconds (30 minutes) session
.with_token_max_age(300)     // 5 minutes token max age
```

### 5. Scope Minimization

**Request only necessary scopes:**

```rust
// ✅ Good - Only request what you need
.with_scopes(vec!["openid", "email"])

// ❌ Bad - Requesting unnecessary permissions
.with_scopes(vec!["openid", "email", "profile", "admin", "write:all"])
```

### 6. Redirect URI Validation

**Ensure redirect URI matches provider configuration:**

```rust
// Must exactly match what's configured in OAuth provider
.with_redirect_uri("https://myapp.com/auth/callback")
```

### 7. Error Handling

**Don't leak sensitive information in errors:**

```rust
match result {
    Ok(session) => { /* ... */ },
    Err(e) => {
        // ❌ Bad - Exposes details
        eprintln!("Auth error: {:?}", e);

        // ✅ Good - Log internally, show generic message to user
        log::error!("Authentication failed: {:?}", e);
        return "Authentication failed. Please try again.";
    }
}
```

## Examples

### Google OAuth

Google supports OAuth2 but **does not implement OIDC logout**. Use `DefaultLogoutHandler`.

```rust
use axum_oidc_client::logout::handle_default_logout::DefaultLogoutHandler;

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint("https://accounts.google.com/o/oauth2/auth")
    .with_token_endpoint("https://oauth2.googleapis.com/token")
    .with_client_id("your-client-id.apps.googleusercontent.com")
    .with_client_secret("your-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key(&env::var("COOKIE_KEY")?)
    .with_scopes(vec!["openid", "email", "profile"])
    .with_extra_auth_params(vec![("access_type", "offline"), ("prompt", "consent")]) // refresh token
    .with_session_max_age(1800)
    // Note: DO NOT set end_session_endpoint for Google
    .build()?;

let logout_handler = Arc::new(DefaultLogoutHandler);
```

### GitHub OAuth

GitHub uses OAuth2 (not OIDC). Use `DefaultLogoutHandler`.

```rust
use axum_oidc_client::logout::handle_default_logout::DefaultLogoutHandler;

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint("https://github.com/login/oauth/authorize")
    .with_token_endpoint("https://github.com/login/oauth/access_token")
    .with_client_id("your-github-client-id")
    .with_client_secret("your-github-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key(&env::var("COOKIE_KEY")?)
    .with_scopes(vec!["read:user", "user:email"])
    // GitHub is plain OAuth2: no ID token, so session.id_token is None
    .with_session_max_age(1800)
    // Note: GitHub doesn't support OIDC logout
    .build()?;

let logout_handler = Arc::new(DefaultLogoutHandler);
```

### Keycloak

Keycloak fully supports OIDC including RP-Initiated Logout. Use `OidcLogoutHandler`.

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
    .with_private_cookie_key(&env::var("COOKIE_KEY")?)
    .with_scopes(vec!["openid", "email", "profile"])
    .with_session_max_age(1800)
    .build()?;

// Use OidcLogoutHandler with the end_session_endpoint
let logout_handler = Arc::new(OidcLogoutHandler::new(
    &format!("{}/realms/{}/protocol/openid-connect/logout", keycloak_url, realm)
));
```

### Microsoft Azure AD

Azure AD supports OIDC logout. Use `OidcLogoutHandler`.

```rust
use axum_oidc_client::logout::handle_oidc_logout::OidcLogoutHandler;

let tenant_id = "common"; // or specific tenant ID

let config = OAuthConfigurationBuilder::default()
    .with_authorization_endpoint(&format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/authorize",
        tenant_id
    ))
    .with_token_endpoint(&format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
        tenant_id
    ))
    .with_end_session_endpoint(&format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/logout",
        tenant_id
    ))
    .with_client_id("your-azure-client-id")
    .with_client_secret("your-azure-client-secret")
    .with_redirect_uri("http://localhost:8080/auth/callback")
    .with_post_logout_redirect_uri("http://localhost:8080")
    .with_private_cookie_key(&env::var("COOKIE_KEY")?)
    .with_scopes(vec!["openid", "email", "profile"])
    .with_session_max_age(1800)
    .build()?;

// Use OidcLogoutHandler for Azure AD
let logout_handler = Arc::new(OidcLogoutHandler::new(
    &format!("https://login.microsoftonline.com/{}/oauth2/v2.0/logout", tenant_id)
));
```

### Provider Compatibility Summary

| Provider | OIDC Support   | Logout Support         | Recommended Handler    |
| -------- | -------------- | ---------------------- | ---------------------- |
| Google   | Partial        | ❌ No OIDC logout      | `DefaultLogoutHandler` |
| GitHub   | ❌ OAuth2 only | ❌ No OIDC logout      | `DefaultLogoutHandler` |
| Keycloak | ✅ Full        | ✅ RP-Initiated Logout | `OidcLogoutHandler`    |
| Azure AD | ✅ Full        | ✅ RP-Initiated Logout | `OidcLogoutHandler`    |
| Okta     | ✅ Full        | ✅ RP-Initiated Logout | `OidcLogoutHandler`    |
| Auth0    | ✅ Full        | ✅ RP-Initiated Logout | `OidcLogoutHandler`    |
| Rauthy   | ✅ Full        | ✅ RP-Initiated Logout | `OidcLogoutHandler`    |
| Slack    | ✅ Full        | ❌ No OIDC logout      | `DefaultLogoutHandler` |


## Automatic Routes

The `AuthenticationLayer` (also accessible via the `AuthLayer` alias) adds these routes automatically:

| Route                         | Method | Description                                       |
| ----------------------------- | ------ | ------------------------------------------------- |
| `/auth`                       | GET    | Initiates OAuth flow, redirects to provider       |
| `/auth?redirect=/path`        | GET    | Same, then lands on `/path` after login           |
| `/auth/callback`              | GET    | Handles OAuth callback, exchanges code for tokens |
| `/auth/logout`                | POST   | Logs out user, clears session, redirects to `post_logout_redirect_uri`; other methods get `405` |
| `/auth/logout?redirect=/path` | POST   | Logs out, then redirects to `/path` (same-origin paths only; through an OIDC provider only when `with_logout_callback_uri` is set, otherwise the provider returns to `post_logout_redirect_uri`) |
| `/auth/logout/callback`       | GET    | OIDC post-logout callback; forwards to the `state` path |

> **Logout requires `POST`:** the logout route only accepts `POST` and answers any other
> method with `405 Method Not Allowed` (and `Allow: POST`). Submit it from a form, for example
> `<form method="post" action="/auth/logout"><button type="submit">Logout</button></form>`.
> A plain `<a href="/auth/logout">` link no longer works. This prevents another site from
> triggering a logout with a link or image. A logout always clears the session cookie, even
> when the cache cannot be reached (the error is logged).

> **Post-login redirect:** `redirect` must be a same-origin path starting with a single `/`
> (for example `/dashboard?tab=1`). Values that could leave the application's origin — absolute
> URLs, `//host`, any backslash, control characters, or more than 2048 bytes — are ignored and the
> user lands on `/`.

> **Note:** The base path `/auth` is the default. Use `.with_base_path("/api/auth")` in the
> `OAuthConfigurationBuilder` to mount routes at a custom path.

## Testing

The test suite is split by feature:

```bash
# Default features (server, authentication, jwt, moka-cache, rustls)
cargo test

# All production features (includes Redis and every SQL backend)
cargo test --features full

# SQL cache suite: SQLite runs by default
cargo test -p oidc-session-sqlx-cache --features sqlite --test sql_cache

# SQL cache suite: Postgres and MySQL use testcontainers and are ignored
# unless Docker is available. The containers are removed after each suite.
cargo test -p oidc-session-sqlx-cache --features postgres,mysql,sqlite --test sql_cache -- --ignored

# Redis integration tests (ignored; set REDIS_URL)
cargo test -p oidc-session-redis-cache -- --ignored
```

The Postgres and MySQL suites start `postgres:16-alpine` and `mysql:8.0`
containers through [`testcontainers`](https://crates.io/crates/testcontainers).
They need access to a Docker daemon; the devcontainer provides one through
Docker-outside-of-Docker. No `POSTGRES_URL` or `MYSQL_URL` variables are
required.

The ignored SQL suites cover the backend-specific paths: Postgres
`DELETE … RETURNING`, the MySQL `SELECT … FOR UPDATE` + `DELETE` take,
`init_schema` idempotency, case-sensitive `utf8mb4_bin` keys, `MEDIUMTEXT`
values, schema-qualified table names, and the 64-byte identifier limit.

## Troubleshooting

### Common Issues

**Issue: "Missing parameter" error**

> **Solution:** Ensure all required configuration is set before calling `.build()`.

**Issue: "Invalid or expired login state" (400) on `/auth/callback`**

> **Solution:** The callback did not carry the `AUTH_STATE` cookie set by `GET /auth`, or it
> belongs to a different login. Common causes: the login was started from another browser or
> device, a second login was started in another tab, the login took longer than the verifier
> TTL / cookie lifetime, the app is served over plain HTTP from a host other than `localhost`
> (the cookie is `Secure`), or `PRIVATE_COOKIE_KEY` changed between `/auth` and the callback
> (e.g. multiple replicas with different keys). Start the login again from `GET /auth`.

**Issue: Session not persisting**

> **Solution:** Check Redis/cache connection and ensure cookies are enabled in the browser.

**Issue: Redirect loop**

> **Solution:** Verify `redirect_uri` matches exactly what is configured in your OAuth provider settings.

**Issue: Token expired too quickly**

> **Solution:** Adjust `session_max_age` and `token_max_age` settings to appropriate values.

**Issue: ID token and access token refresh failing**

> **Solution:**
> 1. Ensure your OAuth provider supports refresh tokens for obtaining new ID tokens and access tokens
> 2. Check that the `offline_access` (or equivalent) scope is requested
> 3. Verify `refresh_token` is being stored in the session (it is now `Option<String>` — check it is `Some`)
> 4. Check provider logs for refresh token errors

**Issue: Frequent re-authentication required**

> **Solution:**
> 1. Verify the refresh token is being returned by the provider (`session.refresh_token` is `Some`)
> 2. Check `token_max_age` isn't set too low (tokens will refresh frequently)
> 3. Ensure the cache is properly storing updated sessions with refreshed tokens
> 4. Verify the provider's refresh token expiration policy

**Issue: `session.expires` or `session.scope` is `None`**

> **Solution:** These fields are now `Option` types as of v0.2.0. Some providers do not return
> `expires_in` or `scope` in the token response. Always handle the `None` case:
> ```rust
> let expires = session.expires.map(|e| e.to_string()).unwrap_or_else(|| "(no expiry)".to_string());
> let scope = session.scope.as_deref().unwrap_or("(none)");
> ```

**Issue: Token exchange fails with `invalid_request` or `redirect_uri mismatch` from the provider**

> **Solution:**
> Some providers (e.g. Okta, certain Azure AD configurations) reject the token-exchange
> request when `redirect_uri` is included redundantly — typically when only one redirect URI
> is registered on the application.  Set `with_token_request_redirect_uri(false)` on the
> builder to omit the parameter:
>
> ```rust
> let config = OAuthConfigurationBuilder::default()
>     .with_issuer("https://your-provider.example.com").await?
>     .with_client_id("your-client-id")
>     .with_client_secret("your-client-secret")
>     .with_redirect_uri("http://localhost:8080/auth/callback")
>     .with_post_logout_redirect_uri("http://localhost:8080")
>     .with_private_cookie_key(&env::var("COOKIE_KEY")?)
>     .with_session_max_age(1800)
>     .with_token_request_redirect_uri(false)
>     .build()?;
> ```
>
> Per [RFC 6749 §4.1.3](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3), `redirect_uri`
> is required in the token request only when it was included in the authorization request, and
> must be identical if present.  The default (`true`) includes it for maximum compatibility.

**Issue: `JwtClaims` extractor returns 401 even though a token is sent**

> **Solution:**
> 1. Confirm `JwtLayer` is applied to the router or route in question — the layer must sit between
>    the client and the handler for the extension to be populated.
> 2. Check that the token is not expired, the audience matches `with_audience(...)`, and the
>    signing algorithm matches `with_algorithm(...)`.
> 3. Use `decode_jwt_unverified` to inspect the token header/claims without performing signature
>    verification, which helps identify mismatches before involving the full validation stack.

## Additional Resources

- [RFC 6749 - OAuth 2.0](https://tools.ietf.org/html/rfc6749)
- [RFC 7636 - PKCE](https://tools.ietf.org/html/rfc7636)
- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)
- [Axum Documentation](https://docs.rs/axum)

---

**Last Updated:** 2026-11-29
**Version:** 0.8.0
