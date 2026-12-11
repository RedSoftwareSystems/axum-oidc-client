# oidc-session-sqlx-cache

A SQL `AuthCache` built on [sqlx](https://crates.io/crates/sqlx). Enable the driver you need: `postgres`, `mysql` or `sqlite`. Without a driver feature the crate is empty.

This crate is a building block of [`axum-oidc-client`](https://crates.io/crates/axum-oidc-client), the OAuth2/OIDC client middleware for Axum. Most applications depend on `axum-oidc-client` and enable the matching cache feature there; depend on this crate directly only to implement or embed a cache without the middleware.

`SqlCacheConfig` is `#[non_exhaustive]`: build it with `SqlCacheConfig::default()` and assign the fields you need. On PostgreSQL, the optional `postgres_autovacuum` field (a `PostgresAutovacuum`, e.g. `PostgresAutovacuum::aggressive()`) sets per-table autovacuum storage parameters when `init_schema()` runs; it is ignored by MySQL and SQLite.

Part of the `oidc-session-*` crates: `oidc-session-core` (types and the `AuthCache` trait), `oidc-session-moka-cache`, `oidc-session-redis-cache`, `oidc-session-sqlx-cache`, `oidc-session-hiqlite-cache`.

See the [repository](https://github.com/RedSoftwareSystems/axum-oidc-client) for documentation, the changelog and examples.

Licensed under the MIT license.
