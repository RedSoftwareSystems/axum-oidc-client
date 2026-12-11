# oidc-session-moka-cache

An in-process [Moka](https://crates.io/crates/moka) L1 cache and `TwoTierAuthCache`, which puts that L1 in front of any other `AuthCache` (Redis, SQL, ...) used as the shared L2.

This crate is a building block of [`axum-oidc-client`](https://crates.io/crates/axum-oidc-client), the OAuth2/OIDC client middleware for Axum. Most applications depend on `axum-oidc-client` and enable the matching cache feature there; depend on this crate directly only to implement or embed a cache without the middleware.

Part of the `oidc-session-*` crates: `oidc-session-core` (types and the `AuthCache` trait), `oidc-session-moka-cache`, `oidc-session-redis-cache`, `oidc-session-sqlx-cache`, `oidc-session-hiqlite-cache`.

See the [repository](https://github.com/RedSoftwareSystems/axum-oidc-client) for documentation, the changelog and examples.

Licensed under the MIT license.
