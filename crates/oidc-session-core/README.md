# oidc-session-core

The shared foundation of the `oidc-session-*` family: the `AuthSession` type, the `AuthCache` trait that every cache backend implements, the common `Error` enum and token redaction helpers. It has no web-framework dependency; the optional `axum` feature adds `IntoResponse` for `Error` and an `AuthSession` extractor.

This crate is a building block of [`axum-oidc-client`](https://crates.io/crates/axum-oidc-client), the OAuth2/OIDC client middleware for Axum. Most applications depend on `axum-oidc-client` and enable the matching cache feature there; depend on this crate directly only to implement or embed a cache without the middleware.

Part of the `oidc-session-*` crates: `oidc-session-core` (types and the `AuthCache` trait), `oidc-session-moka-cache`, `oidc-session-redis-cache`, `oidc-session-sqlx-cache`, `oidc-session-hiqlite-cache`.

See the [repository](https://github.com/RedSoftwareSystems/axum-oidc-client) for documentation, the changelog and examples.

Licensed under the MIT license.
