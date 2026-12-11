//! Core types for OIDC session caching.
//!
//! This crate holds what the cache backends and the web integration share:
//!
//! * [`cache::AuthCache`]: the trait every session/PKCE cache backend implements;
//! * [`session::AuthSession`]: the tokens of an authenticated user session;
//! * [`errors::Error`]: the error type used by both;
//! * [`redact`]: helpers for `Debug` impls that must not print secrets.
//!
//! It has no web-framework dependency. With the `axum` feature, [`errors::Error`]
//! also implements Axum's `IntoResponse`, and [`session::AuthSession`] is an Axum
//! extractor (see [`extract`]).
//!
//! It is the foundation of `axum-oidc-client` and of the `oidc-session-*` cache
//! crates. To write a new cache backend, implement [`cache::AuthCache`].

pub mod cache;
pub mod errors;
#[cfg(feature = "axum")]
pub mod extract;
pub mod redact;
pub mod session;
