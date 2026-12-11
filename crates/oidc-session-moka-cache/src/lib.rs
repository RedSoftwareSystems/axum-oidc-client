//! Two-tier authentication cache module.
//!
//! This module exposes a two-tier caching system that combines a fast
//! in-process [Moka](https://crates.io/crates/moka) L1 cache with any
//! [`AuthCache`](oidc_session_core::cache::AuthCache) implementation as the L2
//! backend (e.g. Redis).
//!
//! ## Overview
//!
//! ```text
//! ┌─────────────────────────────────────────────────────┐
//! │                 TwoTierAuthCache                    │
//! │                                                     │
//! │   ┌──────────────────┐    ┌─────────────────────┐  │
//! │   │  L1 – Moka       │    │  L2 – AuthCache impl│  │
//! │   │  (in-process)    │───▶│  (e.g. Redis)       │  │
//! │   └──────────────────┘    └─────────────────────┘  │
//! └─────────────────────────────────────────────────────┘
//! ```
//!
//! ## Cache-aside pattern
//!
//! | Operation      | L1 (Moka)                            | L2 (backend)                  |
//! |----------------|--------------------------------------|-------------------------------|
//! | **Read**       | Check first; on miss go to L2        | Read on L1 miss; populate L1  |
//! | **Write**      | Write                                | Write                         |
//! | **Invalidate** | Remove                               | Remove                        |
//!
//! ## Quick start
//!
//! ```rust,no_run
//! use std::sync::Arc;
//! use oidc_session_core::cache::AuthCache;
//! use oidc_session_core::errors::Error;
//! use oidc_session_moka_cache::{TwoTierAuthCache, config::TwoTierCacheConfig};
//!
//! // `l2` is any `AuthCache`, for example the Redis or SQL cache.
//! fn build(l2: Arc<dyn AuthCache + Send + Sync>) -> Result<Arc<TwoTierAuthCache>, Error> {
//!     let config = TwoTierCacheConfig {
//!         l1_max_capacity: 10_000,
//!         l1_ttl_sec: 3600,
//!         l1_time_to_idle_sec: Some(1800),
//!         enable_l1: true,
//!     };
//!
//!     Ok(Arc::new(TwoTierAuthCache::new(Some(l2), config)?))
//! }
//! ```

pub mod config;
pub mod two_tier;

pub use two_tier::TwoTierAuthCache;
