//! Cache configuration types.
//!
//! This module defines configuration structs used to tune the behaviour of the
//! two-tier caching system.

/// Configuration for the two-tier (L1 Moka + L2) auth cache.
///
/// # Session lifetime
///
/// Each L1 entry keeps the lifetime given by the last `extend_auth_session`
/// (`OAuthConfiguration::session_max_age`, renewed by every request) and is
/// never served past it, in L1-only and two-tier mode. The cache-wide
/// [`l1_ttl_sec`](Self::l1_ttl_sec) / [`l1_time_to_idle_sec`](Self::l1_time_to_idle_sec)
/// bound every entry as well: in **L1-only mode** keep them at or above
/// `session_max_age`, or idle sessions end earlier.
///
/// # Example
///
/// ```rust
/// use oidc_session_moka_cache::config::TwoTierCacheConfig;
///
/// let config = TwoTierCacheConfig {
///     l1_max_capacity: 5_000,
///     l1_ttl_sec: 1800,
///     l1_time_to_idle_sec: Some(600),
///     enable_l1: true,
/// };
/// ```
#[derive(Debug, Clone)]
pub struct TwoTierCacheConfig {
    /// Maximum number of entries held by the Moka L1 cache.
    ///
    /// Entries are auth sessions. The cache uses LRU eviction: when this limit
    /// is reached, every new entry is stored and the least-recently-used entry
    /// is evicted to make room. In L1-only mode the separate code-verifier
    /// cache (see below) has the same limit, so up to twice this many entries
    /// can be held in total.
    ///
    /// In **L1-only mode** an evicted session is gone and its user must log in
    /// again, so size this above the expected number of concurrent sessions.
    /// PKCE code verifiers of logins in progress live in a separate cache with
    /// the same capacity, so login requests (which need no authentication)
    /// cannot evict sessions; a flood of them evicts other pending logins
    /// instead. In two-tier mode an evicted entry is simply re-read from L2,
    /// and code verifiers live only in L2.
    ///
    /// Must be greater than zero when L1 is enabled; otherwise
    /// [`TwoTierAuthCache::new`](crate::TwoTierAuthCache::new)
    /// returns [`Error::InvalidConfiguration`](oidc_session_core::errors::Error::InvalidConfiguration).
    ///
    /// Default: `10_000`
    pub l1_max_capacity: u64,

    /// Time-to-live for L1 cache entries, in seconds.
    ///
    /// Entries are evicted after this duration regardless of access patterns
    /// (each session extension re-inserts the entry, resetting it). A
    /// session's own lifetime (`session_max_age`) is enforced per entry on top
    /// of this, so a longer `l1_ttl_sec` never keeps an idle session alive.
    ///
    /// - **Two-tier:** a shorter L1 TTL means more L2 reads but fresher data
    ///   (another replica's token refresh is picked up sooner).
    /// - **L1-only:** L1 is the only store; keep this at or above
    ///   `session_max_age`, or idle sessions end earlier.
    ///
    /// Must be between 1 and [`MAX_L1_TTL_SECONDS`] (one year); otherwise
    /// [`TwoTierAuthCache::new`](crate::TwoTierAuthCache::new)
    /// returns [`Error::InvalidConfiguration`](oidc_session_core::errors::Error::InvalidConfiguration).
    ///
    /// Default: `3600` (1 hour)
    pub l1_ttl_sec: u64,

    /// Optional time-to-idle for L1 cache entries, in seconds.
    ///
    /// When `Some`, entries that have not been accessed for this duration are
    /// evicted even if their TTL has not expired yet.  Set to `None` to
    /// disable idle-based eviction.
    ///
    /// Must be between 1 and [`MAX_L1_TTL_SECONDS`] (one year); otherwise
    /// [`TwoTierAuthCache::new`](crate::TwoTierAuthCache::new)
    /// returns [`Error::InvalidConfiguration`](oidc_session_core::errors::Error::InvalidConfiguration).
    ///
    /// Default: `None`
    pub l1_time_to_idle_sec: Option<u64>,

    /// Whether the L1 cache is active.
    ///
    /// Set to `false` to bypass Moka entirely and forward every operation
    /// directly to the L2 cache.  Useful for testing or environments where
    /// an in-process cache is undesirable.
    ///
    /// Default: `true`
    pub enable_l1: bool,
}

/// Upper bound accepted for the L1 TTL settings (`l1_ttl_sec`,
/// `l1_time_to_idle_sec`): one year, in seconds.
///
/// Larger values make Moka panic when the cache is built, so
/// [`TwoTierAuthCache::new`](crate::TwoTierAuthCache::new)
/// rejects them with
/// [`Error::InvalidConfiguration`](oidc_session_core::errors::Error::InvalidConfiguration).
pub const MAX_L1_TTL_SECONDS: u64 = 365 * 24 * 60 * 60;

impl Default for TwoTierCacheConfig {
    fn default() -> Self {
        Self {
            l1_max_capacity: 10_000,
            l1_ttl_sec: 3600,
            l1_time_to_idle_sec: None,
            enable_l1: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_values() {
        let config = TwoTierCacheConfig::default();
        assert_eq!(config.l1_max_capacity, 10_000);
        assert_eq!(config.l1_ttl_sec, 3600);
        assert_eq!(config.l1_time_to_idle_sec, None);
        assert!(config.enable_l1);
    }

    #[test]
    fn test_custom_values() {
        let config = TwoTierCacheConfig {
            l1_max_capacity: 500,
            l1_ttl_sec: 60,
            l1_time_to_idle_sec: Some(30),
            enable_l1: false,
        };
        assert_eq!(config.l1_max_capacity, 500);
        assert_eq!(config.l1_ttl_sec, 60);
        assert_eq!(config.l1_time_to_idle_sec, Some(30));
        assert!(!config.enable_l1);
    }

    #[test]
    fn test_clone() {
        let original = TwoTierCacheConfig {
            l1_max_capacity: 1_000,
            l1_ttl_sec: 120,
            l1_time_to_idle_sec: Some(60),
            enable_l1: true,
        };
        let cloned = original.clone();
        assert_eq!(cloned.l1_max_capacity, original.l1_max_capacity);
        assert_eq!(cloned.l1_ttl_sec, original.l1_ttl_sec);
        assert_eq!(cloned.l1_time_to_idle_sec, original.l1_time_to_idle_sec);
        assert_eq!(cloned.enable_l1, original.enable_l1);
    }
}
