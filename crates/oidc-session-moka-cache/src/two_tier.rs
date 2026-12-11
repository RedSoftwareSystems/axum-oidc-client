//! Two-tier authentication cache implementation.
//!
//! This module provides [`TwoTierAuthCache`], a cache-aside wrapper that combines
//! a fast in-process Moka L1 cache with an optional [`AuthCache`] implementation
//! as the L2 backend (e.g. Redis).
//!
//! ## Operating modes
//!
//! | `enable_l1` | L2        | Mode         | Behaviour                                      |
//! |-------------|-----------|--------------|------------------------------------------------|
//! | `true`      | `Some(_)` | **Two-tier** | L1 first, L2 on miss, write-through (all ops) |
//! | `true`      | `None`    | **L1-only**  | Moka only; no external backend                 |
//! | `false`     | `Some(_)` | **L2-only**  | All operations forwarded to the L2 backend     |
//! | `false`     | `None`    | ❌ **Error** | [`TwoTierAuthCache::new`] returns `Err`        |
//!
//! ## Code verifiers
//!
//! Code verifiers are short-lived (60 s), single-use values. When an L2
//! backend is present they are stored **only in L2**: the callback may be
//! handled by a different instance than the one that started the login, and
//! an L1 copy could not be invalidated on the other instances, so a consumed
//! verifier could be reused there. L1 holds them only in L1-only mode, in a
//! cache of their own (not the session cache), with a lifetime of
//! [`CODE_VERIFIER_TTL`] (capped by `l1_ttl_sec`; with `l1_time_to_idle_sec`
//! below that, the login must complete within the idle timeout) and the same
//! capacity and LRU policy as the session cache. Every unauthenticated login request stores
//! a verifier, so keeping them apart means a flood of login requests evicts
//! other pending logins (whose callback then fails with "start the login
//! again"), never sessions. Rate-limit the login route to protect those too.
//!
//! | Mode       | Read        | Write              | Invalidate      |
//! |------------|-------------|--------------------|-----------------|
//! | Two-tier   | L2          | L2                 | L2              |
//! | L1-only    | L1 verifier cache | L1 verifier cache (60 s) | L1 verifier cache |
//! | L2-only    | L2          | L2                 | L2              |
//!
//! ## Auth-session cache-aside pattern (two-tier mode)
//!
//! Auth sessions are long-lived and must survive process restarts, so they
//! continue to use the full cache-aside pattern when two tiers are present.
//!
//! | Operation      | L1 (Moka)                           | L2 (backend)                  |
//! |----------------|-------------------------------------|-------------------------------|
//! | **Read**       | Check first; on miss go to L2       | Read on L1 miss; populate L1 only if absent |
//! | **Write**      | Write                               | Write first (source of truth) |
//! | **Invalidate** | Remove                              | Remove                        |
//! | **Extend TTL** | Set the entry's lifetime if L2 extended; else remove | Extend first (source of truth) |
//!
//! ## Session lifetime in L1
//!
//! Moka's TTL (`l1_ttl_sec`) is cache-wide, but a session's lifetime is the
//! `ttl` of its last `extend_auth_session` (`session_max_age`), which may be
//! shorter. Each L1 entry therefore carries the deadline of its last
//! extension and is never served past it: in two-tier mode L2 has expired the
//! session too, and in L1-only mode L1 is the only store. `extend_auth_session`
//! re-inserts the entry with a new deadline (which also resets moka's TTL); a
//! token refresh or a reload keeps the deadline; a session stored by
//! `set_auth_session` or read from L2 has none until its next extension (every
//! caller extends right after). An entry past its deadline is not extended
//! back to life, and a read from L2 replaces it.
//!
//! The re-insert and every L1 invalidation run under moka's per-key lock
//! (`entry().and_compute_with`), so an extension can never re-insert a
//! session that a concurrent logout has just removed.
//!
//! In two-tier mode a read that misses L1 populates it from L2; a logout that
//! completes between the L2 read and the L1 insert can leave a stale L1 copy.
//! `extend_auth_session` extends L2 first and lets L1 follow its answer: when
//! L2 still holds the session, the L1 entry gets its new lifetime (not
//! evicted), so L1 keeps serving it — unless the entry was already past its
//! lifetime, in which case it is removed and the next read refills it from
//! L2; when L2 reports the session gone, the L1 entry is removed. An L2 error
//! leaves L1 untouched (so a copy read from L2 keeps no lifetime of its own,
//! bounded only by `l1_ttl_sec`, until an extension succeeds).
//!
//! ## Multiple replicas
//!
//! L1 is local to each process. A logout or token refresh on one replica
//! updates L2 and that replica's L1 only; other replicas keep serving their
//! own L1 copy of the session, whose TTL each request's extension renews.
//!
//! - **Token refresh:** replicas may hold different access and ID tokens for
//!   the same session; each stays valid until it expires. When a replica's
//!   copy has an expired access token, the middleware re-reads the session
//!   from L2 ([`AuthCache::reload_auth_session`], which also updates L1)
//!   before refreshing: if another replica has already refreshed it, that
//!   session is used; otherwise the refresh uses the latest refresh token
//!   stored in L2. A replica therefore never spends a refresh token whose
//!   rotation another replica had already stored in L2 before the re-read.
//!   Two replicas refreshing at the same moment are not coordinated (see
//!   `TOKEN_REFRESH.md`).
//! - **Logout:** a request carrying the cookie of a session logged out
//!   elsewhere is still served by a replica whose L1 holds it, but that
//!   request's extension finds the session gone from L2 and evicts the copy;
//!   the response does not renew the session cookie (it is left to expire,
//!   see the cookie section of `DOCUMENTATION.md`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::future::BoxFuture;
use moka::future::Cache as MokaCache;
use moka::ops::compute::Op;
use moka::policy::EvictionPolicy;

use oidc_session_core::cache::AuthCache;
use oidc_session_core::errors::Error;
use oidc_session_core::session::AuthSession;

use super::config::{MAX_L1_TTL_SECONDS, TwoTierCacheConfig};

// ─── Internal key helpers ─────────────────────────────────────────────────────

/// Returns the Moka key used for a code-verifier entry.
#[inline]
fn cv_key(challenge_state: &str) -> String {
    format!("cv:{challenge_state}")
}

/// Returns the Moka key used for an auth-session entry.
#[inline]
fn session_key(session_id: &str) -> String {
    format!("session:{session_id}")
}

/// Extracts the bare identifier from a prefixed L1 key.
///
/// L1 keys carry a short type prefix (`cv:` or `session:`).  When forwarding
/// to L2 we strip the prefix because each L2 implementation applies its own
/// prefixing internally (e.g. `code_verifier.{state}` for Redis).
#[inline]
fn key_tail(key: &str) -> &str {
    match key.find(':') {
        Some(pos) => &key[pos + 1..],
        None => key,
    }
}

// ─── L1 storage ──────────────────────────────────────────────────────────────

/// Lifetime of a code verifier held in L1 (L1-only mode), matching the TTL the
/// Redis and SQL backends use for code verifiers.
pub const CODE_VERIFIER_TTL: Duration = Duration::from_secs(60);

/// A session held in L1, with the lifetime the last
/// [`extend_auth_session`](AuthCache::extend_auth_session) gave it.
///
/// Moka's TTL is cache-wide (`l1_ttl_sec`), but a session's lifetime is the
/// `ttl` of its last extension (`session_max_age`), which may be shorter. An
/// entry past its `deadline` is never served: in two-tier mode L2 has expired
/// it too, and in L1-only mode L1 is the only store.
#[derive(Clone)]
struct L1Session {
    session: AuthSession,
    /// `None` until the session's first extension (only `l1_ttl_sec` applies).
    deadline: Option<Instant>,
}

impl L1Session {
    fn new(session: AuthSession, deadline: Option<Instant>) -> Self {
        Self { session, deadline }
    }

    fn is_live(&self) -> bool {
        self.deadline
            .is_none_or(|deadline| Instant::now() < deadline)
    }
}

/// The deadline of a session extended now for `ttl` seconds (callers reject a
/// non-positive `ttl`). `None` (no deadline: only `l1_ttl_sec` applies) when
/// it is too far in the future to represent.
fn deadline_after(ttl: i64) -> Option<Instant> {
    let ttl = Duration::from_secs(u64::try_from(ttl).unwrap_or(0));
    Instant::now().checked_add(ttl)
}

// ─── TwoTierAuthCache ─────────────────────────────────────────────────────────

/// A two-tier [`AuthCache`] that combines a Moka in-memory L1 cache with an
/// optional L2 backend cache (e.g. Redis).
///
/// At least one tier must be active; construction fails with
/// [`Error::CacheError`] when both are absent/disabled.
///
/// # Example – two-tier (Moka + another cache)
///
/// ```rust,no_run
/// use std::sync::Arc;
/// use oidc_session_core::cache::AuthCache;
/// use oidc_session_core::errors::Error;
/// use oidc_session_moka_cache::{TwoTierAuthCache, config::TwoTierCacheConfig};
///
/// // `l2` is any `AuthCache`, for example the Redis cache.
/// fn build(l2: Arc<dyn AuthCache + Send + Sync>) -> Result<Arc<TwoTierAuthCache>, Error> {
///     let config = TwoTierCacheConfig {
///         l1_max_capacity: 10_000,
///         l1_ttl_sec: 3600,
///         l1_time_to_idle_sec: Some(1800),
///         enable_l1: true,
///     };
///
///     Ok(Arc::new(TwoTierAuthCache::new(Some(l2), config)?))
/// }
/// ```
///
/// # Example – L1-only (Moka, no external backend)
///
/// ```rust,no_run
/// use std::sync::Arc;
/// use oidc_session_moka_cache::{TwoTierAuthCache, config::TwoTierCacheConfig};
///
/// # fn example() -> Result<(), oidc_session_core::errors::Error> {
/// let config = TwoTierCacheConfig::default(); // enable_l1: true
/// let cache = Arc::new(TwoTierAuthCache::new(None, config)?);
/// # Ok(())
/// # }
/// ```
pub struct TwoTierAuthCache {
    /// Moka async in-memory cache of auth sessions (L1).  `None` when
    /// `enable_l1` is `false`.
    l1: Option<MokaCache<String, L1Session>>,
    /// Moka cache of PKCE code verifiers, only in L1-only mode (with an L2,
    /// verifiers live only there). Kept apart from `l1`, with its own
    /// capacity, so that unauthenticated login requests, which each store a
    /// verifier, cannot evict users' sessions.
    l1_verifiers: Option<MokaCache<String, String>>,
    /// Optional backing L2 cache (e.g. Redis).  `None` in L1-only mode.
    l2: Option<Arc<dyn AuthCache + Send + Sync>>,
    /// Configuration snapshot kept for introspection.
    config: TwoTierCacheConfig,
}

/// Remove `key` from an L1 cache under moka's per-key lock, so the removal is
/// serialised with [`extend_l1_entry`] (and the other per-key-locked
/// operations) on the same key.
async fn remove_l1_entry<V>(l1: &MokaCache<String, V>, key: &str)
where
    V: Clone + Send + Sync + 'static,
{
    l1.entry(key.to_string())
        .and_compute_with(|_| std::future::ready(Op::Remove))
        .await;
}

/// Remove an L1 code verifier and return it, under moka's per-key lock, so
/// two concurrent takes cannot both obtain it.
async fn take_l1_code_verifier(verifiers: &MokaCache<String, String>, key: &str) -> Option<String> {
    let mut taken = None;
    verifiers
        .entry(key.to_string())
        .and_compute_with(|entry| {
            let op = match entry {
                Some(entry) => {
                    taken = Some(entry.into_value());
                    Op::Remove
                }
                None => Op::Nop,
            };
            std::future::ready(op)
        })
        .await;
    taken
}

/// Replace a live L1 entry (resetting moka's TTL, keeping the session's
/// deadline) under moka's per-key lock. Returns whether a live entry existed;
/// an absent entry is not created and an expired one is removed.
async fn update_l1_entry(
    l1: &MokaCache<String, L1Session>,
    key: &str,
    session: AuthSession,
) -> bool {
    let mut updated = false;
    l1.entry(key.to_string())
        .and_compute_with(|entry| {
            let op = match entry.map(|entry| entry.into_value()) {
                Some(current) if current.is_live() => {
                    updated = true;
                    Op::Put(L1Session::new(session, current.deadline))
                }
                Some(_) => Op::Remove,
                None => Op::Nop,
            };
            std::future::ready(op)
        })
        .await;
    updated
}

/// Give a live L1 entry the deadline `now + ttl` (re-inserting it also resets
/// moka's TTL) under moka's per-key lock. Returns whether a live entry
/// existed; an absent entry is not created and an expired one is removed.
async fn extend_l1_entry(l1: &MokaCache<String, L1Session>, key: &str, ttl: i64) -> bool {
    let mut extended = false;
    l1.entry(key.to_string())
        .and_compute_with(|entry| {
            let op = match entry.map(|entry| entry.into_value()) {
                Some(current) if current.is_live() => {
                    extended = true;
                    Op::Put(L1Session::new(current.session, deadline_after(ttl)))
                }
                Some(_) => Op::Remove,
                None => Op::Nop,
            };
            std::future::ready(op)
        })
        .await;
    extended
}

/// Store `session` in L1 whether or not the key is present, keeping the
/// deadline of a live entry, under moka's per-key lock, so the write is
/// serialised with the other per-key-locked L1 operations on the same key.
async fn put_l1_entry(l1: &MokaCache<String, L1Session>, key: &str, session: AuthSession) {
    l1.entry(key.to_string())
        .and_compute_with(|entry| {
            let deadline = entry
                .map(|entry| entry.into_value())
                .filter(L1Session::is_live)
                .and_then(|current| current.deadline);
            std::future::ready(Op::Put(L1Session::new(session, deadline)))
        })
        .await;
}

/// Insert a session into L1 only when the key is absent or its entry has
/// expired, under moka's per-key lock. A concurrent write that already
/// populated L1 wins, so a stale L2 read cannot overwrite a newer session.
async fn insert_l1_if_absent(l1: &MokaCache<String, L1Session>, key: &str, session: AuthSession) {
    l1.entry(key.to_string())
        .and_compute_with(|entry| {
            let op = match entry {
                Some(entry) if entry.value().is_live() => Op::Nop,
                _ => Op::Put(L1Session::new(session, None)),
            };
            std::future::ready(op)
        })
        .await;
}

impl TwoTierAuthCache {
    /// Creates a new `TwoTierAuthCache`.
    ///
    /// # Arguments
    ///
    /// * `l2` – Optional L2 cache backend.  Pass `None` for L1-only operation.
    /// * `config` – Configuration options controlling the L1 cache behaviour.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CacheError`] when `config.enable_l1` is `false` **and**
    /// `l2` is `None`, because no cache tier would be active.
    ///
    /// Returns [`Error::InvalidConfiguration`] when L1 is enabled and
    /// `l1_max_capacity` is zero (the cache would store nothing), or
    /// `l1_ttl_sec` or `l1_time_to_idle_sec` is zero or above
    /// [`MAX_L1_TTL_SECONDS`], because Moka panics on such values.
    pub fn new(
        l2: Option<Arc<dyn AuthCache + Send + Sync>>,
        config: TwoTierCacheConfig,
    ) -> Result<Self, Error> {
        if !config.enable_l1 && l2.is_none() {
            return Err(Error::CacheError(
                "at least one cache tier must be configured: \
                 set enable_l1 = true or provide an L2 backend"
                    .to_string(),
            ));
        }

        if config.enable_l1 {
            // A zero-capacity Moka cache stores nothing: every session would
            // be dropped right after login.
            if config.l1_max_capacity == 0 {
                return Err(Error::InvalidConfiguration(
                    "l1_max_capacity must be greater than zero".to_string(),
                ));
            }
            if config.l1_ttl_sec == 0 {
                return Err(Error::InvalidConfiguration(
                    "l1_ttl_sec must be greater than zero".to_string(),
                ));
            }
            if config.l1_ttl_sec > MAX_L1_TTL_SECONDS {
                return Err(Error::InvalidConfiguration(format!(
                    "l1_ttl_sec must be at most {MAX_L1_TTL_SECONDS} seconds, got {}",
                    config.l1_ttl_sec
                )));
            }
            if let Some(tti) = config.l1_time_to_idle_sec {
                if tti == 0 {
                    return Err(Error::InvalidConfiguration(
                        "l1_time_to_idle_sec must be greater than zero".to_string(),
                    ));
                }
                if tti > MAX_L1_TTL_SECONDS {
                    return Err(Error::InvalidConfiguration(format!(
                        "l1_time_to_idle_sec must be at most {MAX_L1_TTL_SECONDS} seconds, got {tti}"
                    )));
                }
            }
        }

        let l1 = if config.enable_l1 {
            // LRU, not Moka's default TinyLFU: TinyLFU may refuse to admit a
            // new entry when the cache is full (a fresh session has no access
            // history yet), so a user could log in and get a 401 on the next
            // request. With LRU every new session is stored and the least
            // recently used entry is evicted instead.
            let mut builder = MokaCache::builder()
                .max_capacity(config.l1_max_capacity)
                .eviction_policy(EvictionPolicy::lru())
                .time_to_live(Duration::from_secs(config.l1_ttl_sec));

            if let Some(tti) = config.l1_time_to_idle_sec {
                builder = builder.time_to_idle(Duration::from_secs(tti));
            }

            Some(builder.build())
        } else {
            None
        };

        // Code verifiers in L1-only mode: a separate cache, so that a flood of
        // login requests evicts other pending logins rather than sessions.
        // Same capacity and LRU policy as the session cache; each verifier
        // lives `CODE_VERIFIER_TTL`, capped by `l1_ttl_sec`, and the idle
        // timeout applies too.
        let l1_verifiers = if config.enable_l1 && l2.is_none() {
            let mut builder = MokaCache::builder()
                .max_capacity(config.l1_max_capacity)
                .eviction_policy(EvictionPolicy::lru())
                .time_to_live(CODE_VERIFIER_TTL.min(Duration::from_secs(config.l1_ttl_sec)));

            if let Some(tti) = config.l1_time_to_idle_sec {
                builder = builder.time_to_idle(Duration::from_secs(tti));
            }

            Some(builder.build())
        } else {
            None
        };

        Ok(Self {
            l1,
            l1_verifiers,
            l2,
            config,
        })
    }

    /// Returns a reference to the configuration used to build this cache.
    pub fn config(&self) -> &TwoTierCacheConfig {
        &self.config
    }
}

// ─── AuthCache implementation ─────────────────────────────────────────────────

impl AuthCache for TwoTierAuthCache {
    // ── code_verifier ─────────────────────────────────────────────────────────
    //
    // Code verifiers are short-lived, single-use PKCE values. With an L2
    // backend they live only in L2 so that any instance can complete the
    // login and a consumed verifier is gone everywhere. L1 stores them only in
    // L1-only mode (see the module docs).

    fn get_code_verifier(
        &self,
        challenge_state: &str,
    ) -> BoxFuture<'_, Result<Option<String>, Error>> {
        let key = cv_key(challenge_state);
        Box::pin(async move {
            if let Some(l2) = &self.l2 {
                return l2.get_code_verifier(key_tail(&key)).await;
            }

            if let Some(verifiers) = &self.l1_verifiers {
                return Ok(verifiers.get(&key).await);
            }

            Ok(None)
        })
    }

    fn set_code_verifier(
        &self,
        challenge_state: &str,
        code_verifier: &str,
    ) -> BoxFuture<'_, Result<(), Error>> {
        let key = cv_key(challenge_state);
        let value = code_verifier.to_string();
        Box::pin(async move {
            if let Some(l2) = &self.l2 {
                l2.set_code_verifier(key_tail(&key), &value).await?;
            } else if let Some(verifiers) = &self.l1_verifiers {
                verifiers.insert(key, value).await;
            }

            Ok(())
        })
    }

    fn invalidate_code_verifier(&self, challenge_state: &str) -> BoxFuture<'_, Result<(), Error>> {
        let key = cv_key(challenge_state);
        Box::pin(async move {
            if let Some(verifiers) = &self.l1_verifiers {
                remove_l1_entry(verifiers, &key).await;
            }

            if let Some(l2) = &self.l2 {
                l2.invalidate_code_verifier(key_tail(&key)).await?;
            }

            Ok(())
        })
    }

    fn take_code_verifier(
        &self,
        challenge_state: &str,
    ) -> BoxFuture<'_, Result<Option<String>, Error>> {
        let key = cv_key(challenge_state);
        Box::pin(async move {
            // With an L2, verifiers live only there: use its (atomic) take.
            if let Some(l2) = &self.l2 {
                return l2.take_code_verifier(key_tail(&key)).await;
            }

            if let Some(verifiers) = &self.l1_verifiers {
                return Ok(take_l1_code_verifier(verifiers, &key).await);
            }

            Ok(None)
        })
    }

    // ── auth_session ──────────────────────────────────────────────────────────

    fn get_auth_session(
        &self,
        session_id: &str,
    ) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
        let key = session_key(session_id);
        Box::pin(async move {
            // ① Check L1 (an entry past the session's lifetime is a miss)
            if let Some(l1) = &self.l1
                && let Some(entry) = l1.get(&key).await
                && entry.is_live()
            {
                return Ok(Some(entry.session));
            }

            // ② L2 lookup (if present)
            if let Some(l2) = &self.l2 {
                let result = l2.get_auth_session(key_tail(&key)).await?;

                // Populate L1 on L2 hit, but never overwrite a newer entry
                // written by a concurrent refresh.
                if let (Some(l1), Some(s)) = (&self.l1, &result) {
                    insert_l1_if_absent(l1, &key, s.clone()).await;
                }

                return Ok(result);
            }

            Ok(None)
        })
    }

    fn reload_auth_session(
        &self,
        session_id: &str,
    ) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
        let key = session_key(session_id);
        Box::pin(async move {
            // Without L2, L1 is the source of truth.
            let Some(l2) = &self.l2 else {
                return self.get_auth_session(key_tail(&key)).await;
            };

            // Read L2, bypassing L1: another replica may have refreshed the
            // session (rotating its refresh token) or removed it. An L2 error
            // is returned and leaves L1 untouched. `reload` rather than `get`,
            // so an L2 with its own local copy also reads its source of truth.
            let result = l2.reload_auth_session(key_tail(&key)).await?;

            // Bring this replica's L1 copy in line with L2.
            if let Some(l1) = &self.l1 {
                match &result {
                    Some(session) => put_l1_entry(l1, &key, session.clone()).await,
                    None => remove_l1_entry(l1, &key).await,
                }
            }

            Ok(result)
        })
    }

    fn set_auth_session(
        &self,
        session_id: &str,
        session: AuthSession,
    ) -> BoxFuture<'_, Result<(), Error>> {
        let key = session_key(session_id);
        Box::pin(async move {
            // Write to L2 first (source of truth when present)
            if let Some(l2) = &self.l2 {
                l2.set_auth_session(key_tail(&key), session.clone()).await?;
            }

            // Write to L1; the lifetime is set by the next extension.
            if let Some(l1) = &self.l1 {
                l1.insert(key, L1Session::new(session, None)).await;
            }

            Ok(())
        })
    }

    fn invalidate_auth_session(&self, session_id: &str) -> BoxFuture<'_, Result<(), Error>> {
        let key = session_key(session_id);
        Box::pin(async move {
            if let Some(l1) = &self.l1 {
                remove_l1_entry(l1, &key).await;
            }

            if let Some(l2) = &self.l2 {
                l2.invalidate_auth_session(key_tail(&key)).await?;
            }

            Ok(())
        })
    }

    fn update_auth_session(
        &self,
        session_id: &str,
        session: AuthSession,
    ) -> BoxFuture<'_, Result<bool, Error>> {
        let key = session_key(session_id);
        Box::pin(async move {
            if let Some(l2) = &self.l2 {
                // L2 is the source of truth: only touch L1 when the session
                // still exists there.
                let updated = l2
                    .update_auth_session(key_tail(&key), session.clone())
                    .await?;

                if let Some(l1) = &self.l1 {
                    if updated {
                        put_l1_entry(l1, &key, session).await;
                    } else {
                        remove_l1_entry(l1, &key).await;
                    }
                }

                return Ok(updated);
            }

            if let Some(l1) = &self.l1 {
                return Ok(update_l1_entry(l1, &key, session).await);
            }

            Ok(false)
        })
    }

    fn extend_auth_session(
        &self,
        session_id: &str,
        ttl: i64,
    ) -> BoxFuture<'_, Result<bool, Error>> {
        // Strategy depends on which tiers are active:
        //
        // • Two-tier (L1 + L2):
        //     Extend TTL on L2 (source of truth). If L2 extended the session,
        //     reset the L1 entry's wall-clock TTL so L1 keeps serving it (an
        //     absent L1 entry stays absent and is repopulated on the next
        //     read); if L2 reports it gone, evict the L1 entry.
        //
        // • L2-only:
        //     Delegate directly to L2.
        //
        // • L1-only:
        //     Give the live entry the deadline `now + ttl` (re-inserting it,
        //     which also resets moka's `l1_ttl_sec`). An absent or expired
        //     entry is not extended.
        let key = session_key(session_id);
        Box::pin(async move {
            if let Some(l2) = &self.l2 {
                // Extend on L2 (covers both two-tier and L2-only modes)
                let extended = l2.extend_auth_session(key_tail(&key), ttl).await?;

                // L1 follows L2. When L2 still holds the session, reset the
                // L1 entry's TTL instead of evicting it, so L1 keeps serving
                // the session; an absent entry stays absent and is
                // repopulated on the next read. When L2 reports the session
                // gone (logged out or expired, possibly on another replica),
                // drop the L1 copy: renewing it would keep a revoked session
                // alive on this replica for as long as requests keep coming.
                if let Some(l1) = &self.l1 {
                    if extended {
                        extend_l1_entry(l1, &key, ttl).await;
                    } else {
                        remove_l1_entry(l1, &key).await;
                    }
                }
                return Ok(extended);
            }

            if ttl <= 0 {
                // As the Redis and SQL caches.
                return Err(Error::InvalidConfiguration(format!(
                    "ttl must be greater than zero, got {ttl}"
                )));
            }
            if let Some(l1) = &self.l1 {
                // L1-only: L1 is the source of truth for the lifetime.
                return Ok(extend_l1_entry(l1, &key, ttl).await);
            }

            // No live entry: nothing to extend
            Ok(false)
        })
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    // ── Stub L2 cache ─────────────────────────────────────────────────────────

    /// Simple in-memory stub that stands in for a real L2 backend (e.g. Redis).
    /// Kept behind an `Arc` so tests can inspect state after operations.
    #[derive(Default)]
    struct StubL2 {
        code_verifiers: Mutex<HashMap<String, String>>,
        sessions: Mutex<HashMap<String, AuthSession>>,
        /// Records the `ttl` argument passed to `extend_auth_session`.
        session_ttls: Mutex<HashMap<String, i64>>,
        /// When set, `extend_auth_session` fails with a cache error.
        fail_extend: std::sync::atomic::AtomicBool,
        /// When set, `get_auth_session` fails with a cache error.
        fail_get: std::sync::atomic::AtomicBool,
        /// Number of `get_auth_session` calls.
        gets: std::sync::atomic::AtomicUsize,
    }

    impl StubL2 {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        /// Coerce `Arc<StubL2>` into the trait-object type expected by
        /// `TwoTierAuthCache::new`.
        fn as_dyn(this: &Arc<Self>) -> Arc<dyn AuthCache + Send + Sync> {
            Arc::clone(this) as Arc<dyn AuthCache + Send + Sync>
        }
    }

    impl AuthCache for StubL2 {
        fn get_code_verifier(
            &self,
            challenge_state: &str,
        ) -> BoxFuture<'_, Result<Option<String>, Error>> {
            let result = self
                .code_verifiers
                .lock()
                .unwrap()
                .get(challenge_state)
                .cloned();
            Box::pin(async move { Ok(result) })
        }

        fn set_code_verifier(
            &self,
            challenge_state: &str,
            code_verifier: &str,
        ) -> BoxFuture<'_, Result<(), Error>> {
            self.code_verifiers
                .lock()
                .unwrap()
                .insert(challenge_state.to_string(), code_verifier.to_string());
            Box::pin(async move { Ok(()) })
        }

        fn invalidate_code_verifier(
            &self,
            challenge_state: &str,
        ) -> BoxFuture<'_, Result<(), Error>> {
            self.code_verifiers.lock().unwrap().remove(challenge_state);
            Box::pin(async move { Ok(()) })
        }

        fn get_auth_session(
            &self,
            session_id: &str,
        ) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
            if self.fail_get.load(std::sync::atomic::Ordering::SeqCst) {
                return Box::pin(async { Err(Error::CacheError("L2 unavailable".to_string())) });
            }
            self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let result = self.sessions.lock().unwrap().get(session_id).cloned();
            Box::pin(async move { Ok(result) })
        }

        fn set_auth_session(
            &self,
            session_id: &str,
            session: AuthSession,
        ) -> BoxFuture<'_, Result<(), Error>> {
            self.sessions
                .lock()
                .unwrap()
                .insert(session_id.to_string(), session);
            Box::pin(async move { Ok(()) })
        }

        fn invalidate_auth_session(&self, session_id: &str) -> BoxFuture<'_, Result<(), Error>> {
            self.sessions.lock().unwrap().remove(session_id);
            Box::pin(async move { Ok(()) })
        }

        fn extend_auth_session(
            &self,
            session_id: &str,
            ttl: i64,
        ) -> BoxFuture<'_, Result<bool, Error>> {
            if self.fail_extend.load(std::sync::atomic::Ordering::SeqCst) {
                return Box::pin(async { Err(Error::CacheError("L2 unavailable".to_string())) });
            }
            self.session_ttls
                .lock()
                .unwrap()
                .insert(session_id.to_string(), ttl);
            let exists = self.sessions.lock().unwrap().contains_key(session_id);
            Box::pin(async move { Ok(exists) })
        }
    }

    // ── Blocking L2 stub ──────────────────────────────────────────────────────

    /// L2 stub whose `get_auth_session` blocks after reading, so a test can
    /// interleave a concurrent write between the L2 read and the L1 insert.
    struct BlockingL2 {
        sessions: Mutex<HashMap<String, AuthSession>>,
        read_started: tokio::sync::Notify,
        release_read: tokio::sync::Notify,
    }

    impl BlockingL2 {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                sessions: Mutex::new(HashMap::new()),
                read_started: tokio::sync::Notify::new(),
                release_read: tokio::sync::Notify::new(),
            })
        }

        fn as_dyn(this: &Arc<Self>) -> Arc<dyn AuthCache + Send + Sync> {
            Arc::clone(this) as Arc<dyn AuthCache + Send + Sync>
        }
    }

    impl AuthCache for BlockingL2 {
        fn get_code_verifier(
            &self,
            _challenge_state: &str,
        ) -> BoxFuture<'_, Result<Option<String>, Error>> {
            Box::pin(async { Ok(None) })
        }

        fn set_code_verifier(
            &self,
            _challenge_state: &str,
            _code_verifier: &str,
        ) -> BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }

        fn invalidate_code_verifier(
            &self,
            _challenge_state: &str,
        ) -> BoxFuture<'_, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }

        fn get_auth_session(
            &self,
            session_id: &str,
        ) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
            let session_id = session_id.to_string();
            Box::pin(async move {
                let result = self.sessions.lock().unwrap().get(&session_id).cloned();
                self.read_started.notify_one();
                self.release_read.notified().await;
                Ok(result)
            })
        }

        fn set_auth_session(
            &self,
            session_id: &str,
            session: AuthSession,
        ) -> BoxFuture<'_, Result<(), Error>> {
            self.sessions
                .lock()
                .unwrap()
                .insert(session_id.to_string(), session);
            Box::pin(async { Ok(()) })
        }

        fn invalidate_auth_session(&self, session_id: &str) -> BoxFuture<'_, Result<(), Error>> {
            self.sessions.lock().unwrap().remove(session_id);
            Box::pin(async { Ok(()) })
        }

        fn update_auth_session(
            &self,
            session_id: &str,
            session: AuthSession,
        ) -> BoxFuture<'_, Result<bool, Error>> {
            let mut sessions = self.sessions.lock().unwrap();
            let existed = sessions.contains_key(session_id);
            if existed {
                sessions.insert(session_id.to_string(), session);
            }
            Box::pin(async move { Ok(existed) })
        }

        fn extend_auth_session(
            &self,
            session_id: &str,
            _ttl: i64,
        ) -> BoxFuture<'_, Result<bool, Error>> {
            let exists = self.sessions.lock().unwrap().contains_key(session_id);
            Box::pin(async move { Ok(exists) })
        }
    }

    // ── Fixture helpers ───────────────────────────────────────────────────────

    fn l1_config() -> TwoTierCacheConfig {
        TwoTierCacheConfig {
            l1_max_capacity: 100,
            l1_ttl_sec: 60,
            l1_time_to_idle_sec: None,
            enable_l1: true,
        }
    }

    fn l2_only_config() -> TwoTierCacheConfig {
        TwoTierCacheConfig {
            l1_max_capacity: 100,
            l1_ttl_sec: 60,
            l1_time_to_idle_sec: None,
            enable_l1: false,
        }
    }

    /// Two-tier cache backed by `stub`.
    fn make_two_tier(stub: &Arc<StubL2>) -> TwoTierAuthCache {
        TwoTierAuthCache::new(Some(StubL2::as_dyn(stub)), l1_config()).unwrap()
    }

    /// L1-only cache (no L2).
    fn make_l1_only() -> TwoTierAuthCache {
        TwoTierAuthCache::new(None, l1_config()).unwrap()
    }

    /// L2-only cache backed by `stub`.
    fn make_l2_only(stub: &Arc<StubL2>) -> TwoTierAuthCache {
        TwoTierAuthCache::new(Some(StubL2::as_dyn(stub)), l2_only_config()).unwrap()
    }

    fn sample_session() -> AuthSession {
        AuthSession {
            id_token: Some("id_tok".to_string()),
            access_token: "acc_tok".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            scope: Some("openid".to_string()),
            expires: None,
        }
    }

    // ── construction ─────────────────────────────────────────────────────────

    #[test]
    fn test_new_fails_when_both_tiers_absent() {
        let result = TwoTierAuthCache::new(None, l2_only_config());
        assert!(
            result.is_err(),
            "expected Err when enable_l1=false and l2=None"
        );
        let err = match result {
            Err(e) => e,
            Ok(_) => unreachable!("expected Err but got Ok"),
        };
        let err_msg = format!("{:?}", err);
        // The error must mention the missing cache configuration
        assert!(
            err_msg.to_lowercase().contains("cache"),
            "error should mention cache: {err_msg}"
        );
    }

    #[test]
    fn test_new_succeeds_l1_only() {
        let cache = TwoTierAuthCache::new(None, l1_config());
        assert!(cache.is_ok());
        let cache = cache.unwrap();
        assert!(cache.l1.is_some());
        assert!(cache.l2.is_none());
    }

    #[test]
    fn test_new_succeeds_l2_only() {
        let stub = StubL2::new();
        let cache = TwoTierAuthCache::new(Some(StubL2::as_dyn(&stub)), l2_only_config());
        assert!(cache.is_ok());
        let cache = cache.unwrap();
        assert!(cache.l1.is_none());
        assert!(cache.l2.is_some());
    }

    #[test]
    fn test_new_succeeds_two_tier() {
        let stub = StubL2::new();
        let cache = TwoTierAuthCache::new(Some(StubL2::as_dyn(&stub)), l1_config());
        assert!(cache.is_ok());
        let cache = cache.unwrap();
        assert!(cache.l1.is_some());
        assert!(cache.l2.is_some());
    }

    #[tokio::test]
    async fn full_cache_admits_new_session() {
        let config = TwoTierCacheConfig {
            l1_max_capacity: 2,
            ..l1_config()
        };
        let cache = TwoTierAuthCache::new(None, config).unwrap();
        let l1 = cache.l1.as_ref().unwrap();

        cache.set_auth_session("a", sample_session()).await.unwrap();
        cache.set_auth_session("b", sample_session()).await.unwrap();
        // Moka records reads only for entries whose insert it has already
        // processed; apply the inserts first so the reads below count.
        l1.run_pending_tasks().await;
        // Both existing sessions are popular; "a" is the most recently used,
        // so "b" is the eviction candidate.
        for _ in 0..5 {
            cache.get_auth_session("b").await.unwrap();
        }
        for _ in 0..5 {
            cache.get_auth_session("a").await.unwrap();
        }
        l1.run_pending_tasks().await;

        // A user logs in while the cache is full.
        cache.set_auth_session("c", sample_session()).await.unwrap();
        l1.run_pending_tasks().await;

        assert!(
            cache.get_auth_session("c").await.unwrap().is_some(),
            "a new session must never be refused when the cache is full"
        );
        assert!(
            cache.get_auth_session("a").await.unwrap().is_some(),
            "the most recently used session must stay"
        );
        assert!(
            cache.get_auth_session("b").await.unwrap().is_none(),
            "the least recently used session is evicted"
        );
    }

    #[test]
    fn new_rejects_zero_l1_capacity() {
        let config = TwoTierCacheConfig {
            l1_max_capacity: 0,
            ..l1_config()
        };

        let result = TwoTierAuthCache::new(None, config);

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }

    #[test]
    fn new_accepts_l1_capacity_of_one() {
        let config = TwoTierCacheConfig {
            l1_max_capacity: 1,
            ..l1_config()
        };

        assert!(TwoTierAuthCache::new(None, config).is_ok());
    }

    #[test]
    fn new_ignores_l1_capacity_when_l1_is_disabled() {
        let stub = StubL2::new();
        let config = TwoTierCacheConfig {
            l1_max_capacity: 0,
            ..l2_only_config()
        };

        assert!(TwoTierAuthCache::new(Some(StubL2::as_dyn(&stub)), config).is_ok());
    }

    #[test]
    fn new_rejects_zero_l1_ttl() {
        let config = TwoTierCacheConfig {
            l1_ttl_sec: 0,
            ..l1_config()
        };

        let result = TwoTierAuthCache::new(None, config);

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }

    #[test]
    fn new_rejects_excessive_l1_ttl() {
        let config = TwoTierCacheConfig {
            l1_ttl_sec: MAX_L1_TTL_SECONDS + 1,
            ..l1_config()
        };

        let result = TwoTierAuthCache::new(None, config);

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }

    #[test]
    fn new_rejects_zero_time_to_idle() {
        let config = TwoTierCacheConfig {
            l1_time_to_idle_sec: Some(0),
            ..l1_config()
        };

        let result = TwoTierAuthCache::new(None, config);

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }

    #[test]
    fn new_rejects_excessive_time_to_idle() {
        let config = TwoTierCacheConfig {
            l1_time_to_idle_sec: Some(MAX_L1_TTL_SECONDS + 1),
            ..l1_config()
        };

        let result = TwoTierAuthCache::new(None, config);

        assert!(matches!(result, Err(Error::InvalidConfiguration(_))));
    }

    #[test]
    fn new_accepts_boundary_values() {
        for ttl in [1, MAX_L1_TTL_SECONDS] {
            let config = TwoTierCacheConfig {
                l1_ttl_sec: ttl,
                l1_time_to_idle_sec: Some(ttl),
                ..l1_config()
            };

            let result = TwoTierAuthCache::new(None, config);

            assert!(result.is_ok(), "ttl {ttl} must be accepted");
        }
    }

    // ── config accessor ───────────────────────────────────────────────────────

    #[test]
    fn test_config_accessor() {
        let stub = StubL2::new();
        let config = TwoTierCacheConfig {
            l1_max_capacity: 42,
            l1_ttl_sec: 99,
            l1_time_to_idle_sec: Some(10),
            enable_l1: true,
        };
        let cache = TwoTierAuthCache::new(Some(StubL2::as_dyn(&stub)), config).unwrap();
        assert_eq!(cache.config().l1_max_capacity, 42);
        assert_eq!(cache.config().l1_ttl_sec, 99);
        assert_eq!(cache.config().l1_time_to_idle_sec, Some(10));
        assert!(cache.config().enable_l1);
    }

    // ── key_tail ──────────────────────────────────────────────────────────────

    #[test]
    fn test_key_tail_cv() {
        assert_eq!(key_tail("cv:abc123"), "abc123");
    }

    #[test]
    fn test_key_tail_session() {
        assert_eq!(key_tail("session:uuid-goes-here"), "uuid-goes-here");
    }

    #[test]
    fn test_key_tail_no_prefix() {
        assert_eq!(key_tail("nocolon"), "nocolon");
    }

    // ── two-tier: code_verifier ───────────────────────────────────────────────
    //
    // In two-tier mode code verifiers live only in L2 (shared by all
    // instances); no L1 verifier cache is built.

    #[tokio::test]
    async fn test_two_tier_set_get_code_verifier() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);

        cache.set_code_verifier("s1", "v1").await.unwrap();

        assert_eq!(
            cache.get_code_verifier("s1").await.unwrap(),
            Some("v1".to_string())
        );
        // Stored in L2 (shared by all instances), not in L1.
        assert_eq!(
            stub.get_code_verifier("s1").await.unwrap(),
            Some("v1".to_string()),
            "code verifier must be written to L2"
        );
        assert!(
            cache.l1_verifiers.is_none(),
            "code verifier must not be kept in L1 when L2 is present"
        );
    }

    #[tokio::test]
    async fn test_two_tier_get_code_verifier_miss() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        assert_eq!(cache.get_code_verifier("ghost").await.unwrap(), None);
    }

    /// Login started on one instance and completed on another: both share L2.
    #[tokio::test]
    async fn test_two_tier_code_verifier_is_shared_across_instances() {
        let stub = StubL2::new();
        let instance_a = make_two_tier(&stub);
        let instance_b = make_two_tier(&stub);

        instance_a.set_code_verifier("s2", "v2").await.unwrap();
        assert_eq!(
            instance_b.get_code_verifier("s2").await.unwrap(),
            Some("v2".to_string())
        );

        // Consumed on B → gone on A as well.
        instance_b.invalidate_code_verifier("s2").await.unwrap();
        assert_eq!(instance_a.get_code_verifier("s2").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_l1_code_verifier_expires_after_code_verifier_ttl() {
        let cache = make_l1_only();
        cache.set_code_verifier("s4", "v4").await.unwrap();
        let verifiers = cache.l1_verifiers.as_ref().unwrap();
        assert_eq!(verifiers.get(&cv_key("s4")).await, Some("v4".to_string()));
        assert_eq!(verifiers.policy().time_to_live(), Some(CODE_VERIFIER_TTL));
        assert_eq!(
            cache.l1.as_ref().unwrap().policy().time_to_live(),
            Some(Duration::from_secs(cache.config().l1_ttl_sec)),
            "sessions keep the cache-wide TTL"
        );
    }

    #[tokio::test]
    async fn test_two_tier_take_code_verifier_uses_l2() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        cache.set_code_verifier("s_tt", "v_tt").await.unwrap();

        let taken = cache.take_code_verifier("s_tt").await.unwrap();

        assert_eq!(taken.as_deref(), Some("v_tt"));
        assert!(
            stub.code_verifiers.lock().unwrap().is_empty(),
            "the verifier must be removed from L2"
        );
        assert_eq!(cache.take_code_verifier("s_tt").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_two_tier_invalidate_code_verifier() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);

        cache.set_code_verifier("s3", "v3").await.unwrap();
        cache.invalidate_code_verifier("s3").await.unwrap();

        // Gone from the cache
        assert_eq!(cache.get_code_verifier("s3").await.unwrap(), None);
        // Also gone from L2
        assert_eq!(stub.get_code_verifier("s3").await.unwrap(), None);
    }

    // ── two-tier: auth_session ────────────────────────────────────────────────

    #[tokio::test]
    async fn test_two_tier_set_get_auth_session() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        let session = sample_session();

        cache
            .set_auth_session("sess1", session.clone())
            .await
            .unwrap();

        assert_eq!(
            cache.get_auth_session("sess1").await.unwrap(),
            Some(session.clone())
        );
        assert_eq!(stub.get_auth_session("sess1").await.unwrap(), Some(session));
    }

    #[tokio::test]
    async fn test_two_tier_get_auth_session_miss() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        assert_eq!(cache.get_auth_session("ghost").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_two_tier_get_auth_session_populates_l1_from_l2() {
        let stub = StubL2::new();
        let session = sample_session();
        stub.set_auth_session("sess2", session.clone())
            .await
            .unwrap();

        let cache = make_two_tier(&stub);

        assert_eq!(
            cache.get_auth_session("sess2").await.unwrap(),
            Some(session.clone())
        );

        let l1 = cache.l1.as_ref().unwrap();
        let entry = l1.get(&session_key("sess2")).await.map(|e| e.session);
        assert_eq!(entry, Some(session));
    }

    #[tokio::test]
    async fn l2_read_populates_l1_when_absent() {
        let stub = StubL2::new();
        let session = sample_session();
        stub.set_auth_session("sess-pop", session.clone())
            .await
            .unwrap();
        let cache = make_two_tier(&stub);

        assert_eq!(
            cache.get_auth_session("sess-pop").await.unwrap(),
            Some(session.clone())
        );

        // The first read populated L1, so the second read succeeds even after
        // the session is removed from L2.
        stub.invalidate_auth_session("sess-pop").await.unwrap();
        assert_eq!(
            cache.get_auth_session("sess-pop").await.unwrap(),
            Some(session)
        );
    }

    #[tokio::test]
    async fn stale_l2_read_does_not_overwrite_newer_l1_session() {
        let stub = BlockingL2::new();
        let old = sample_session();
        stub.set_auth_session("sess-race", old.clone())
            .await
            .unwrap();

        let cache =
            Arc::new(TwoTierAuthCache::new(Some(BlockingL2::as_dyn(&stub)), l1_config()).unwrap());

        let read_cache = Arc::clone(&cache);
        let read = tokio::spawn(async move { read_cache.get_auth_session("sess-race").await });

        // The read has captured `old` from L2 and is waiting to insert it
        // into L1.
        stub.read_started.notified().await;

        let mut new = old.clone();
        new.access_token = "new-access".to_string();
        assert!(
            cache
                .update_auth_session("sess-race", new.clone())
                .await
                .unwrap(),
            "an existing session must be updated"
        );

        stub.release_read.notify_one();
        let stale = read.await.unwrap().unwrap();
        assert_eq!(stale, Some(old), "the blocked read returns the old L2 copy");

        assert_eq!(
            cache.get_auth_session("sess-race").await.unwrap(),
            Some(new),
            "the stale L2 read must not overwrite the newer L1 session"
        );
    }

    #[tokio::test]
    async fn test_two_tier_invalidate_auth_session() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        let session = sample_session();

        cache.set_auth_session("sess3", session).await.unwrap();
        cache.invalidate_auth_session("sess3").await.unwrap();

        assert_eq!(cache.get_auth_session("sess3").await.unwrap(), None);
        assert_eq!(stub.get_auth_session("sess3").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_two_tier_update_auth_session_updates_both_tiers() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        let session = sample_session();

        cache
            .set_auth_session("sess-upd", session.clone())
            .await
            .unwrap();

        let mut updated = session.clone();
        updated.access_token = "new-access".to_string();

        assert!(
            cache
                .update_auth_session("sess-upd", updated.clone())
                .await
                .unwrap(),
            "an existing session must be updated"
        );
        assert_eq!(
            cache.get_auth_session("sess-upd").await.unwrap(),
            Some(updated.clone())
        );
        assert_eq!(
            stub.get_auth_session("sess-upd").await.unwrap(),
            Some(updated)
        );
    }

    #[tokio::test]
    async fn test_two_tier_update_auth_session_missing_returns_false_and_clears_l1() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);

        // A stale L1 entry whose session is gone from L2.
        cache
            .l1
            .as_ref()
            .unwrap()
            .insert(session_key("gone"), L1Session::new(sample_session(), None))
            .await;

        assert!(
            !cache
                .update_auth_session("gone", sample_session())
                .await
                .unwrap(),
            "a missing session must not be created"
        );
        assert!(
            cache
                .l1
                .as_ref()
                .unwrap()
                .get(&session_key("gone"))
                .await
                .is_none(),
            "the stale L1 entry must be removed"
        );
    }

    #[tokio::test]
    async fn test_two_tier_extend_keeps_l1_and_delegates_to_l2() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        let session = sample_session();

        cache.set_auth_session("sess4", session).await.unwrap();

        // Entry must be in L1 after write
        assert!(
            cache
                .l1
                .as_ref()
                .unwrap()
                .get(&session_key("sess4"))
                .await
                .is_some()
        );

        cache.extend_auth_session("sess4", 7200).await.unwrap();

        // L1 entry must survive the extension
        assert!(
            cache
                .l1
                .as_ref()
                .unwrap()
                .get(&session_key("sess4"))
                .await
                .is_some()
        );

        // TTL extension delegated to L2
        assert_eq!(
            stub.session_ttls.lock().unwrap().get("sess4").cloned(),
            Some(7200)
        );
    }

    #[tokio::test]
    async fn extend_keeps_the_l1_entry() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        cache
            .set_auth_session("keep", sample_session())
            .await
            .unwrap();

        cache.extend_auth_session("keep", 7200).await.unwrap();

        assert!(
            cache
                .l1
                .as_ref()
                .unwrap()
                .get(&session_key("keep"))
                .await
                .is_some(),
            "the L1 entry must survive extension"
        );
    }

    #[tokio::test]
    async fn extend_resets_the_l1_ttl() {
        let stub = StubL2::new();
        let config = TwoTierCacheConfig {
            l1_max_capacity: 100,
            l1_ttl_sec: 1,
            l1_time_to_idle_sec: None,
            enable_l1: true,
        };
        let cache = TwoTierAuthCache::new(Some(StubL2::as_dyn(&stub)), config).unwrap();
        cache
            .set_auth_session("ttl", sample_session())
            .await
            .unwrap();

        // Extend before the original 1 s TTL elapses, resetting it.
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        cache.extend_auth_session("ttl", 7200).await.unwrap();

        // Past the original TTL, but within the reset TTL.
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;

        assert!(
            cache
                .l1
                .as_ref()
                .unwrap()
                .get(&session_key("ttl"))
                .await
                .is_some(),
            "the L1 TTL must have been reset by the extension"
        );
    }

    #[tokio::test]
    async fn extend_evicts_l1_when_l2_reports_missing() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        cache
            .set_auth_session("revoked", sample_session())
            .await
            .unwrap();
        // Logout on another replica: L2 drops the session, this replica's L1
        // still holds it.
        stub.sessions.lock().unwrap().remove("revoked");

        let extended = cache.extend_auth_session("revoked", 7200).await.unwrap();

        assert!(!extended, "L2's answer must be returned");
        assert!(
            cache
                .l1
                .as_ref()
                .unwrap()
                .get(&session_key("revoked"))
                .await
                .is_none(),
            "the L1 copy of a session gone from L2 must be evicted"
        );
        assert!(
            cache.get_auth_session("revoked").await.unwrap().is_none(),
            "the revoked session must no longer be served"
        );
    }

    #[tokio::test]
    async fn extend_does_not_renew_l1_when_l2_reports_missing() {
        let stub = StubL2::new();
        let config = TwoTierCacheConfig {
            l1_max_capacity: 100,
            l1_ttl_sec: 1,
            l1_time_to_idle_sec: None,
            enable_l1: true,
        };
        let cache = TwoTierAuthCache::new(Some(StubL2::as_dyn(&stub)), config).unwrap();
        cache
            .set_auth_session("replayed", sample_session())
            .await
            .unwrap();
        stub.sessions.lock().unwrap().remove("replayed");

        // Keep replaying the old cookie more often than the L1 TTL.
        for _ in 0..3 {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            assert!(!cache.extend_auth_session("replayed", 7200).await.unwrap());
        }

        assert!(
            cache.get_auth_session("replayed").await.unwrap().is_none(),
            "repeated extensions must not keep a revoked session alive in L1"
        );
    }

    #[tokio::test]
    async fn extend_keeps_l1_untouched_when_l2_fails() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        cache
            .set_auth_session("flaky", sample_session())
            .await
            .unwrap();
        stub.fail_extend
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let result = cache.extend_auth_session("flaky", 7200).await;

        assert!(matches!(result, Err(Error::CacheError(_))));
        assert!(
            cache
                .l1
                .as_ref()
                .unwrap()
                .get(&session_key("flaky"))
                .await
                .is_some(),
            "a transient L2 error must not evict the L1 entry"
        );
    }

    // ── reload_auth_session ───────────────────────────────────────────────────

    async fn l1_session(cache: &TwoTierAuthCache, id: &str) -> Option<AuthSession> {
        cache
            .l1
            .as_ref()
            .unwrap()
            .get(&session_key(id))
            .await
            .map(|entry| entry.session)
    }

    #[tokio::test]
    async fn reload_replaces_an_outdated_l1_copy_with_the_l2_session() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        cache
            .set_auth_session("rotated", sample_session())
            .await
            .unwrap();

        // Another replica refreshed the session: only L2 has the new one.
        let mut refreshed = sample_session();
        refreshed.refresh_token = Some("rotated-refresh-token".to_string());
        stub.sessions
            .lock()
            .unwrap()
            .insert("rotated".to_string(), refreshed.clone());

        assert_eq!(
            cache.get_auth_session("rotated").await.unwrap(),
            Some(sample_session()),
            "a plain read still answers from L1"
        );
        assert_eq!(
            cache.reload_auth_session("rotated").await.unwrap(),
            Some(refreshed.clone()),
            "reload must read L2"
        );
        assert_eq!(
            l1_session(&cache, "rotated").await,
            Some(refreshed),
            "reload must bring the L1 copy up to date"
        );
    }

    /// An L2 with its own local copy (here another two-tier cache) must be
    /// reloaded too, not read through its copy.
    #[tokio::test]
    async fn reload_reloads_an_l2_that_has_its_own_local_copy() {
        let stub = StubL2::new();
        let inner: Arc<dyn AuthCache + Send + Sync> = Arc::new(make_two_tier(&stub));
        let cache = TwoTierAuthCache::new(Some(inner), l1_config()).unwrap();
        cache
            .set_auth_session("rotated", sample_session())
            .await
            .unwrap();

        let mut refreshed = sample_session();
        refreshed.refresh_token = Some("rotated-refresh-token".to_string());
        stub.sessions
            .lock()
            .unwrap()
            .insert("rotated".to_string(), refreshed.clone());

        assert_eq!(
            cache.reload_auth_session("rotated").await.unwrap(),
            Some(refreshed),
            "reload must reach the innermost source of truth"
        );
    }

    #[tokio::test]
    async fn reload_evicts_l1_when_l2_has_no_session() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        cache
            .set_auth_session("gone", sample_session())
            .await
            .unwrap();
        stub.sessions.lock().unwrap().remove("gone");

        assert_eq!(cache.reload_auth_session("gone").await.unwrap(), None);
        assert_eq!(l1_session(&cache, "gone").await, None);
        assert!(cache.get_auth_session("gone").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn reload_returns_an_l2_error_and_keeps_l1() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        cache
            .set_auth_session("flaky", sample_session())
            .await
            .unwrap();
        stub.fail_get
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let result = cache.reload_auth_session("flaky").await;

        assert!(matches!(result, Err(Error::CacheError(_))));
        assert_eq!(l1_session(&cache, "flaky").await, Some(sample_session()));
    }

    #[tokio::test]
    async fn reload_in_l1_only_mode_reads_l1() {
        let cache = make_l1_only();
        cache
            .set_auth_session("local", sample_session())
            .await
            .unwrap();

        assert_eq!(
            cache.reload_auth_session("local").await.unwrap(),
            Some(sample_session())
        );
        assert_eq!(cache.reload_auth_session("missing").await.unwrap(), None);
    }

    #[tokio::test]
    async fn reload_in_l2_only_mode_reads_l2() {
        let stub = StubL2::new();
        let cache = make_l2_only(&stub);
        stub.sessions
            .lock()
            .unwrap()
            .insert("remote".to_string(), sample_session());

        assert_eq!(
            cache.reload_auth_session("remote").await.unwrap(),
            Some(sample_session())
        );
    }

    // ── L1-only: code_verifier ────────────────────────────────────────────────

    #[tokio::test]
    async fn test_l1_only_set_get_code_verifier() {
        let cache = make_l1_only();

        cache.set_code_verifier("s_l1", "v_l1").await.unwrap();

        assert!(cache.l2.is_none());
        assert_eq!(
            cache.get_code_verifier("s_l1").await.unwrap(),
            Some("v_l1".to_string())
        );
    }

    #[tokio::test]
    async fn test_l1_only_get_code_verifier_miss() {
        let cache = make_l1_only();
        assert_eq!(cache.get_code_verifier("absent").await.unwrap(), None);
    }

    fn l1_only_with_capacity(capacity: u64) -> TwoTierAuthCache {
        TwoTierAuthCache::new(
            None,
            TwoTierCacheConfig {
                l1_max_capacity: capacity,
                ..l1_config()
            },
        )
        .unwrap()
    }

    /// Every unauthenticated login request stores a verifier: a flood of them
    /// must not evict users' sessions.
    #[tokio::test]
    async fn a_login_flood_does_not_evict_sessions_in_l1_only_mode() {
        let capacity = 50;
        let cache = l1_only_with_capacity(capacity);
        for i in 0..10 {
            cache
                .set_auth_session(&format!("user-{i}"), sample_session())
                .await
                .unwrap();
        }

        for i in 0..(capacity + 200) {
            cache
                .set_code_verifier(&format!("flood-{i}"), "verifier")
                .await
                .unwrap();
        }
        cache.l1.as_ref().unwrap().run_pending_tasks().await;
        cache
            .l1_verifiers
            .as_ref()
            .unwrap()
            .run_pending_tasks()
            .await;

        for i in 0..10 {
            assert!(
                cache
                    .get_auth_session(&format!("user-{i}"))
                    .await
                    .unwrap()
                    .is_some(),
                "session user-{i} must survive the flood"
            );
        }
    }

    #[tokio::test]
    async fn the_l1_verifier_cache_is_bounded_and_keeps_the_newest_logins() {
        let capacity = 50;
        let cache = l1_only_with_capacity(capacity);
        for i in 0..(capacity + 200) {
            cache
                .set_code_verifier(&format!("login-{i}"), "verifier")
                .await
                .unwrap();
        }
        let verifiers = cache.l1_verifiers.as_ref().unwrap();
        verifiers.run_pending_tasks().await;

        assert!(verifiers.entry_count() <= capacity);
        let newest = format!("login-{}", capacity + 199);
        assert_eq!(
            cache.get_code_verifier(&newest).await.unwrap(),
            Some("verifier".to_string()),
            "LRU keeps the most recent login"
        );
    }

    #[tokio::test]
    async fn the_l1_verifier_lifetime_is_capped_by_l1_ttl_and_uses_the_idle_timeout() {
        let cache = TwoTierAuthCache::new(
            None,
            TwoTierCacheConfig {
                l1_ttl_sec: 30,
                l1_time_to_idle_sec: Some(20),
                ..l1_config()
            },
        )
        .unwrap();
        let policy = cache.l1_verifiers.as_ref().unwrap().policy();

        assert_eq!(policy.time_to_live(), Some(Duration::from_secs(30)));
        assert_eq!(policy.time_to_idle(), Some(Duration::from_secs(20)));
    }

    /// With the default `l1_ttl_sec` (one hour) a verifier still lives only
    /// `CODE_VERIFIER_TTL`: the 60 s cap, not the session TTL, applies.
    #[test]
    fn the_l1_verifier_lifetime_is_code_verifier_ttl_with_a_longer_l1_ttl() {
        let config = TwoTierCacheConfig::default();
        assert!(Duration::from_secs(config.l1_ttl_sec) > CODE_VERIFIER_TTL);
        let cache = TwoTierAuthCache::new(None, config).unwrap();

        assert_eq!(
            cache.l1_verifiers.as_ref().unwrap().policy().time_to_live(),
            Some(CODE_VERIFIER_TTL)
        );
    }

    #[test]
    fn no_l1_verifier_cache_with_an_l2() {
        let stub = StubL2::new();
        assert!(make_two_tier(&stub).l1_verifiers.is_none());
        assert!(make_l2_only(&stub).l1_verifiers.is_none());
        assert!(make_l1_only().l1_verifiers.is_some());
    }

    #[tokio::test]
    async fn test_l1_only_take_code_verifier_returns_it_once() {
        let cache = make_l1_only();
        cache.set_code_verifier("s_take", "v_take").await.unwrap();

        let first = cache.take_code_verifier("s_take").await.unwrap();
        let second = cache.take_code_verifier("s_take").await.unwrap();

        assert_eq!(first.as_deref(), Some("v_take"));
        assert_eq!(second, None, "a verifier is single-use");
        assert_eq!(cache.get_code_verifier("s_take").await.unwrap(), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_l1_only_concurrent_takes_return_the_verifier_once() {
        let cache = Arc::new(make_l1_only());
        cache.set_code_verifier("s_race", "v_race").await.unwrap();

        let tasks: Vec<_> = (0..16)
            .map(|_| {
                let cache = Arc::clone(&cache);
                tokio::spawn(async move { cache.take_code_verifier("s_race").await })
            })
            .collect();
        let mut taken = 0;
        for task in tasks {
            if task.await.unwrap().unwrap().is_some() {
                taken += 1;
            }
        }

        assert_eq!(taken, 1);
    }

    #[tokio::test]
    async fn test_l1_only_invalidate_code_verifier() {
        let cache = make_l1_only();

        cache.set_code_verifier("s_inv", "v_inv").await.unwrap();
        cache.invalidate_code_verifier("s_inv").await.unwrap();

        assert_eq!(cache.get_code_verifier("s_inv").await.unwrap(), None);
    }

    // ── L1-only: auth_session ─────────────────────────────────────────────────

    #[tokio::test]
    async fn test_l1_only_set_get_auth_session() {
        let cache = make_l1_only();
        let session = sample_session();

        cache
            .set_auth_session("l1_sess", session.clone())
            .await
            .unwrap();

        assert!(cache.l2.is_none());
        assert_eq!(
            cache.get_auth_session("l1_sess").await.unwrap(),
            Some(session)
        );
    }

    #[tokio::test]
    async fn test_l1_only_get_auth_session_miss() {
        let cache = make_l1_only();
        assert_eq!(cache.get_auth_session("absent").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_l1_only_invalidate_auth_session() {
        let cache = make_l1_only();
        let session = sample_session();

        cache.set_auth_session("l1_inv", session).await.unwrap();
        cache.invalidate_auth_session("l1_inv").await.unwrap();

        assert_eq!(cache.get_auth_session("l1_inv").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_l1_only_update_auth_session_replaces_existing() {
        let cache = make_l1_only();
        let session = sample_session();

        cache
            .set_auth_session("l1_upd", session.clone())
            .await
            .unwrap();

        let mut updated = session.clone();
        updated.access_token = "new-access".to_string();

        assert!(
            cache
                .update_auth_session("l1_upd", updated.clone())
                .await
                .unwrap(),
            "an existing session must be updated"
        );
        assert_eq!(
            cache.get_auth_session("l1_upd").await.unwrap(),
            Some(updated)
        );
    }

    #[tokio::test]
    async fn test_l1_only_update_auth_session_absent_is_noop() {
        let cache = make_l1_only();

        assert!(
            !cache
                .update_auth_session("absent", sample_session())
                .await
                .unwrap(),
            "a missing session must not be created"
        );
        assert!(
            cache
                .l1
                .as_ref()
                .unwrap()
                .get(&session_key("absent"))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_l1_only_extend_reinserts_entry() {
        let cache = make_l1_only();
        let session = sample_session();

        cache
            .set_auth_session("l1_ext", session.clone())
            .await
            .unwrap();

        // Entry must be present before extend
        assert!(
            cache
                .l1
                .as_ref()
                .unwrap()
                .get(&session_key("l1_ext"))
                .await
                .is_some()
        );

        assert!(
            cache.extend_auth_session("l1_ext", 3600).await.unwrap(),
            "an existing entry must report it was extended"
        );

        // Entry should still be accessible after re-insertion
        assert_eq!(
            cache.get_auth_session("l1_ext").await.unwrap(),
            Some(session)
        );
    }

    #[tokio::test]
    async fn test_l1_only_extend_absent_entry_is_noop() {
        let cache = make_l1_only();
        // Extending a non-existent entry neither errors nor creates it
        let result = cache.extend_auth_session("nonexistent", 3600).await;
        assert!(!result.unwrap());
        assert!(
            cache
                .l1
                .as_ref()
                .unwrap()
                .get(&session_key("nonexistent"))
                .await
                .is_none()
        );
    }

    /// A logout racing with an extension must win: once invalidated, the
    /// session never reappears.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_l1_only_extend_never_revives_an_invalidated_session() {
        let cache = Arc::new(make_l1_only());
        for round in 0..2000 {
            let id = format!("race-{round}");
            cache.set_auth_session(&id, sample_session()).await.unwrap();

            let extender = {
                let cache = Arc::clone(&cache);
                let id = id.clone();
                tokio::spawn(async move { cache.extend_auth_session(&id, 3600).await })
            };
            let invalidator = {
                let cache = Arc::clone(&cache);
                let id = id.clone();
                tokio::spawn(async move { cache.invalidate_auth_session(&id).await })
            };
            extender.await.unwrap().unwrap();
            invalidator.await.unwrap().unwrap();

            assert_eq!(
                cache.get_auth_session(&id).await.unwrap(),
                None,
                "round {round}: invalidated session was revived"
            );
        }
    }

    // ── L2-only: code_verifier ────────────────────────────────────────────────

    #[tokio::test]
    async fn test_l2_only_set_get_code_verifier() {
        let stub = StubL2::new();
        let cache = make_l2_only(&stub);

        cache.set_code_verifier("s_l2", "v_l2").await.unwrap();

        assert!(cache.l1.is_none());
        assert_eq!(
            cache.get_code_verifier("s_l2").await.unwrap(),
            Some("v_l2".to_string())
        );
        assert_eq!(
            stub.get_code_verifier("s_l2").await.unwrap(),
            Some("v_l2".to_string())
        );
    }

    #[tokio::test]
    async fn test_l2_only_invalidate_code_verifier() {
        let stub = StubL2::new();
        let cache = make_l2_only(&stub);

        cache.set_code_verifier("s_l2_inv", "v").await.unwrap();
        cache.invalidate_code_verifier("s_l2_inv").await.unwrap();

        assert_eq!(cache.get_code_verifier("s_l2_inv").await.unwrap(), None);
    }

    // ── L2-only: auth_session ─────────────────────────────────────────────────

    #[tokio::test]
    async fn test_l2_only_set_get_auth_session() {
        let stub = StubL2::new();
        let cache = make_l2_only(&stub);
        let session = sample_session();

        cache
            .set_auth_session("l2_sess", session.clone())
            .await
            .unwrap();

        assert!(cache.l1.is_none());
        assert_eq!(
            cache.get_auth_session("l2_sess").await.unwrap(),
            Some(session.clone())
        );
        assert_eq!(
            stub.get_auth_session("l2_sess").await.unwrap(),
            Some(session)
        );
    }

    #[tokio::test]
    async fn test_l2_only_extend_auth_session() {
        let stub = StubL2::new();
        let cache = make_l2_only(&stub);
        let session = sample_session();

        cache.set_auth_session("l2_ext", session).await.unwrap();
        cache.extend_auth_session("l2_ext", 9000).await.unwrap();

        assert_eq!(
            stub.session_ttls.lock().unwrap().get("l2_ext").cloned(),
            Some(9000)
        );
    }

    // ── TTI configuration ─────────────────────────────────────────────────────

    #[test]
    fn test_cache_with_tti() {
        let config = TwoTierCacheConfig {
            l1_max_capacity: 50,
            l1_ttl_sec: 120,
            l1_time_to_idle_sec: Some(30),
            enable_l1: true,
        };
        // Verify construction succeeds; TTI is enforced by Moka internally.
        let cache = TwoTierAuthCache::new(None, config).unwrap();
        assert!(cache.l1.is_some());
        assert_eq!(cache.config().l1_time_to_idle_sec, Some(30));
    }

    // ── session lifetime in L1 (plan 36) ──────────────────────────────────────
    //
    // `extend_auth_session(ttl)` sets the session's lifetime (the middleware
    // passes `session_max_age`). L1 must not serve a session past it, even
    // when `l1_ttl_sec` (60 s here) is longer.

    /// Short session lifetime used by these tests, in seconds.
    const SHORT_TTL: i64 = 1;
    /// Longer than `SHORT_TTL`.
    const PAST_TTL: std::time::Duration = std::time::Duration::from_millis(1_200);

    fn l2_gets(stub: &StubL2) -> usize {
        stub.gets.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Two-tier: the session idled past its lifetime and L2 expired it; the
    /// L1 copy must not be served.
    #[tokio::test]
    async fn two_tier_does_not_serve_a_session_idle_past_its_lifetime() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        cache.set_auth_session("s", sample_session()).await.unwrap();
        assert!(cache.extend_auth_session("s", SHORT_TTL).await.unwrap());

        tokio::time::sleep(PAST_TTL).await;
        stub.sessions.lock().unwrap().remove("s"); // L2's TTL ran out

        assert!(cache.get_auth_session("s").await.unwrap().is_none());
    }

    /// L1-only: L1 is the only store, so it must honour the lifetime itself.
    #[tokio::test]
    async fn l1_only_does_not_serve_a_session_idle_past_its_lifetime() {
        let cache = make_l1_only();
        cache.set_auth_session("s", sample_session()).await.unwrap();
        assert!(cache.extend_auth_session("s", SHORT_TTL).await.unwrap());

        tokio::time::sleep(PAST_TTL).await;

        assert!(cache.get_auth_session("s").await.unwrap().is_none());
        assert!(
            !cache.extend_auth_session("s", 60).await.unwrap(),
            "an expired session cannot be extended back to life"
        );
    }

    /// A session extended within its lifetime is still served from L1,
    /// without reading L2.
    #[tokio::test]
    async fn a_live_session_is_still_served_from_l1() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        cache.set_auth_session("s", sample_session()).await.unwrap();
        assert!(cache.extend_auth_session("s", 60).await.unwrap());

        assert!(cache.get_auth_session("s").await.unwrap().is_some());
        assert_eq!(l2_gets(&stub), 0);
    }

    /// Each extension renews the lifetime.
    #[tokio::test]
    async fn an_extension_renews_the_lifetime() {
        let cache = make_l1_only();
        cache.set_auth_session("s", sample_session()).await.unwrap();
        assert!(cache.extend_auth_session("s", SHORT_TTL).await.unwrap());
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        assert!(cache.extend_auth_session("s", SHORT_TTL).await.unwrap());
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;

        assert!(cache.get_auth_session("s").await.unwrap().is_some());
    }

    /// A token refresh (`update_auth_session`) does not extend the lifetime.
    #[tokio::test]
    async fn an_update_keeps_the_lifetime() {
        let cache = make_l1_only();
        cache.set_auth_session("s", sample_session()).await.unwrap();
        assert!(cache.extend_auth_session("s", SHORT_TTL).await.unwrap());
        let refreshed = AuthSession {
            access_token: "refreshed".to_string(),
            ..sample_session()
        };
        assert!(cache.update_auth_session("s", refreshed).await.unwrap());

        tokio::time::sleep(PAST_TTL).await;

        assert!(cache.get_auth_session("s").await.unwrap().is_none());
    }

    /// A reload from L2 does not extend the lifetime of the L1 copy.
    #[tokio::test]
    async fn a_reload_keeps_the_lifetime() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        cache.set_auth_session("s", sample_session()).await.unwrap();
        assert!(cache.extend_auth_session("s", SHORT_TTL).await.unwrap());
        assert!(cache.reload_auth_session("s").await.unwrap().is_some());

        tokio::time::sleep(PAST_TTL).await;
        stub.sessions.lock().unwrap().remove("s");

        assert!(cache.get_auth_session("s").await.unwrap().is_none());
    }

    /// An L1 copy past its lifetime while L2 still holds the session (another
    /// replica kept extending it) is replaced by the L2 copy.
    #[tokio::test]
    async fn an_expired_l1_copy_is_replaced_from_l2() {
        let stub = StubL2::new();
        let cache = make_two_tier(&stub);
        cache.set_auth_session("s", sample_session()).await.unwrap();
        assert!(cache.extend_auth_session("s", SHORT_TTL).await.unwrap());
        let newer = AuthSession {
            access_token: "from-l2".to_string(),
            ..sample_session()
        };
        stub.sessions.lock().unwrap().insert("s".to_string(), newer);

        tokio::time::sleep(PAST_TTL).await;

        let read = cache.get_auth_session("s").await.unwrap().expect("in L2");
        assert_eq!(read.access_token, "from-l2");
        assert_eq!(l2_gets(&stub), 1);
        assert!(cache.extend_auth_session("s", 60).await.unwrap());
        let again = cache.get_auth_session("s").await.unwrap().expect("in L1");
        assert_eq!(again.access_token, "from-l2");
        assert_eq!(
            l2_gets(&stub),
            1,
            "served from L1 again after the extension"
        );
    }

    #[tokio::test]
    async fn l1_only_rejects_a_non_positive_ttl() {
        let cache = make_l1_only();
        cache.set_auth_session("s", sample_session()).await.unwrap();
        for ttl in [0, -1] {
            assert!(matches!(
                cache.extend_auth_session("s", ttl).await,
                Err(Error::InvalidConfiguration(_))
            ));
        }
        assert!(cache.get_auth_session("s").await.unwrap().is_some());
    }

    /// A lifetime too long to represent keeps the session (bounded by
    /// `l1_ttl_sec`) instead of expiring it.
    #[tokio::test]
    async fn a_huge_ttl_keeps_the_session() {
        let cache = make_l1_only();
        cache.set_auth_session("s", sample_session()).await.unwrap();
        assert!(cache.extend_auth_session("s", i64::MAX).await.unwrap());

        assert!(cache.get_auth_session("s").await.unwrap().is_some());
    }
}
