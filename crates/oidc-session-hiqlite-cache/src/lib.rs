//! Hiqlite-backed [`AuthCache`](oidc_session_core::cache::AuthCache).
//!
//! Sessions and PKCE verifiers are stored in Hiqlite's persisted, Raft-replicated SQLite
//! database (not its in-memory K/V cache), so they survive restarts. The application owns the
//! node: it starts Hiqlite and passes the [`hiqlite::Client`] to [`HiqliteAuthCache::new`].
//!
//! The default `auto-heal` feature turns on Hiqlite's `auto-heal`: after an unclean stop
//! (`kill -9`, a crash) the node rebuilds its database from the latest snapshot and the Raft
//! log instead of refusing to start. Opt out with `default-features = false`.

mod cleanup;

use futures_util::future::BoxFuture;
use hiqlite::{Client, Param};
use oidc_session_core::cache::AuthCache;
use oidc_session_core::errors::Error;
use oidc_session_core::session::AuthSession;
use tokio_util::sync::CancellationToken;

/// Settings of a [`HiqliteAuthCache`].
#[derive(Debug, Clone)]
pub struct HiqliteCacheConfig {
    /// Name of the cache table. Default: `"oidc_cache"`.
    pub table_name: String,
    /// Lifetime of a newly stored session, in seconds. Must be greater than zero. Default: `3600`.
    /// The authentication layer extends it on activity, so this applies until then.
    pub session_ttl_sec: i64,
    /// Seconds between expired-row sweeps. Default: `300`.
    pub cleanup_interval_sec: u64,
    /// Lifetime of a PKCE code verifier, in seconds. Must be greater than zero. Default: `60`.
    pub code_verifier_ttl_sec: i64,
}

impl Default for HiqliteCacheConfig {
    fn default() -> Self {
        Self {
            table_name: "oidc_cache".to_string(),
            cleanup_interval_sec: 300,
            code_verifier_ttl_sec: 60,
            session_ttl_sec: 3600,
        }
    }
}

/// Session/PKCE cache stored in a Hiqlite database.
pub struct HiqliteAuthCache {
    client: Client,
    config: HiqliteCacheConfig,
    shutdown_token: CancellationToken,
    cleanup_handle: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for HiqliteAuthCache {
    fn drop(&mut self) {
        // Stop the cleanup task so it does not outlive the cache.
        self.shutdown_token.cancel();
    }
}

fn cache_error(err: impl std::fmt::Display) -> Error {
    Error::CacheError(err.to_string())
}

/// A table name is interpolated into SQL, so only plain identifiers are accepted.
fn validate_table_name(name: &str) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidConfiguration(format!(
            "invalid table name: {name:?}"
        )))
    }
}

/// Key under which a PKCE code verifier is stored. The prefix is part of the stored format.
fn cv_key(challenge_state: &str) -> String {
    format!("cv:{challenge_state}")
}

/// Key under which an auth session is stored. The prefix is part of the stored format.
fn session_key(id: &str) -> String {
    format!("session:{id}")
}

fn now_timestamp() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Expiry timestamp for an entry living `ttl` seconds.
///
/// Fails with [`Error::InvalidConfiguration`] when `ttl` is not positive or the sum overflows.
fn expires_at(ttl: i64) -> Result<i64, Error> {
    if ttl <= 0 {
        return Err(Error::InvalidConfiguration(format!(
            "ttl_sec must be greater than zero, got {ttl}"
        )));
    }
    now_timestamp().checked_add(ttl).ok_or_else(|| {
        Error::InvalidConfiguration(format!("ttl_sec {ttl} overflows the expiry timestamp"))
    })
}

impl HiqliteAuthCache {
    /// Create the cache on a started Hiqlite node and ensure its table exists.
    ///
    /// Fails when the table name is not a plain identifier or a configured TTL is not positive.
    pub async fn new(client: Client, config: HiqliteCacheConfig) -> Result<Self, Error> {
        validate_table_name(&config.table_name)?;
        if config.code_verifier_ttl_sec <= 0 {
            return Err(Error::InvalidConfiguration(
                "HiqliteCacheConfig.code_verifier_ttl_sec must be greater than zero".to_string(),
            ));
        }
        if config.cleanup_interval_sec == 0 {
            return Err(Error::InvalidConfiguration(
                "HiqliteCacheConfig.cleanup_interval_sec must be at least 1".to_string(),
            ));
        }
        if config.session_ttl_sec <= 0 {
            return Err(Error::InvalidConfiguration(
                "HiqliteCacheConfig.session_ttl_sec must be greater than zero".to_string(),
            ));
        }
        let table = &config.table_name;
        client
            .execute(
                format!(
                    "CREATE TABLE IF NOT EXISTS {table} (\
                     cache_key TEXT PRIMARY KEY NOT NULL, \
                     cache_value TEXT NOT NULL, \
                     expires_at INTEGER NOT NULL) WITHOUT ROWID"
                ),
                Vec::new(),
            )
            .await
            .map_err(cache_error)?;
        client
            .execute(
                format!("CREATE INDEX IF NOT EXISTS {table}_expires_at ON {table} (expires_at)"),
                Vec::new(),
            )
            .await
            .map_err(cache_error)?;
        let shutdown_token = CancellationToken::new();
        let handle = cleanup::spawn(
            client.clone(),
            config.table_name.clone(),
            config.cleanup_interval_sec,
            shutdown_token.clone(),
        );
        Ok(Self {
            client,
            config,
            shutdown_token,
            cleanup_handle: tokio::sync::Mutex::new(Some(handle)),
        })
    }

    /// Delete every expired row now and return how many were removed.
    ///
    /// The background task does this periodically; call it to reclaim space on demand.
    pub async fn cleanup_expired(&self) -> Result<u64, Error> {
        cleanup::delete_expired(&self.client, &self.config.table_name, now_timestamp())
            .await
            .map_err(cache_error)
    }

    /// Stop the background cleanup task and wait for it to finish. The Hiqlite client is left
    /// running; the application owns it.
    pub async fn shutdown(&self) {
        self.shutdown_token.cancel();
        if let Some(handle) = self.cleanup_handle.lock().await.take()
            && let Err(err) = handle.await
        {
            tracing::warn!(error = %err, "hiqlite-cache cleanup task ended abnormally");
        }
    }

    /// The cache settings.
    pub fn config(&self) -> &HiqliteCacheConfig {
        &self.config
    }

    /// The underlying Hiqlite client.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Value of an unexpired entry, if any.
    async fn get_value(&self, key: String) -> Result<Option<String>, Error> {
        let sql = format!(
            "SELECT cache_value FROM {} WHERE cache_key = $1 AND expires_at > $2",
            self.config.table_name
        );
        let params: Vec<Param> = vec![key.into(), now_timestamp().into()];
        let mut rows = self
            .client
            .query_raw(sql, params)
            .await
            .map_err(cache_error)?;
        match rows.first_mut() {
            Some(row) => Ok(Some(row.try_get("cache_value").map_err(cache_error)?)),
            None => Ok(None),
        }
    }

    /// Insert or replace an entry that lives `ttl` seconds.
    async fn put_value(&self, key: String, value: String, ttl: i64) -> Result<(), Error> {
        let sql = format!(
            "INSERT OR REPLACE INTO {} (cache_key, cache_value, expires_at) VALUES ($1, $2, $3)",
            self.config.table_name
        );
        let params: Vec<Param> = vec![key.into(), value.into(), expires_at(ttl)?.into()];
        self.client
            .execute(sql, params)
            .await
            .map_err(cache_error)?;
        Ok(())
    }

    /// Update the value of an unexpired entry, keeping its expiry. `true` when a row matched.
    async fn update_value(&self, key: String, value: String) -> Result<bool, Error> {
        let sql = format!(
            "UPDATE {} SET cache_value = $1 WHERE cache_key = $2 AND expires_at > $3",
            self.config.table_name
        );
        let params: Vec<Param> = vec![value.into(), key.into(), now_timestamp().into()];
        let rows = self
            .client
            .execute(sql, params)
            .await
            .map_err(cache_error)?;
        Ok(rows > 0)
    }

    /// Move the expiry of an unexpired entry to `ttl` seconds from now. `true` when a row
    /// matched; an expired row is never revived.
    async fn extend_value(&self, key: String, ttl: i64) -> Result<bool, Error> {
        let new_expires_at = expires_at(ttl)?;
        let sql = format!(
            "UPDATE {} SET expires_at = $1 WHERE cache_key = $2 AND expires_at > $3",
            self.config.table_name
        );
        let params: Vec<Param> = vec![new_expires_at.into(), key.into(), now_timestamp().into()];
        let rows = self
            .client
            .execute(sql, params)
            .await
            .map_err(cache_error)?;
        Ok(rows > 0)
    }

    async fn delete_value(&self, key: String) -> Result<(), Error> {
        let sql = format!(
            "DELETE FROM {} WHERE cache_key = $1",
            self.config.table_name
        );
        let params: Vec<Param> = vec![key.into()];
        self.client
            .execute(sql, params)
            .await
            .map_err(cache_error)?;
        Ok(())
    }

    /// Delete an entry and return its value if it had not expired, in one Raft write, so two
    /// concurrent callers cannot both obtain it. An expired entry is removed but not returned.
    async fn take_value(&self, key: String) -> Result<Option<String>, Error> {
        let sql = format!(
            "DELETE FROM {} WHERE cache_key = $1 RETURNING cache_value, expires_at",
            self.config.table_name
        );
        let params: Vec<Param> = vec![key.into()];
        let rows = self
            .client
            .execute_returning(sql, params)
            .await
            .map_err(cache_error)?;
        let now = now_timestamp();
        let mut taken = None;
        for row in rows {
            let mut row = row.map_err(cache_error)?;
            let value: String = row.try_get("cache_value").map_err(cache_error)?;
            let expires_at: i64 = row.try_get("expires_at").map_err(cache_error)?;
            if expires_at > now {
                taken = Some(value);
            }
        }
        Ok(taken)
    }
}

impl AuthCache for HiqliteAuthCache {
    fn get_code_verifier(
        &self,
        challenge_state: &str,
    ) -> BoxFuture<'_, Result<Option<String>, Error>> {
        let key = cv_key(challenge_state);
        Box::pin(async move { self.get_value(key).await })
    }

    fn set_code_verifier(
        &self,
        challenge_state: &str,
        code_verifier: &str,
    ) -> BoxFuture<'_, Result<(), Error>> {
        let key = cv_key(challenge_state);
        let value = code_verifier.to_string();
        Box::pin(async move {
            self.put_value(key, value, self.config.code_verifier_ttl_sec)
                .await
        })
    }

    fn invalidate_code_verifier(&self, challenge_state: &str) -> BoxFuture<'_, Result<(), Error>> {
        let key = cv_key(challenge_state);
        Box::pin(async move { self.delete_value(key).await })
    }

    fn take_code_verifier(
        &self,
        challenge_state: &str,
    ) -> BoxFuture<'_, Result<Option<String>, Error>> {
        let key = cv_key(challenge_state);
        Box::pin(async move { self.take_value(key).await })
    }

    fn get_auth_session(&self, id: &str) -> BoxFuture<'_, Result<Option<AuthSession>, Error>> {
        let key = session_key(id);
        Box::pin(async move {
            match self.get_value(key).await? {
                Some(json) => Ok(Some(serde_json::from_str(&json).map_err(cache_error)?)),
                None => Ok(None),
            }
        })
    }

    fn set_auth_session(&self, id: &str, session: AuthSession) -> BoxFuture<'_, Result<(), Error>> {
        let key = session_key(id);
        Box::pin(async move {
            let json = serde_json::to_string(&session).map_err(cache_error)?;
            // The row lives for the session TTL, independently of the access token's expiry
            // (an expired token is refreshed, not a dead session).
            self.put_value(key, json, self.config.session_ttl_sec).await
        })
    }

    fn update_auth_session(
        &self,
        id: &str,
        session: AuthSession,
    ) -> BoxFuture<'_, Result<bool, Error>> {
        let key = session_key(id);
        Box::pin(async move {
            let json = serde_json::to_string(&session).map_err(cache_error)?;
            self.update_value(key, json).await
        })
    }

    fn invalidate_auth_session(&self, id: &str) -> BoxFuture<'_, Result<(), Error>> {
        let key = session_key(id);
        Box::pin(async move { self.delete_value(key).await })
    }

    fn extend_auth_session(&self, id: &str, ttl: i64) -> BoxFuture<'_, Result<bool, Error>> {
        let key = session_key(id);
        Box::pin(async move { self.extend_value(key, ttl).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_name_validation() {
        assert!(validate_table_name("oidc_cache").is_ok());
        assert!(validate_table_name("").is_err());
        assert!(validate_table_name("a b").is_err());
        assert!(validate_table_name("1abc").is_err());
        assert!(validate_table_name("x;drop").is_err());
    }

    #[test]
    fn expires_at_rejects_non_positive_and_overflow() {
        assert!(expires_at(60).unwrap() > now_timestamp());
        assert!(matches!(expires_at(0), Err(Error::InvalidConfiguration(_))));
        assert!(matches!(
            expires_at(-1),
            Err(Error::InvalidConfiguration(_))
        ));
        assert!(matches!(
            expires_at(i64::MAX),
            Err(Error::InvalidConfiguration(_))
        ));
    }

    #[test]
    fn keys_are_prefixed() {
        assert_eq!(cv_key("s"), "cv:s");
        assert_eq!(session_key("s"), "session:s");
    }
}
