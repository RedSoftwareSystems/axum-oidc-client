//! Background removal of expired rows.
//!
//! Reads already ignore expired rows (`expires_at > now`), so this only reclaims space;
//! correctness does not depend on it. Rows are deleted in bounded batches so one Raft write
//! never carries an unbounded `DELETE`.
//!
//! In a cluster every node runs a task, but only the node that is currently the Raft leader
//! sweeps, so the same `DELETE` is not replicated once per node.
//!
//! SQLite reuses the freed pages but does not shrink the file, and Hiqlite owns the database
//! creation (it never sets `auto_vacuum`), so there is no vacuum step: the file stays at its
//! peak size.

use std::time::Duration;

use hiqlite::{Client, Param};
use tokio_util::sync::CancellationToken;

/// Rows deleted per statement.
pub(crate) const CLEANUP_BATCH_SIZE: i64 = 1_000;

/// Delete every expired row of `table`, in batches. Returns the number of rows removed.
pub(crate) async fn delete_expired(
    client: &Client,
    table: &str,
    now: i64,
) -> Result<u64, hiqlite::Error> {
    let sql = format!(
        "DELETE FROM {table} WHERE cache_key IN (\
         SELECT cache_key FROM {table} WHERE expires_at <= $1 LIMIT $2)"
    );
    let mut total = 0u64;
    loop {
        let params: Vec<Param> = vec![now.into(), CLEANUP_BATCH_SIZE.into()];
        let removed = client.execute(sql.clone(), params).await?;
        if removed == 0 {
            return Ok(total);
        }
        total += removed as u64;
    }
}

/// Spawn the periodic sweep. It stops when `token` is cancelled.
pub(crate) fn spawn(
    client: Client,
    table: String,
    interval_sec: u64,
    token: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let interval = Duration::from_secs(interval_sec);
        loop {
            tokio::select! {
                _ = token.cancelled() => {
                    tracing::debug!("hiqlite-cache cleanup task: shutdown requested");
                    break;
                }
                _ = tokio::time::sleep(interval) => {}
            }
            if !client.is_leader_db() {
                continue;
            }
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            match delete_expired(&client, &table, now).await {
                Ok(0) => {}
                Ok(rows) => {
                    tracing::trace!(rows, "hiqlite-cache cleanup: deleted expired entries");
                }
                Err(err) => {
                    tracing::warn!(error = %err, "hiqlite-cache cleanup: failed to delete expired entries");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_size_is_positive_and_bounded() {
        const { assert!(CLEANUP_BATCH_SIZE > 0 && CLEANUP_BATCH_SIZE <= 10_000) };
    }
}
