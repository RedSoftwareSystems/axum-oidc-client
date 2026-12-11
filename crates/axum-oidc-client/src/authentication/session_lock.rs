//! Per-session locks that serialise refresh, logout, and re-login.

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex, Weak},
};

/// Per-session locks, so concurrent requests for the same session perform a
/// single token refresh.
///
/// Entries are `Weak` so a lock lives only while some request holds or waits
/// for it; dead entries are pruned whenever a new lock is created. The map is
/// process-wide: session ids are random UUIDs, so sharing it between
/// several `AuthenticationLayer`s is harmless.
static REFRESH_LOCKS: LazyLock<Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(Default::default);

/// Return the lock for `session_id`, creating it if needed.
///
/// The lock serialises refresh, logout, and re-login for one session: a
/// logout or re-login that invalidates the session waits for an in-flight
/// refresh, and a refresh that was waiting reloads the session and sees it is
/// gone instead of writing it back.
pub(crate) fn session_lock(session_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    // The map only holds `Weak`s, so a poisoned lock is still consistent.
    let mut locks = REFRESH_LOCKS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(lock) = locks.get(session_id).and_then(Weak::upgrade) {
        return lock;
    }
    locks.retain(|_, lock| lock.strong_count() > 0);
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(session_id.to_string(), Arc::downgrade(&lock));
    lock
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_lock_is_shared_while_alive_and_pruned_after() {
        let id = uuid::Uuid::new_v4().to_string();
        let first = session_lock(&id);
        let second = session_lock(&id);
        assert!(Arc::ptr_eq(&first, &second));

        drop((first, second));
        // Creating any new lock prunes dead entries.
        let _other = session_lock(&uuid::Uuid::new_v4().to_string());
        assert!(!REFRESH_LOCKS.lock().unwrap().contains_key(&id));
    }
}
