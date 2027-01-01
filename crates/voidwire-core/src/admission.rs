//! Admission in iroh's `after_handshake` hook, from an in-memory copy of the
//! store's allowed keys. Design: "Connection setup" (Rules) and "Who learns
//! what" in `docs/protocol-v2.md`.

use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::PublicKey;
use iroh::endpoint::{AfterHandshakeOutcome, Connection, EndpointHooks};

use crate::control::{CLOSE_AUTH_FAILED, ERROR_AUTH_FAILED};
use crate::store::{AllowedKeys, Store, StoreError};

/// How often the watcher checks the store for commits by other handles.
const WATCH_INTERVAL: Duration = Duration::from_millis(500);

/// Why a key is let in, and the only tunnel it may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admitted {
    /// A pinned device key.
    Device {
        /// The tunnel the device is pinned to.
        tunnel: String,
    },
    /// A live enrollment key.
    Enrollment {
        /// The tunnel the key can enroll a device for.
        tunnel: String,
    },
}

/// The server's admission hook. Clones share one copy of the allowed keys.
#[derive(Clone)]
pub struct Admission {
    inner: Arc<Inner>,
}

/// Admission hook that only accepts pinned device keys, never enrollment keys.
/// Shares its copy of the allowed keys with the [`Admission`] it came from.
#[derive(Clone)]
pub struct DevicesOnlyAdmission {
    inner: Arc<Inner>,
}

struct Inner {
    // why: every reload reads through this one handle under its lock, so an
    // older read can't overwrite a newer one.
    store: Mutex<Store>,
    keys: RwLock<AllowedKeys>,
}

impl Admission {
    /// Opens its own handle on the store at `path`, loads the allowed keys
    /// and spawns a watcher that reloads them when another handle commits.
    /// The watcher stops once every clone is dropped. Call inside a tokio
    /// runtime.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let store = Store::open(path)?;
        // why: version first, so a commit in between costs one extra reload
        // instead of going unseen.
        let version = store.data_version()?;
        let keys = store.allowed_keys()?;
        let inner = Arc::new(Inner {
            store: Mutex::new(store),
            keys: RwLock::new(keys),
        });
        tokio::spawn(watch(Arc::downgrade(&inner), version));
        Ok(Self { inner })
    }

    /// Reloads the allowed keys now. The server calls it after its own writes.
    pub fn refresh(&self) -> Result<(), StoreError> {
        let store = self.inner.store.lock().unwrap();
        let keys = store.allowed_keys()?;
        *self.inner.keys.write().unwrap() = keys;
        Ok(())
    }

    /// Returns an admission hook that shares this instance's allowed keys but
    /// only admits pinned devices, never enrollment keys.
    pub fn devices_only(&self) -> DevicesOnlyAdmission {
        DevicesOnlyAdmission {
            inner: self.inner.clone(),
        }
    }

    /// What `key` may do right now, or `None` if it isn't allowed in.
    pub fn admitted(&self, key: &PublicKey) -> Option<Admitted> {
        let keys = self.inner.keys.read().unwrap();
        if let Some(tunnel) = keys.devices.get(key) {
            return Some(Admitted::Device {
                tunnel: tunnel.clone(),
            });
        }
        // why: the copy reloads only when the store changes, not when a key
        // expires, so expiry is checked here.
        let enrollment = keys.enrollments.get(key).filter(|e| e.expires_at > now())?;
        Some(Admitted::Enrollment {
            tunnel: enrollment.tunnel.clone(),
        })
    }
}

impl Inner {
    /// Reloads the keys if another handle committed since data version `seen`.
    fn reload_if_changed(&self, seen: &mut i64) -> Result<(), StoreError> {
        let store = self.store.lock().unwrap();
        let version = store.data_version()?;
        if version != *seen {
            let keys = store.allowed_keys()?;
            *self.keys.write().unwrap() = keys;
            *seen = version;
        }
        Ok(())
    }
}

// why: the store calls are short WAL reads, which don't wait on writers, so
// they run on the task itself rather than on a blocking thread.
async fn watch(inner: Weak<Inner>, mut seen: i64) {
    loop {
        tokio::time::sleep(WATCH_INTERVAL).await;
        let Some(admission) = inner.upgrade() else {
            return;
        };
        if let Err(e) = admission.reload_if_changed(&mut seen) {
            tracing::warn!("admission: reloading allowed keys failed: {e}");
        }
    }
}

/// Unix seconds, as the store counts `expires_at`.
fn now() -> i64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
    since_epoch.map_or(0, |d| d.as_secs() as i64)
}

impl fmt::Debug for Admission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admission").finish_non_exhaustive()
    }
}

impl fmt::Debug for DevicesOnlyAdmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevicesOnlyAdmission")
            .finish_non_exhaustive()
    }
}

impl EndpointHooks for Admission {
    // why: decided from memory without awaiting; a slower rejection lets a
    // stranger learn the server's addresses ("Who learns what").
    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        match self.admitted(&conn.remote_id()) {
            Some(_) => AfterHandshakeOutcome::Accept,
            None => AfterHandshakeOutcome::Reject {
                error_code: CLOSE_AUTH_FAILED,
                reason: ERROR_AUTH_FAILED.into(),
            },
        }
    }
}

impl EndpointHooks for DevicesOnlyAdmission {
    // why: decided from memory without awaiting, like Admission; rotated-out
    // listeners only redirect already-pinned devices and never accept new
    // enrollments.
    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        if self
            .inner
            .keys
            .read()
            .unwrap()
            .devices
            .contains_key(&conn.remote_id())
        {
            AfterHandshakeOutcome::Accept
        } else {
            AfterHandshakeOutcome::Reject {
                error_code: CLOSE_AUTH_FAILED,
                reason: ERROR_AUTH_FAILED.into(),
            }
        }
    }
}
