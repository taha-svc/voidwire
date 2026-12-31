//! The server's SQLite store: tunnels, pinned devices, enrollment keys and the
//! audit log. WAL mode lets the CLI and a running server write at once.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::PublicKey;

use crate::enroll::device_id;
use rusqlite::types::Type;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};

/// Recorded in `PRAGMA user_version` so later versions can migrate.
const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE tunnels (
    name TEXT PRIMARY KEY,
    target_host TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    bandwidth INTEGER
);
CREATE TABLE enrollments (
    public_key BLOB PRIMARY KEY,
    tunnel TEXT NOT NULL REFERENCES tunnels (name) ON DELETE CASCADE,
    label TEXT,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);
CREATE TABLE devices (
    public_key BLOB PRIMARY KEY,
    tunnel TEXT NOT NULL REFERENCES tunnels (name) ON DELETE CASCADE,
    label TEXT,
    enrolled_at INTEGER NOT NULL
);
CREATE TABLE audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    event TEXT NOT NULL,
    tunnel TEXT,
    detail TEXT
);
";

/// A tunnel: its name, the target the server dials, and its cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    /// Tunnel name, validated by the caller.
    pub name: String,
    /// Target host, validated by the caller.
    pub target_host: String,
    /// Target port.
    pub target_port: u16,
    /// Cap in bytes per second per direction, or `None` for no cap.
    pub bandwidth: Option<u64>,
}

/// A device pinned to a tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Display id, see [`crate::enroll::device_id`].
    pub id: String,
    /// The device's pairing key.
    pub key: PublicKey,
    /// Label from the link, if any.
    pub label: Option<String>,
    /// Unix seconds when the key was pinned.
    pub enrolled_at: i64,
}

/// A live enrollment key: unused and not yet expired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrollment {
    /// The only tunnel the key can enroll a device for.
    pub tunnel: String,
    /// Label from the link, if any.
    pub label: Option<String>,
    /// Unix seconds after which the key no longer works.
    pub expires_at: i64,
}

/// The keys admission accepts right now, read in one go.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AllowedKeys {
    /// Pinned device keys, each with its tunnel.
    pub devices: HashMap<PublicKey, String>,
    /// Live enrollment keys.
    pub enrollments: HashMap<PublicKey, Enrollment>,
}

/// One audit log row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Unix seconds.
    pub at: i64,
    /// `enrollment_added`, `device_enrolled` or `device_revoked`.
    pub event: String,
    /// The tunnel the event concerns.
    pub tunnel: Option<String>,
    /// The enrollment's label, or the device id.
    pub detail: Option<String>,
}

/// Errors from the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite failed.
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    /// A tunnel with that name already exists.
    #[error("tunnel already exists")]
    TunnelExists,
    /// No tunnel has that name.
    #[error("no such tunnel")]
    NoSuchTunnel,
    /// The enrollment key is unknown, for another tunnel, used or expired.
    #[error("enrollment key is not live")]
    EnrollmentNotLive,
    /// No device with that id is pinned to the tunnel.
    #[error("no such device")]
    NoSuchDevice,
}

/// A handle on the store file. Each handle is its own SQLite connection.
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Opens or creates the store at `path`.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let mut conn = Connection::open(path)?;
        // why: a second process waits for the write lock instead of failing.
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // why: removing a tunnel must cascade to its pins and enrollment keys.
        // Bundled SQLite already defaults to on; this keeps it on regardless.
        conn.pragma_update(None, "foreign_keys", true)?;
        // why: IMMEDIATE takes the write lock before a transaction reads, so a
        // racing process waits on the busy timeout and then sees the result,
        // instead of failing with SQLITE_BUSY on a stale read.
        conn.set_transaction_behavior(TransactionBehavior::Immediate);
        let tx = conn.transaction()?;
        if tx.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? == 0 {
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        tx.commit()?;
        Ok(Self { conn })
    }

    /// Adds a tunnel; fails with [`StoreError::TunnelExists`] if the name is taken.
    pub fn add_tunnel(&self, tunnel: &Tunnel) -> Result<(), StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let added = tx.execute(
            "INSERT INTO tunnels (name, target_host, target_port, bandwidth) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (name) DO NOTHING",
            params![
                tunnel.name,
                tunnel.target_host,
                tunnel.target_port,
                // why: rusqlite stores u64 only with a feature we don't enable;
                // `as` round-trips every value exactly.
                tunnel.bandwidth.map(|b| b as i64)
            ],
        )?;
        if added == 0 {
            return Err(StoreError::TunnelExists);
        }
        append_audit(
            &tx,
            "tunnel_added",
            &tunnel.name,
            Some(&tunnel_detail(tunnel)),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Replaces the target and cap of the tunnel with `tunnel.name`.
    pub fn update_tunnel(&self, tunnel: &Tunnel) -> Result<(), StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE tunnels SET target_host = ?2, target_port = ?3, bandwidth = ?4 WHERE name = ?1",
            params![
                tunnel.name,
                tunnel.target_host,
                tunnel.target_port,
                tunnel.bandwidth.map(|b| b as i64)
            ],
        )?;
        if updated == 0 {
            return Err(StoreError::NoSuchTunnel);
        }
        append_audit(
            &tx,
            "tunnel_updated",
            &tunnel.name,
            Some(&tunnel_detail(tunnel)),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Removes a tunnel with its devices and enrollment keys.
    pub fn remove_tunnel(&self, name: &str) -> Result<(), StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        if tx.execute("DELETE FROM tunnels WHERE name = ?1", [name])? == 0 {
            return Err(StoreError::NoSuchTunnel);
        }
        append_audit(&tx, "tunnel_removed", name, None)?;
        tx.commit()?;
        Ok(())
    }

    /// Stores an enrollment key for `tunnel`, live until `expires_at` (unix
    /// seconds). The caller mints the code and keeps it; the store never sees it.
    pub fn add_enrollment(
        &mut self,
        tunnel: &str,
        enrollment_key: &PublicKey,
        expires_at: i64,
        label: Option<&str>,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        let added = tx.execute(
            "INSERT INTO enrollments (public_key, tunnel, label, expires_at)
             SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (SELECT 1 FROM tunnels WHERE name = ?2)",
            params![enrollment_key.as_bytes(), tunnel, label, expires_at],
        )?;
        if added == 0 {
            return Err(StoreError::NoSuchTunnel);
        }
        append_audit(&tx, "enrollment_added", tunnel, label)?;
        tx.commit()?;
        Ok(())
    }

    /// Retires a live enrollment key of `tunnel` and pins `device_key` to that
    /// tunnel with the link's label, in one transaction. Fails with
    /// [`StoreError::EnrollmentNotLive`] and changes nothing if the key isn't live.
    pub fn consume_enrollment(
        &mut self,
        tunnel: &str,
        enrollment_key: &PublicKey,
        device_key: &PublicKey,
    ) -> Result<(), StoreError> {
        let now = now();
        let tx = self.conn.transaction()?;
        let label: Option<Option<String>> = tx
            .query_row(
                "UPDATE enrollments SET used_at = ?3
                 WHERE public_key = ?1 AND tunnel = ?2 AND used_at IS NULL AND expires_at > ?3
                 RETURNING label",
                params![enrollment_key.as_bytes(), tunnel, now],
                |r| r.get(0),
            )
            .optional()?;
        let Some(label) = label else {
            return Err(StoreError::EnrollmentNotLive);
        };
        tx.execute(
            "INSERT INTO devices (public_key, tunnel, label, enrolled_at) VALUES (?1, ?2, ?3, ?4)",
            params![device_key.as_bytes(), tunnel, label, now],
        )?;
        append_audit(&tx, "device_enrolled", tunnel, Some(&device_id(device_key)))?;
        tx.commit()?;
        Ok(())
    }

    /// Unpins the device with display id `device_id` from `tunnel`.
    pub fn revoke(&mut self, tunnel: &str, device_id: &str) -> Result<(), StoreError> {
        let device = self
            .devices(tunnel)?
            .into_iter()
            .find(|d| d.id == device_id);
        let device = device.ok_or(StoreError::NoSuchDevice)?;
        let tx = self.conn.transaction()?;
        let removed = tx.execute(
            "DELETE FROM devices WHERE public_key = ?1 AND tunnel = ?2",
            params![device.key.as_bytes(), tunnel],
        )?;
        if removed == 0 {
            return Err(StoreError::NoSuchDevice);
        }
        append_audit(&tx, "device_revoked", tunnel, Some(device_id))?;
        tx.commit()?;
        Ok(())
    }

    /// Lists the devices pinned to `tunnel`, oldest first.
    pub fn devices(&self, tunnel: &str) -> Result<Vec<Device>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT public_key, label, enrolled_at FROM devices WHERE tunnel = ?1
             ORDER BY enrolled_at, rowid",
        )?;
        let rows = stmt.query_map([tunnel], |r| {
            let key = public_key(r, 0)?;
            Ok(Device {
                id: device_id(&key),
                key,
                label: r.get(1)?,
                enrolled_at: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Reads every pinned device key and every live enrollment key.
    pub fn allowed_keys(&self) -> Result<AllowedKeys, StoreError> {
        let mut allowed = AllowedKeys::default();
        // why: one read transaction, so a key being consumed in between can't
        // be missing from both lists.
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)?;
        let mut stmt = tx.prepare("SELECT public_key, tunnel FROM devices")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            allowed.devices.insert(public_key(r, 0)?, r.get(1)?);
        }
        let mut stmt = tx.prepare(
            "SELECT public_key, tunnel, label, expires_at FROM enrollments
             WHERE used_at IS NULL AND expires_at > ?1",
        )?;
        let mut rows = stmt.query([now()])?;
        while let Some(r) = rows.next()? {
            let enrollment = Enrollment {
                tunnel: r.get(1)?,
                label: r.get(2)?,
                expires_at: r.get(3)?,
            };
            allowed.enrollments.insert(public_key(r, 0)?, enrollment);
        }
        Ok(allowed)
    }

    /// `PRAGMA data_version`: changes when another connection commits. This
    /// handle's own writes leave it unchanged, so a watcher needs its own handle.
    pub fn data_version(&self) -> Result<i64, StoreError> {
        Ok(self
            .conn
            .pragma_query_value(None, "data_version", |r| r.get(0))?)
    }

    /// Reads the newest `limit` audit rows, newest first.
    pub fn audit(&self, limit: u32) -> Result<Vec<AuditEntry>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT at, event, tunnel, detail FROM audit ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], |r| {
            Ok(AuditEntry {
                at: r.get(0)?,
                event: r.get(1)?,
                tunnel: r.get(2)?,
                detail: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Lists every tunnel, by name.
    pub fn tunnels(&self) -> Result<Vec<Tunnel>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT name, target_host, target_port, bandwidth FROM tunnels ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Tunnel {
                name: r.get(0)?,
                target_host: r.get(1)?,
                target_port: r.get(2)?,
                bandwidth: r.get::<_, Option<i64>>(3)?.map(|b| b as u64),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// Audit detail for a tunnel change: its target and cap.
fn tunnel_detail(tunnel: &Tunnel) -> String {
    let bandwidth = tunnel
        .bandwidth
        .map_or("none".to_string(), |b| b.to_string());
    format!(
        "target={}:{} bandwidth={bandwidth}",
        tunnel.target_host, tunnel.target_port
    )
}

fn append_audit(
    conn: &Connection,
    event: &str,
    tunnel: &str,
    detail: Option<&str>,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO audit (at, event, tunnel, detail) VALUES (?1, ?2, ?3, ?4)",
        params![now(), event, tunnel, detail],
    )?;
    Ok(())
}

fn now() -> i64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
    since_epoch.map_or(0, |d| d.as_secs() as i64)
}

fn public_key(row: &Row, index: usize) -> rusqlite::Result<PublicKey> {
    PublicKey::from_bytes(&row.get(index)?)
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(index, Type::Blob, Box::new(e)))
}
