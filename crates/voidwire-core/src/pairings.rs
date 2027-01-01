//! Client pairings: one per server and tunnel, each with its own key, in
//! `<client home>/pairings.json`. Design: "Identities and keys".

use std::collections::HashSet;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use iroh::{EndpointId, SecretKey};
use serde::{Deserialize, Serialize};

use crate::link::RelayEntry;

/// A client key pinned on one server for one tunnel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pairing {
    /// The server's endpoint id.
    pub server: EndpointId,
    /// Relays from the link.
    #[serde(with = "relays_json")]
    pub relays: Vec<RelayEntry>,
    /// Tunnel name on the server.
    pub tunnel: String,
    /// Label from the link, if any.
    pub label: Option<String>,
    /// The pairing key; its public half is the pinned device key.
    // why: iroh's own serde, a JSON array of the 32 secret bytes, so no
    // encoding code here.
    pub secret_key: SecretKey,
    /// Unix seconds when the pairing was enrolled.
    pub created_at: i64,
}

/// Why the pairings file couldn't be read or written.
#[derive(Debug, thiserror::Error)]
pub enum PairingsError {
    /// The file isn't a list of pairings.
    #[error("{} is not a valid pairings file: {}", .0.display(), .1)]
    Corrupt(PathBuf, serde_json::Error),
    /// A filesystem error.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// `$VOIDWIRE_CLIENT_HOME`, else `$HOME/.voidwire-client`.
pub fn default_client_home() -> PathBuf {
    // why: as `home::default_home`, an empty variable counts as unset.
    match std::env::var_os("VOIDWIRE_CLIENT_HOME").filter(|home| !home.is_empty()) {
        Some(home) => home.into(),
        None => {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".voidwire-client")
        }
    }
}

/// Every pairing in `home`; none if it has no pairings file yet.
pub fn list(home: &Path) -> Result<Vec<Pairing>, PairingsError> {
    read(&home.join("pairings.json"))
}

/// The pairing for `tunnel` on `server` in `home`, if there is one.
pub fn find(
    home: &Path,
    server: &EndpointId,
    tunnel: &str,
) -> Result<Option<Pairing>, PairingsError> {
    Ok(list(home)?
        .into_iter()
        .find(|p| p.server == *server && p.tunnel == tunnel))
}

/// Saves `pairing` in `home` (created 0700), replacing any for the same
/// server and tunnel. The file is 0600.
pub fn save(home: &Path, pairing: &Pairing) -> Result<(), PairingsError> {
    update_file(home, |pairings| {
        pairings.retain(|p| !(p.server == pairing.server && p.tunnel == pairing.tunnel));
        pairings.push(pairing.clone());
    })
}

/// Replaces the pairing for `updated.tunnel` on `old_server` (or
/// `updated.server`) with `updated`, and moves every other pairing from
/// `old_server` to `updated.server` and `updated.relays` unless
/// `updated.server` already has a pairing for that tunnel.
pub fn migrate(
    home: &Path,
    old_server: &EndpointId,
    updated: &Pairing,
) -> Result<(), PairingsError> {
    update_file(home, |pairings| {
        pairings.retain(|p| {
            !((p.server == *old_server || p.server == updated.server) && p.tunnel == updated.tunnel)
        });
        let mut existing_on_new: HashSet<String> = pairings
            .iter()
            .filter(|p| p.server == updated.server)
            .map(|p| p.tunnel.clone())
            .collect();
        existing_on_new.insert(updated.tunnel.clone());
        for p in pairings.iter_mut() {
            if p.server == *old_server && !existing_on_new.contains(&p.tunnel) {
                p.server = updated.server;
                p.relays = updated.relays.clone();
            }
        }
        pairings.push(updated.clone());
    })
}

/// Locks `pairings.lock`, reads `pairings.json`, runs `edit`, and atomically
/// replaces `pairings.json` with a symlink-safe 0600 temp file.
fn update_file<T>(
    home: &Path,
    edit: impl FnOnce(&mut Vec<Pairing>) -> T,
) -> Result<T, PairingsError> {
    DirBuilder::new().recursive(true).mode(0o700).create(home)?;
    // why: two `connect` processes enrolling at once must not lose each
    // other's pairing. The lock is a separate file because the rename below
    // replaces pairings.json.
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(home.join("pairings.lock"))?;
    lock.lock()?;
    let path = home.join("pairings.json");
    let mut pairings = read(&path)?;
    let out = edit(&mut pairings);
    // why: written aside and renamed, so a reader never sees half a file.
    let tmp = home.join("pairings.json.tmp");
    // why: create_new won't follow a symlink planted at the temp path. A stale
    // temp file from a crash, or such a symlink, is removed first; removing a
    // symlink leaves its target alone.
    if let Err(e) = fs::remove_file(&tmp)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e.into());
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&serde_json::to_vec(&pairings).map_err(io::Error::from)?)?;
    // why: a pairing lost to a power cut leaves its device pinned but unusable.
    file.sync_all()?;
    fs::rename(&tmp, &path)?;
    Ok(out)
}

/// The pairings in `path`; none if it doesn't exist yet.
fn read(path: &Path) -> Result<Vec<Pairing>, PairingsError> {
    match fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|e| PairingsError::Corrupt(path.into(), e))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// `relays` as `[{"url": ..., "quic": ...}]`. why: `RelayEntry` has no serde.
mod relays_json {
    use iroh::RelayUrl;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::link::RelayEntry;

    #[derive(Serialize, Deserialize)]
    struct Relay {
        url: RelayUrl,
        quic: u16,
    }

    pub fn serialize<S: Serializer>(relays: &[RelayEntry], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(relays.iter().map(|r| Relay {
            url: r.url.clone(),
            quic: r.quic_port,
        }))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<RelayEntry>, D::Error> {
        let relays = Vec::<Relay>::deserialize(d)?;
        let entry = |r: Relay| RelayEntry {
            url: r.url,
            quic_port: r.quic,
        };
        Ok(relays.into_iter().map(entry).collect())
    }
}
