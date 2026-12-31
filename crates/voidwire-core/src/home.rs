use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use iroh::SecretKey;

/// Errors from the server home.
#[derive(Debug, thiserror::Error)]
pub enum HomeError {
    /// `server.lock` is held by another process.
    #[error("another voidwire serve is running for {}", .0.display())]
    ServerRunning(PathBuf),
    /// `server.key` exists but is not 32 bytes.
    #[error("{} is not a 32-byte server key", .0.display())]
    BadKey(PathBuf),
    /// A filesystem error.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// `$VOIDWIRE_HOME`, else `$HOME/.voidwire`.
pub fn default_home() -> PathBuf {
    // why: as in 0.1, an empty variable counts as unset, and with no HOME the
    // home is `.voidwire` in the working directory.
    match std::env::var_os("VOIDWIRE_HOME").filter(|home| !home.is_empty()) {
        Some(home) => home.into(),
        None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".voidwire"),
    }
}

/// Creates `home` with mode 0700 if it is missing.
fn create_home(home: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(home)
}

/// `<home>/server.lock`, held while `serve` runs; released on drop or when the process dies.
#[derive(Debug)]
pub struct ServerLock {
    _file: File,
}

/// Takes `<home>/server.lock`, or fails with [`HomeError::ServerRunning`].
pub fn lock_server(home: &Path) -> Result<ServerLock, HomeError> {
    create_home(home)?;
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(home.join("server.lock"))?;
    // why: the OS drops a file lock when its holder dies, so a stale lock from
    // a crashed serve never blocks the next one.
    match file.try_lock() {
        Ok(()) => Ok(ServerLock { _file: file }),
        Err(TryLockError::WouldBlock) => Err(HomeError::ServerRunning(home.to_path_buf())),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Reads `<home>/server.key`, creating the home (0700) and the key (0600) on first use.
pub fn load_or_create_server_key(home: &Path) -> Result<SecretKey, HomeError> {
    let path = home.join("server.key");
    match fs::read(&path) {
        Ok(bytes) => return SecretKey::try_from(&bytes[..]).map_err(|_| HomeError::BadKey(path)),
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        Err(_) => {}
    }
    create_home(home)?;
    // why: the key goes to a private temp file that is then hard-linked into
    // place. The link fails if another process got there first, so there is
    // only ever one key and no reader sees a half-written file. This needs no
    // lock, so `link` can create the key while `serve` holds `server.lock`.
    // The temp file is named by the new public key, so racers never share one.
    let fresh = SecretKey::generate();
    let tmp = home.join(format!(".server.key.{}", fresh.public()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&fresh.to_bytes())?;
    // why: a key lost to a power cut would orphan every pairing.
    file.sync_all()?;
    let linked = fs::hard_link(&tmp, &path);
    fs::remove_file(&tmp)?;
    match linked {
        Ok(()) => Ok(fresh),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => load_or_create_server_key(home),
        Err(e) => Err(e.into()),
    }
}
