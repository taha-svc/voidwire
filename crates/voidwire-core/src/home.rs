use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use iroh::{EndpointId, SecretKey};

/// Errors from the server home.
#[derive(Debug, thiserror::Error)]
pub enum HomeError {
    /// `server.lock` is held by another process.
    #[error("another voidwire serve is running for {}", .0.display())]
    ServerRunning(PathBuf),
    /// `server.key` exists but is not 32 bytes.
    #[error("{} is not a 32-byte server key", .0.display())]
    BadKey(PathBuf),
    /// `server.key` does not exist when rotation is requested.
    #[error("no server key at {}", .0.display())]
    NoKey(PathBuf),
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

/// `<home>/key.lock` held exclusively while rotating or removing server keys.
#[derive(Debug)]
pub struct ExclusiveKeyLock {
    _file: File,
}

/// `<home>/key.lock` held shared while reading server keys across rotation boundaries.
#[derive(Debug)]
pub struct SharedKeyLock {
    _file: File,
}

fn open_key_lock(home: &Path) -> Result<File, HomeError> {
    create_home(home)?;
    // why: open read+write so lock_shared works on platforms that require read
    // access for shared locks and write access for exclusive locks.
    Ok(OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(home.join("key.lock"))?)
}

/// Takes an exclusive lock on `<home>/key.lock`, waiting until existing locks are released.
pub fn lock_key_exclusive(home: &Path) -> Result<ExclusiveKeyLock, HomeError> {
    let file = open_key_lock(home)?;
    file.lock()?;
    Ok(ExclusiveKeyLock { _file: file })
}

/// Takes a shared lock on `<home>/key.lock`, waiting until any exclusive lock is released.
pub fn lock_key_shared(home: &Path) -> Result<SharedKeyLock, HomeError> {
    let file = open_key_lock(home)?;
    file.lock_shared()?;
    Ok(SharedKeyLock { _file: file })
}

fn load_key(path: &Path) -> Result<Option<SecretKey>, HomeError> {
    match fs::read(path) {
        Ok(bytes) => SecretKey::try_from(&bytes[..])
            .map(Some)
            .map_err(|_| HomeError::BadKey(path.to_path_buf())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Reads `<home>/server.key` without creating it.
pub fn load_server_key(home: &Path) -> Result<Option<SecretKey>, HomeError> {
    load_key(&home.join("server.key"))
}

/// Reads `<home>/server.key.old` without creating it.
pub fn load_old_server_key(home: &Path) -> Result<Option<SecretKey>, HomeError> {
    load_key(&home.join("server.key.old"))
}

fn write_key_atomic(home: &Path, filename: &str, key: &SecretKey) -> Result<(), HomeError> {
    // why: a random suffix prevents collisions across concurrent or
    // crash-restarted writers, and create_new refuses to follow planted symlinks.
    let tmp = home.join(format!(
        ".{filename}.{}.{:016x}",
        key.public(),
        rand::random::<u64>()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let res = (|| -> io::Result<()> {
        file.write_all(&key.to_bytes())?;
        // why: flush key bytes before the rename exposes the file.
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, home.join(filename))
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    // why: best-effort directory fsync so the rename survives a power cut;
    // ignore errors on filesystems where dir fsync is unsupported.
    let _ = File::open(home).and_then(|d| d.sync_all());
    Ok(())
}

/// Rotates `<home>/server.key` to a fresh key under an exclusive key lock,
/// returning `(old_key, new_key)`.
///
/// When `keep_old` is true, the previous key is atomically written to
/// `<home>/server.key.old` before replacing `<home>/server.key`. When false,
/// any existing `<home>/server.key.old` is removed after the swap.
pub fn rotate_server_key(
    home: &Path,
    keep_old: bool,
    _lock: &ExclusiveKeyLock,
) -> Result<(SecretKey, SecretKey), HomeError> {
    let path = home.join("server.key");
    let old_key = load_server_key(home)?.ok_or(HomeError::NoKey(path))?;
    let new_key = SecretKey::generate();
    if keep_old {
        // why: persist server.key.old before replacing server.key so a crash
        // mid-rotation never leaves the old key unrecoverable.
        write_key_atomic(home, "server.key.old", &old_key)?;
    }
    write_key_atomic(home, "server.key", &new_key)?;
    if !keep_old {
        match fs::remove_file(home.join("server.key.old")) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok((old_key, new_key))
}

/// Removes `<home>/server.key.old` only if its public key matches `expected`.
///
/// Returns `true` if a matching old key was present and removed (or already
/// gone when removal ran), or `false` if no old key existed or it did not match.
pub fn remove_old_server_key_if_matches(
    home: &Path,
    expected: &EndpointId,
    _lock: &ExclusiveKeyLock,
) -> Result<bool, HomeError> {
    let Some(old) = load_old_server_key(home)? else {
        return Ok(false);
    };
    if old.public() != *expected {
        return Ok(false);
    }
    match fs::remove_file(home.join("server.key.old")) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(true)
}

/// Reads `<home>/server.key`, creating the home (0700) and the key (0600) on first use.
pub fn load_or_create_server_key(home: &Path) -> Result<SecretKey, HomeError> {
    let path = home.join("server.key");
    if let Some(key) = load_key(&path)? {
        return Ok(key);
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
