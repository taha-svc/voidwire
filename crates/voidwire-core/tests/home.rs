use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use voidwire_core::home::{
    HomeError, default_home, load_old_server_key, load_or_create_server_key, load_server_key,
    lock_key_exclusive, lock_key_shared, lock_server, remove_old_server_key_if_matches,
    rotate_server_key,
};

/// Runs this test binary's `child` test as a separate process acting `role` on `home`.
// why: the acceptance criteria are about separate processes, not threads. The
// umask is set to the common 022 so file modes come from the code, not from a
// strict umask in the test environment.
fn spawn_child(role: &str, home: &Path) -> (Child, BufReader<ChildStderr>) {
    let mut child = Command::new("sh")
        .args(["-c", r#"umask 022 && exec "$0" "$@""#])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "child", "--nocapture"])
        .env("VOIDWIRE_TEST_ROLE", role)
        .env("VOIDWIRE_HOME", home)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let stderr = BufReader::new(child.stderr.take().unwrap());
    (child, stderr)
}

/// Next line a child wrote to stderr, without the newline.
fn read_line(stderr: &mut BufReader<ChildStderr>) -> String {
    let mut line = String::new();
    stderr.read_line(&mut line).unwrap();
    line.trim_end().to_string()
}

/// The body of the processes `spawn_child` starts; a no-op in a normal test run.
#[test]
fn child() {
    let Ok(role) = std::env::var("VOIDWIRE_TEST_ROLE") else {
        return;
    };
    let home = default_home();
    match role.as_str() {
        "create-key" => {
            // why: the parent releases every child at once, so they race.
            eprintln!("ready");
            std::io::stdin().read_line(&mut String::new()).unwrap();
            let key = load_or_create_server_key(&home).unwrap();
            eprintln!("{}", key.public());
        }
        "hold-lock" => {
            let _lock = lock_server(&home).unwrap();
            eprintln!("locked");
            std::io::stdin().read_line(&mut String::new()).unwrap();
        }
        "hold-shared-key-lock" => {
            let _lock = lock_key_shared(&home).unwrap();
            eprintln!("locked");
            std::io::stdin().read_line(&mut String::new()).unwrap();
        }
        "hold-exclusive-key-lock" => {
            let _lock = lock_key_exclusive(&home).unwrap();
            eprintln!("locked");
            std::io::stdin().read_line(&mut String::new()).unwrap();
        }
        "rotate-keep" => {
            let lock = lock_key_exclusive(&home).unwrap();
            let (old, new) = rotate_server_key(&home, true, &lock).unwrap();
            eprintln!("{} {}", old.public(), new.public());
        }
        "print-home" => eprintln!("{}", home.display()),
        other => panic!("unknown role {other}"),
    }
}

#[test]
fn two_processes_creating_the_key_end_with_one_key() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let mut children: Vec<_> = (0..8).map(|_| spawn_child("create-key", &home)).collect();
    for (_, stderr) in &mut children {
        assert_eq!(read_line(stderr), "ready");
    }
    for (child, _) in &mut children {
        child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    }
    let keys: Vec<String> = children
        .iter_mut()
        .map(|(_, stderr)| read_line(stderr))
        .collect();
    for (child, _) in &mut children {
        assert!(child.wait().unwrap().success());
    }
    let on_disk = load_or_create_server_key(&home)
        .unwrap()
        .public()
        .to_string();
    for key in keys {
        assert_eq!(key, on_disk);
    }
    assert_eq!(std::fs::read(home.join("server.key")).unwrap().len(), 32);
}

#[test]
fn server_key_is_0600_in_a_0700_home() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let (mut child, _stderr) = spawn_child("create-key", &home);
    child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    assert!(child.wait().unwrap().success());
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&home.join("server.key")), 0o600);
    assert_eq!(mode(&home), 0o700);
}

#[test]
fn a_second_lock_holder_gets_a_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let (mut holder, mut stderr) = spawn_child("hold-lock", &home);
    assert_eq!(read_line(&mut stderr), "locked");
    let err = lock_server(&home).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("another voidwire serve is running for {}", home.display())
    );
    holder.stdin.take().unwrap().write_all(b"done\n").unwrap();
    assert!(holder.wait().unwrap().success());
}

#[test]
fn a_stale_lock_from_a_dead_process_is_taken_over() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let (mut holder, mut stderr) = spawn_child("hold-lock", &home);
    assert_eq!(read_line(&mut stderr), "locked");
    holder.kill().unwrap();
    holder.wait().unwrap();
    let _lock = lock_server(&home).unwrap();
    assert!(lock_server(&home).is_err());
}

#[test]
fn default_home_is_dot_voidwire_in_home_when_voidwire_home_is_empty() {
    let (mut child, mut stderr) = spawn_child("print-home", Path::new(""));
    let expected = format!("{}/.voidwire", std::env::var("HOME").unwrap());
    assert_eq!(read_line(&mut stderr), expected);
    assert!(child.wait().unwrap().success());
}

fn spawn_line_reader(mut stderr: BufReader<ChildStderr>) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_line(&mut stderr));
    });
    rx
}

struct ChildGuard(Child);

impl ChildGuard {
    fn release(&mut self) {
        self.0.stdin.take().unwrap().write_all(b"done\n").unwrap();
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn rotate_server_key_errors_when_no_key_exists() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let lock = lock_key_exclusive(&home).unwrap();

    for keep_old in [true, false] {
        let err = rotate_server_key(&home, keep_old, &lock).unwrap_err();
        assert!(
            matches!(err, HomeError::NoKey(ref path) if path == &home.join("server.key")),
            "unexpected error: {err:?}"
        );
        assert!(!home.join("server.key").exists());
        assert!(!home.join("server.key.old").exists());
    }
    assert!(load_server_key(&home).unwrap().is_none());
    assert!(load_old_server_key(&home).unwrap().is_none());
}

#[test]
fn rotate_server_key_keep_old_swaps_keys_with_0600_modes() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let (mut creator, _stderr) = spawn_child("create-key", &home);
    creator.stdin.take().unwrap().write_all(b"go\n").unwrap();
    assert!(creator.wait().unwrap().success());
    let initial = load_server_key(&home).unwrap().unwrap();

    let (mut rotator, mut stderr) = spawn_child("rotate-keep", &home);
    let line = read_line(&mut stderr);
    assert!(rotator.wait().unwrap().success());

    let mut parts = line.split_whitespace();
    let old_pub = parts.next().unwrap();
    let new_pub = parts.next().unwrap();
    assert!(parts.next().is_none());

    assert_eq!(old_pub, initial.public().to_string());
    assert_ne!(new_pub, old_pub);
    assert_eq!(
        load_server_key(&home)
            .unwrap()
            .unwrap()
            .public()
            .to_string(),
        new_pub
    );
    assert_eq!(
        load_old_server_key(&home)
            .unwrap()
            .unwrap()
            .public()
            .to_string(),
        old_pub
    );

    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&home.join("server.key")), 0o600);
    assert_eq!(mode(&home.join("server.key.old")), 0o600);
    assert_eq!(mode(&home.join("key.lock")), 0o600);

    for entry in std::fs::read_dir(&home).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".server.key"),
            "unexpected leftover temp file: {name}"
        );
    }
}

#[test]
fn rotate_server_key_without_keep_old_removes_existing_old_key() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let first = load_or_create_server_key(&home).unwrap();
    let lock = lock_key_exclusive(&home).unwrap();

    let (old1, second) = rotate_server_key(&home, true, &lock).unwrap();
    assert_eq!(old1.public(), first.public());
    assert!(home.join("server.key.old").exists());

    let (old2, third) = rotate_server_key(&home, false, &lock).unwrap();
    assert_eq!(old2.public(), second.public());
    assert_eq!(
        load_server_key(&home).unwrap().unwrap().public(),
        third.public()
    );
    assert!(!home.join("server.key.old").exists());
    assert!(load_old_server_key(&home).unwrap().is_none());

    // Rotating again with keep_old = false succeeds when server.key.old is already absent.
    let (old3, fourth) = rotate_server_key(&home, false, &lock).unwrap();
    assert_eq!(old3.public(), third.public());
    assert_eq!(
        load_server_key(&home).unwrap().unwrap().public(),
        fourth.public()
    );
    assert!(!home.join("server.key.old").exists());
}

#[test]
fn remove_old_server_key_if_matches_respects_expected_key() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let first = load_or_create_server_key(&home).unwrap();
    let lock = lock_key_exclusive(&home).unwrap();

    assert!(!remove_old_server_key_if_matches(&home, &first.public(), &lock).unwrap());

    let (_, second) = rotate_server_key(&home, true, &lock).unwrap();
    let (_, _third) = rotate_server_key(&home, true, &lock).unwrap();
    // server.key.old now holds `second`, not `first`.
    assert!(!remove_old_server_key_if_matches(&home, &first.public(), &lock).unwrap());
    assert_eq!(
        load_old_server_key(&home).unwrap().unwrap().public(),
        second.public()
    );

    assert!(remove_old_server_key_if_matches(&home, &second.public(), &lock).unwrap());
    assert!(!home.join("server.key.old").exists());
    assert!(!remove_old_server_key_if_matches(&home, &second.public(), &lock).unwrap());
}

#[test]
fn key_lock_shared_coexists_and_exclusive_waits() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let wait_timeout = Duration::from_secs(5);
    let block_timeout = Duration::from_millis(200);

    let (shared1, shared1_err) = spawn_child("hold-shared-key-lock", &home);
    let mut shared1 = ChildGuard(shared1);
    let shared1_rx = spawn_line_reader(shared1_err);
    assert_eq!(shared1_rx.recv_timeout(wait_timeout).unwrap(), "locked");

    let (shared2, shared2_err) = spawn_child("hold-shared-key-lock", &home);
    let mut shared2 = ChildGuard(shared2);
    let shared2_rx = spawn_line_reader(shared2_err);
    assert_eq!(shared2_rx.recv_timeout(wait_timeout).unwrap(), "locked");

    let (exclusive, exclusive_err) = spawn_child("hold-exclusive-key-lock", &home);
    let mut exclusive = ChildGuard(exclusive);
    let exclusive_rx = spawn_line_reader(exclusive_err);
    assert_eq!(
        exclusive_rx.recv_timeout(block_timeout),
        Err(RecvTimeoutError::Timeout)
    );

    // Releasing only one shared lock must keep the exclusive waiter blocked.
    shared1.release();
    assert_eq!(
        exclusive_rx.recv_timeout(block_timeout),
        Err(RecvTimeoutError::Timeout)
    );

    shared2.release();
    assert_eq!(exclusive_rx.recv_timeout(wait_timeout).unwrap(), "locked");
    exclusive.release();
}
