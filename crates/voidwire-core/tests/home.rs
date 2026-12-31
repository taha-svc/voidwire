use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, ChildStderr, Command, Stdio};

use voidwire_core::home::{default_home, load_or_create_server_key, lock_server};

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
