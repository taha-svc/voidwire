//! CLI tests for `migrate`, which imports a 0.1 home's tunnels.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use assert_cmd::Command;
use predicates::str::contains;
use voidwire_core::server::store_path;
use voidwire_core::store::{Store, Tunnel};

/// `voidwire --home <home> migrate <args>`, with the home variable cleared.
fn migrate(home: &Path, args: &[&str]) -> assert_cmd::assert::Assert {
    Command::cargo_bin("voidwire")
        .unwrap()
        .arg("--home")
        .arg(home)
        .arg("migrate")
        .args(args)
        .env_remove("VOIDWIRE_HOME")
        .timeout(Duration::from_secs(30))
        .assert()
}

/// A copy of the 0.1.1 home that `fixtures/home-0.1.1.ts` wrote, in `dir`.
fn home_0_1_1(dir: &Path) -> PathBuf {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/home-0.1.1");
    fs::create_dir_all(dir).unwrap();
    fs::copy(fixture.join("voidwire.sqlite"), dir.join("voidwire.sqlite")).unwrap();
    dir.to_path_buf()
}

fn tunnel(name: &str, host: &str, port: u16, bandwidth: Option<u64>) -> Tunnel {
    Tunnel {
        name: name.into(),
        target_host: host.into(),
        target_port: port,
        bandwidth,
    }
}

#[test]
fn migrate_imports_a_0_1_1_homes_tunnels_and_says_devices_must_pair_again() {
    let dir = tempfile::tempdir().unwrap();
    let home = home_0_1_1(dir.path());
    let before = fs::read(home.join("voidwire.sqlite")).unwrap();

    migrate(&home, &[])
        .success()
        .stdout(contains("imported 2 of 2 tunnels"))
        .stdout(contains("0.1 had 1 paired device"))
        .stdout(contains("every device must pair again"));

    // The fixture's targets and caps, as home-0.1.1.ts registered them.
    let store = Store::open(&store_path(&home)).unwrap();
    let expected = [
        tunnel("db", "10.0.0.2", 5432, None),
        tunnel("web", "127.0.0.1", 3000, Some(2 * 1024 * 1024)),
    ];
    assert_eq!(store.tunnels().unwrap(), expected);
    assert!(store.devices("web").unwrap().is_empty());
    assert!(store.allowed_keys().unwrap().enrollments.is_empty());
    assert_eq!(fs::read(home.join("voidwire.sqlite")).unwrap(), before);
}

#[test]
fn migrate_twice_imports_nothing_the_second_time() {
    let dir = tempfile::tempdir().unwrap();
    let from = home_0_1_1(&dir.path().join("old"));
    let from = ["--from", from.to_str().unwrap()];
    // A home that doesn't exist yet; the first run creates it.
    let home = dir.path().join("home");
    migrate(&home, &from).success();

    migrate(&home, &from)
        .success()
        .stdout(contains("tunnel \"web\" is already imported"))
        .stdout(contains("imported 0 of 2 tunnels"));
    let tunnels = Store::open(&store_path(&home)).unwrap().tunnels().unwrap();
    assert_eq!(tunnels.len(), 2);
}

#[test]
fn migrate_keeps_a_differing_v2_tunnel_and_skips_tunnels_v2_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let from = home_0_1_1(&dir.path().join("old"));
    let old = rusqlite::Connection::open(from.join("voidwire.sqlite")).unwrap();
    old.execute_batch(
        "INSERT INTO tunnels VALUES ('Admin', '127.0.0.1', 8080, '2026-01-01T00:00:00Z', NULL);
         INSERT INTO tunnels VALUES ('dns', '8.8.8.8', 53, '2026-01-01T00:00:00Z', NULL);",
    )
    .unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let v2_web = tunnel("web", "127.0.0.1", 3001, None);
    Store::open(&store_path(&home))
        .unwrap()
        .add_tunnel(&v2_web)
        .unwrap();

    migrate(&home, &["--from", from.to_str().unwrap()])
        .success()
        .stdout(contains("skipped tunnel \"Admin\": invalid tunnel name"))
        .stdout(contains(
            "skipped tunnel \"dns\": target 8.8.8.8:53: target must be a loopback or private address",
        ))
        .stdout(contains(
            "kept tunnel \"web\" -> 127.0.0.1:3001, no cap, which differs from 0.1's 127.0.0.1:3000, cap 2097152 B/s",
        ))
        .stdout(contains("imported 1 of 4 tunnels"));
    let tunnels = Store::open(&store_path(&home)).unwrap().tunnels().unwrap();
    assert_eq!(tunnels, [tunnel("db", "10.0.0.2", 5432, None), v2_web]);
}

#[test]
fn migrate_without_0_1_state_fails_clearly() {
    let home = tempfile::tempdir().unwrap();
    let missing = home.path().join("voidwire.sqlite");
    migrate(home.path(), &[]).failure().stderr(contains(format!(
        "no voidwire 0.1 state at {}",
        missing.display()
    )));
    assert!(!store_path(home.path()).exists());
}
