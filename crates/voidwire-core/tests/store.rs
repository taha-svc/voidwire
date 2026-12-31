use std::time::{SystemTime, UNIX_EPOCH};

use iroh::{PublicKey, SecretKey};
use voidwire_core::store::{Device, Enrollment, Store, StoreError, Tunnel};

/// Device id of [`device_one`], from `openssl pkey` and `sha256sum`, not our code.
const DEVICE_ONE_ID: &str = "34750f98bd59fcfc946da45aaabe933b";

fn device_one() -> PublicKey {
    SecretKey::from_bytes(&[1; 32]).public()
}

fn temp_db() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("voidwire.sqlite");
    (dir, path)
}

fn tunnel(name: &str, port: u16, bandwidth: Option<u64>) -> Tunnel {
    Tunnel {
        name: name.into(),
        target_host: "127.0.0.1".into(),
        target_port: port,
        bandwidth,
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn open_records_schema_version_in_wal_mode() {
    let (_dir, path) = temp_db();
    Store::open(&path).unwrap();
    Store::open(&path).unwrap(); // reopening an existing store works

    let raw = rusqlite::Connection::open(&path).unwrap();
    let version: i64 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    let mode: String = raw
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 1);
    assert_eq!(mode, "wal");
}

#[test]
fn tunnels_can_be_added_updated_and_removed() {
    let (_dir, path) = temp_db();
    let store = Store::open(&path).unwrap();
    store.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    store
        .add_tunnel(&tunnel("db", 5432, Some(1_000_000)))
        .unwrap();
    assert!(matches!(
        store.add_tunnel(&tunnel("web", 8080, None)),
        Err(StoreError::TunnelExists)
    ));

    store
        .update_tunnel(&tunnel("web", 8080, Some(2_097_152)))
        .unwrap();
    store.remove_tunnel("db").unwrap();
    assert_eq!(
        store.tunnels().unwrap(),
        vec![tunnel("web", 8080, Some(2_097_152))]
    );

    assert!(matches!(
        store.update_tunnel(&tunnel("db", 1, None)),
        Err(StoreError::NoSuchTunnel)
    ));
    assert!(matches!(
        store.remove_tunnel("db"),
        Err(StoreError::NoSuchTunnel)
    ));
}

#[test]
fn added_enrollment_key_is_allowed_for_its_tunnel() {
    let (_dir, path) = temp_db();
    let mut store = Store::open(&path).unwrap();
    store.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    let enrollment_key = SecretKey::generate().public();
    let expires_at = now() + 600;
    store
        .add_enrollment("web", &enrollment_key, expires_at, Some("laptop"))
        .unwrap();

    let allowed = store.allowed_keys().unwrap();
    assert!(allowed.devices.is_empty());
    assert_eq!(
        allowed.enrollments.get(&enrollment_key),
        Some(&Enrollment {
            tunnel: "web".into(),
            label: Some("laptop".into()),
            expires_at,
        })
    );
    assert!(matches!(
        store.add_enrollment("nope", &SecretKey::generate().public(), expires_at, None),
        Err(StoreError::NoSuchTunnel)
    ));
}

#[test]
fn consuming_an_enrollment_pins_the_device_key_with_the_link_label() {
    let (_dir, path) = temp_db();
    let mut store = Store::open(&path).unwrap();
    store.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    let enrollment_key = SecretKey::generate().public();
    store
        .add_enrollment("web", &enrollment_key, now() + 600, Some("laptop"))
        .unwrap();
    let device_key = device_one();

    let before = now();
    store
        .consume_enrollment("web", &enrollment_key, &device_key)
        .unwrap();

    let allowed = store.allowed_keys().unwrap();
    assert!(allowed.enrollments.is_empty());
    assert_eq!(
        allowed.devices.get(&device_key).map(String::as_str),
        Some("web")
    );
    let devices = store.devices("web").unwrap();
    assert_eq!(devices.len(), 1);
    let Device {
        id,
        key,
        label,
        enrolled_at,
    } = &devices[0];
    assert_eq!(id, DEVICE_ONE_ID);
    assert_eq!(key, &device_key);
    assert_eq!(label.as_deref(), Some("laptop"));
    assert!((before..=now()).contains(enrolled_at));
}

#[test]
fn only_a_live_enrollment_key_of_that_tunnel_can_be_consumed() {
    let (_dir, path) = temp_db();
    let mut store = Store::open(&path).unwrap();
    store.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    store.add_tunnel(&tunnel("db", 5432, None)).unwrap();
    let live = SecretKey::generate().public();
    let expired = SecretKey::generate().public();
    store
        .add_enrollment("web", &live, now() + 600, None)
        .unwrap();
    store
        .add_enrollment("web", &expired, now() - 1, None)
        .unwrap();
    let unknown = SecretKey::generate().public();
    let not_live = |store: &mut Store, tunnel: &str, key| {
        let device = SecretKey::generate().public();
        matches!(
            store.consume_enrollment(tunnel, key, &device),
            Err(StoreError::EnrollmentNotLive)
        )
    };

    assert!(not_live(&mut store, "db", &live), "another tunnel");
    assert!(not_live(&mut store, "web", &expired), "expired");
    assert!(not_live(&mut store, "web", &unknown), "unknown");
    assert!(store.allowed_keys().unwrap().devices.is_empty());

    let device = SecretKey::generate().public();
    store.consume_enrollment("web", &live, &device).unwrap();
    assert!(not_live(&mut store, "web", &live), "used");
    assert_eq!(store.devices("web").unwrap().len(), 1);
}

#[test]
fn revoked_device_is_no_longer_allowed() {
    let (_dir, path) = temp_db();
    let mut store = Store::open(&path).unwrap();
    store.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    store.add_tunnel(&tunnel("db", 5432, None)).unwrap();
    let enrollment_key = SecretKey::generate().public();
    store
        .add_enrollment("web", &enrollment_key, now() + 600, None)
        .unwrap();
    let device_key = device_one();
    store
        .consume_enrollment("web", &enrollment_key, &device_key)
        .unwrap();
    let id = DEVICE_ONE_ID;

    assert!(matches!(
        store.revoke("db", id),
        Err(StoreError::NoSuchDevice)
    ));
    store.revoke("web", id).unwrap();
    assert!(store.devices("web").unwrap().is_empty());
    assert!(store.allowed_keys().unwrap().devices.is_empty());
    assert!(matches!(
        store.revoke("web", id),
        Err(StoreError::NoSuchDevice)
    ));
}

#[test]
fn audit_log_records_links_enrollments_and_revokes_newest_first() {
    let (_dir, path) = temp_db();
    let before = now();
    let mut store = Store::open(&path).unwrap();
    store.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    let enrollment_key = SecretKey::generate().public();
    store
        .add_enrollment("web", &enrollment_key, now() + 600, Some("laptop"))
        .unwrap();
    let device_key = device_one();
    store
        .consume_enrollment("web", &enrollment_key, &device_key)
        .unwrap();
    store.revoke("web", DEVICE_ONE_ID).unwrap();

    let entries = store.audit(10).unwrap();
    let events: Vec<_> = entries
        .iter()
        .map(|e| (e.event.as_str(), e.tunnel.as_deref(), e.detail.as_deref()))
        .collect();
    let id = Some(DEVICE_ONE_ID);
    assert_eq!(
        events,
        [
            ("device_revoked", Some("web"), id),
            ("device_enrolled", Some("web"), id),
            ("enrollment_added", Some("web"), Some("laptop")),
            (
                "tunnel_added",
                Some("web"),
                Some("target=127.0.0.1:3000 bandwidth=none")
            ),
        ]
    );
    assert!(entries.iter().all(|e| (before..=now()).contains(&e.at)));
    assert_eq!(store.audit(1).unwrap().len(), 1);
}

#[test]
fn tunnel_changes_are_audited() {
    let (_dir, path) = temp_db();
    let store = Store::open(&path).unwrap();
    store.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    store
        .update_tunnel(&tunnel("web", 4000, Some(2097152)))
        .unwrap();
    store.remove_tunnel("web").unwrap();
    let events: Vec<_> = store
        .audit(10)
        .unwrap()
        .into_iter()
        .map(|e| (e.event, e.tunnel, e.detail))
        .collect();
    let some = |s: &str| Some(s.to_string());
    assert_eq!(
        events,
        [
            ("tunnel_removed".into(), some("web"), None),
            (
                "tunnel_updated".into(),
                some("web"),
                some("target=127.0.0.1:4000 bandwidth=2097152")
            ),
            (
                "tunnel_added".into(),
                some("web"),
                some("target=127.0.0.1:3000 bandwidth=none")
            ),
        ]
    );
}

#[test]
fn data_version_changes_after_another_connection_commits() {
    let (_dir, path) = temp_db();
    let watcher = Store::open(&path).unwrap();
    let writer = Store::open(&path).unwrap();
    let before = watcher.data_version().unwrap();
    assert_eq!(watcher.data_version().unwrap(), before);

    writer.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    assert_ne!(watcher.data_version().unwrap(), before);
}

#[test]
fn two_connections_racing_to_consume_one_enrollment_exactly_one_wins() {
    let (_dir, path) = temp_db();
    let mut setup = Store::open(&path).unwrap();
    setup.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    const ROUNDS: usize = 20;
    for _ in 0..ROUNDS {
        let enrollment_key = SecretKey::generate().public();
        setup
            .add_enrollment("web", &enrollment_key, now() + 600, None)
            .unwrap();
        let start = std::sync::Barrier::new(2);
        let results: Vec<_> = std::thread::scope(|s| {
            let racers: Vec<_> = (0..2)
                .map(|_| {
                    s.spawn(|| {
                        let mut store = Store::open(&path).unwrap();
                        let device_key = SecretKey::generate().public();
                        start.wait();
                        store.consume_enrollment("web", &enrollment_key, &device_key)
                    })
                })
                .collect();
            racers.into_iter().map(|r| r.join().unwrap()).collect()
        });
        let wins = results.iter().filter(|r| r.is_ok()).count();
        let losses = results
            .iter()
            .filter(|r| matches!(r, Err(StoreError::EnrollmentNotLive)))
            .count();
        assert_eq!((wins, losses), (1, 1), "{results:?}");
    }
    assert_eq!(setup.devices("web").unwrap().len(), ROUNDS);
}

#[test]
fn consumed_enrollment_and_revoked_device_survive_writes_from_another_process() {
    let (_dir, path) = temp_db();
    let mut server = Store::open(&path).unwrap();
    server.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    let (first, second) = (
        SecretKey::generate().public(),
        SecretKey::generate().public(),
    );
    server
        .add_enrollment("web", &first, now() + 600, None)
        .unwrap();
    server
        .add_enrollment("web", &second, now() + 600, None)
        .unwrap();
    let old_device = device_one();
    server
        .consume_enrollment("web", &first, &old_device)
        .unwrap();
    // The CLI process reads the state before the server's next change.
    let mut cli = Store::open(&path).unwrap();
    assert_eq!(cli.allowed_keys().unwrap().enrollments.len(), 1);

    let new_device = SecretKey::generate().public();
    server
        .consume_enrollment("web", &second, &new_device)
        .unwrap();
    cli.revoke("web", DEVICE_ONE_ID).unwrap();
    let third = SecretKey::generate().public();
    cli.add_enrollment("web", &third, now() + 600, None)
        .unwrap();
    cli.update_tunnel(&tunnel("web", 8080, Some(1))).unwrap();
    server.add_tunnel(&tunnel("db", 5432, None)).unwrap();

    for store in [&mut server, &mut cli, &mut Store::open(&path).unwrap()] {
        let allowed = store.allowed_keys().unwrap();
        let devices: Vec<_> = allowed.devices.keys().collect();
        let enrollments: Vec<_> = allowed.enrollments.keys().collect();
        assert_eq!((devices, enrollments), (vec![&new_device], vec![&third]));
        let device = SecretKey::generate().public();
        assert!(matches!(
            store.consume_enrollment("web", &second, &device),
            Err(StoreError::EnrollmentNotLive)
        ));
    }
}

#[test]
fn removing_a_tunnel_drops_its_devices_and_enrollment_keys() {
    let (_dir, path) = temp_db();
    let mut store = Store::open(&path).unwrap();
    store.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    let (first, second) = (
        SecretKey::generate().public(),
        SecretKey::generate().public(),
    );
    store
        .add_enrollment("web", &first, now() + 600, None)
        .unwrap();
    store
        .add_enrollment("web", &second, now() + 600, None)
        .unwrap();
    let device = SecretKey::generate().public();
    store.consume_enrollment("web", &first, &device).unwrap();

    store.remove_tunnel("web").unwrap();
    store.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    assert_eq!(store.allowed_keys().unwrap(), Default::default());
    assert!(store.devices("web").unwrap().is_empty());
}

#[test]
fn store_file_holds_the_enrollment_public_key_but_never_the_code() {
    let (dir, path) = temp_db();
    let mut store = Store::open(&path).unwrap();
    store.add_tunnel(&tunnel("web", 3000, None)).unwrap();
    // Stand-in for T3's derivation: the caller turns the code into a key.
    let code: [u8; 32] = rand::random();
    let enrollment_key = SecretKey::from_bytes(&code).public();
    store
        .add_enrollment("web", &enrollment_key, now() + 600, None)
        .unwrap();

    let mut bytes = Vec::new();
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        bytes.extend(std::fs::read(entry.unwrap().path()).unwrap());
    }
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    assert!(contains(enrollment_key.as_bytes()));
    assert!(!contains(&code));
}
