//! Tests for `voidwire_core::pairings` and `voidwire_core::client`: the
//! pairing store, and enrollment against a T10 server on an in-process relay.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::{
    Endpoint, EndpointId, RelayMap, SecretKey, test_utils::run_relay_server, tls::CaTlsConfig,
};
use voidwire_core::client::{
    ClientError, ClientOptions, PairingConnection, connect, connect_in, enroll,
};
use voidwire_core::control::{CLOSE_MOVED, ControlMessage, read_frame, write_frame};
use voidwire_core::endpoint::{self, ALPN, BindMode, EndpointOptions};
use voidwire_core::enroll::device_id;
use voidwire_core::home::{load_or_create_server_key, lock_key_exclusive, rotate_server_key};
use voidwire_core::link::{Link, RelayEntry};
use voidwire_core::pairings::{Pairing, default_client_home, find, list, migrate, save};
use voidwire_core::server::{Server, ServerOptions, mint_link, store_path};
use voidwire_core::store::{Store, Tunnel};

/// A pairing for `tunnel` on `server` with a fresh key.
fn pairing(server: EndpointId, tunnel: &str) -> Pairing {
    Pairing {
        server,
        relays: vec![RelayEntry {
            url: "https://relay.example.com".parse().unwrap(),
            quic_port: 9000,
        }],
        tunnel: tunnel.into(),
        label: Some("laptop".into()),
        secret_key: SecretKey::generate(),
        created_at: 1_700_000_000,
    }
}

#[test]
fn concurrent_saves_keep_every_pairing() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("client");
    let server = SecretKey::generate().public();
    let tunnels: Vec<String> = (0..8).map(|i| format!("t{i}")).collect();
    let saved: Vec<_> = tunnels
        .iter()
        .map(|tunnel| {
            let (home, pairing) = (home.clone(), pairing(server, tunnel));
            std::thread::spawn(move || save(&home, &pairing).map(|()| pairing))
        })
        .collect();
    for thread in saved {
        let saved = thread.join().unwrap().unwrap();
        let found = find(&home, &server, &saved.tunnel).unwrap().unwrap();
        assert_eq!(found.secret_key.public(), saved.secret_key.public());
        assert_eq!(found.relays, saved.relays);
        assert_eq!(found.label.as_deref(), Some("laptop"));
        assert_eq!(found.created_at, 1_700_000_000);
    }
    assert!(find(&home, &server, "other").unwrap().is_none());
    let other_server = SecretKey::generate().public();
    assert!(find(&home, &other_server, "t0").unwrap().is_none());
}

#[test]
fn saving_a_pairing_for_the_same_server_and_tunnel_replaces_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = SecretKey::generate().public();
    let (first, second) = (pairing(server, "web"), pairing(server, "web"));

    save(dir.path(), &first).unwrap();
    save(dir.path(), &second).unwrap();

    let found = find(dir.path(), &server, "web").unwrap().unwrap();
    assert_eq!(found.secret_key.public(), second.secret_key.public());
}

/// Prints `default_client_home()` when run by the test below; a no-op otherwise.
#[test]
fn print_client_home() {
    if std::env::var_os("VOIDWIRE_TEST_PRINT_HOME").is_some() {
        eprintln!("{}", default_client_home().display());
    }
}

#[test]
fn client_home_is_voidwire_client_home_else_dot_voidwire_client_in_home() {
    // why: a child process, since the variables are process-wide.
    let home_for = |client_home: &str| {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "print_client_home", "--nocapture"])
            .env("VOIDWIRE_TEST_PRINT_HOME", "1")
            .env("VOIDWIRE_CLIENT_HOME", client_home)
            .env("HOME", "/home/someone")
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stderr).unwrap().trim_end().to_owned()
    };
    assert_eq!(home_for("/tmp/pairs"), "/tmp/pairs");
    assert_eq!(home_for(""), "/home/someone/.voidwire-client");
}

#[test]
fn pairings_file_is_0600_in_a_0700_home() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("client");

    save(&home, &pairing(SecretKey::generate().public(), "web")).unwrap();

    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&home.join("pairings.json")), 0o600);
    assert_eq!(mode(&home), 0o700);
}

#[test]
fn saving_doesnt_follow_a_symlink_planted_at_the_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("client");
    std::fs::create_dir(&home).unwrap();
    let victim = dir.path().join("victim");
    std::fs::write(&victim, "keep").unwrap();
    std::os::unix::fs::symlink(&victim, home.join("pairings.json.tmp")).unwrap();
    let server = SecretKey::generate().public();
    let saved = pairing(server, "web");

    save(&home, &saved).unwrap();

    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
    let file = std::fs::symlink_metadata(home.join("pairings.json")).unwrap();
    assert!(file.is_file(), "{file:?}");
    let found = find(&home, &server, "web").unwrap().unwrap();
    assert_eq!(found.secret_key.public(), saved.secret_key.public());
}

/// Fails the test instead of hanging when `fut` takes over 5 s.
async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: no result within 5 s"))
}

/// A relay, and a server on a fresh home with tunnel `web` capped at
/// 2 MiB/s, and one link for `web` labelled `laptop`.
struct Harness {
    server: Server,
    link: Link,
    home: tempfile::TempDir,
    _relay: iroh_relay::server::Server,
}

impl Harness {
    async fn start() -> Self {
        let (relays, relay_url, relay) = run_relay_server().await.unwrap();
        let home = tempfile::tempdir().unwrap();
        let server_id = load_or_create_server_key(home.path()).unwrap().public();
        let mut store = Store::open(&store_path(home.path())).unwrap();
        let web = Tunnel {
            name: "web".into(),
            target_host: "127.0.0.1".into(),
            target_port: 3000,
            bandwidth: Some(2_097_152),
        };
        store.add_tunnel(&web).unwrap();
        // why: the link carries the test relay's own QUIC port, as a real
        // link does. Minted before the server starts, so its admission loads
        // the key at once.
        let relay_entry = RelayEntry {
            url: relay_url,
            quic_port: relay.quic_addr().unwrap().port(),
        };
        let link = mint_link(
            &mut store,
            server_id,
            vec![relay_entry],
            "web",
            Duration::from_secs(600),
            Some("laptop".into()),
        )
        .unwrap();
        let options = ServerOptions {
            bind: BindMode::All,
            ca_tls_config: ca(),
            ..ServerOptions::new(home.path().into(), relays)
        };
        let server = Server::spawn(options).await.unwrap();
        within("server online", server.endpoint().online()).await;
        Self {
            server,
            link,
            home,
            _relay: relay,
        }
    }

    fn store(&self) -> Store {
        Store::open(&store_path(self.home.path())).unwrap()
    }

    /// Rotates the server key with a grace window and waits until both the new
    /// endpoint and the grace endpoint are online.
    async fn hot_rotate(&self, grace_secs: i64) -> (EndpointId, EndpointId) {
        let (old_id, new_id) = {
            let lock = lock_key_exclusive(self.home.path()).unwrap();
            let (old_key, new_key) = rotate_server_key(self.home.path(), true, &lock).unwrap();
            let (old_id, new_id) = (old_key.public(), new_key.public());
            self.store()
                .record_key_rotation(&old_id, &new_id, Some(now() + grace_secs), false)
                .unwrap();
            (old_id, new_id)
        };
        let grace = within("server rotated", async {
            loop {
                if self.server.endpoint().id() == new_id
                    && let Some(grace) = self.server.grace_endpoint()
                {
                    return grace;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        within("new server online", self.server.endpoint().online()).await;
        within("grace endpoint online", grace.online()).await;
        (old_id, new_id)
    }
}

/// Unix seconds.
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Binds a minimal endpoint that answers any control frame with `Moved`.
async fn spawn_moved_server(
    relays: RelayMap,
    secret_key: SecretKey,
    target: EndpointId,
    target_relays: Vec<RelayEntry>,
) -> Endpoint {
    let opts = EndpointOptions {
        relays,
        secret_key,
        alpns: vec![ALPN.to_vec()],
        relay_only: false,
        bind: BindMode::All,
        portmap: false,
        ca_tls_config: ca(),
    };
    let endpoint = endpoint::builder(opts).await.unwrap().bind().await.unwrap();
    within("moved server online", endpoint.online()).await;
    let accept_ep = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accept_ep.accept().await {
            let target_relays = target_relays.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                    return;
                };
                if read_frame(&mut recv).await.is_err() {
                    return;
                }
                let msg = ControlMessage::Moved {
                    server: target,
                    relays: target_relays,
                };
                let _ = write_frame(&mut send, &msg).await;
                let _ = send.finish();
                // why: let the client read `Moved` and close before closing from here.
                let _ = tokio::time::timeout(Duration::from_millis(500), conn.closed()).await;
                conn.close(CLOSE_MOVED, b"");
            });
        }
    });
    endpoint
}

/// Trusts the in-process relay's self-signed certificate.
fn ca() -> Option<CaTlsConfig> {
    Some(CaTlsConfig::insecure_skip_verify())
}

/// Client options that trust the in-process relay.
fn options() -> ClientOptions {
    ClientOptions {
        ca_tls_config: ca(),
        ..ClientOptions::default()
    }
}

/// Checks `ready` got the harness's `web` caps, then closes it.
async fn assert_ready(ready: PairingConnection) {
    // why: literals from the harness and the design: web is capped at
    // 2 MiB/s, and the server allows 1024 streams.
    assert_eq!(ready.bandwidth, Some(2_097_152));
    assert_eq!(ready.max_streams, 1024);
    assert_eq!(ready.conn.close_reason(), None);
    within("close", ready.endpoint.close()).await;
}

#[tokio::test]
async fn a_link_enrolls_once_and_the_saved_pairing_then_gets_ready() {
    let h = Harness::start().await;
    let client = tempfile::tempdir().unwrap();

    let ready = within("enroll", enroll(client.path(), &h.link, &options()))
        .await
        .unwrap();

    let key = ready.pairing.secret_key.public();
    let devices = h.store().devices("web").unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].key, key);
    assert_eq!(devices[0].label.as_deref(), Some("laptop"));
    assert_ready(ready).await;

    let saved = find(client.path(), &h.server.endpoint().id(), "web")
        .unwrap()
        .unwrap();
    assert_eq!(saved.secret_key.public(), key);
    assert_eq!(saved.relays, h.link.relays);
    assert_eq!(saved.label.as_deref(), Some("laptop"));
    assert!(saved.created_at > 1_700_000_000, "{}", saved.created_at);
    let ready = within("connect", connect(&saved, &options()))
        .await
        .unwrap();
    assert_ready(ready).await;
}

#[tokio::test]
async fn the_same_link_from_a_fresh_home_fails_with_auth_failed() {
    let h = Harness::start().await;
    let first = tempfile::tempdir().unwrap();
    let ready = within("enroll", enroll(first.path(), &h.link, &options())).await;
    within("close", ready.unwrap().endpoint.close()).await;
    let fresh = tempfile::tempdir().unwrap();

    let err = within("enroll again", enroll(fresh.path(), &h.link, &options()))
        .await
        .unwrap_err();

    assert!(matches!(err, ClientError::AuthFailed), "{err:?}");
    assert!(err.to_string().contains("auth_failed"), "{err}");
    assert!(find(fresh.path(), &h.link.server, "web").unwrap().is_none());
    assert_eq!(h.store().devices("web").unwrap().len(), 1);
}

#[tokio::test]
async fn a_link_naming_another_tunnel_fails_with_auth_failed() {
    let h = Harness::start().await;
    let client = tempfile::tempdir().unwrap();
    // The code is live, but for `web`; the server answers `error`.
    let link = Link {
        tunnel: "ssh".into(),
        ..h.link.clone()
    };

    let err = within("enroll", enroll(client.path(), &link, &options()))
        .await
        .unwrap_err();

    assert!(matches!(err, ClientError::AuthFailed), "{err:?}");
    assert!(find(client.path(), &link.server, "ssh").unwrap().is_none());
    assert!(h.store().devices("web").unwrap().is_empty());
}

#[tokio::test]
async fn an_existing_pairing_for_the_server_and_tunnel_is_reused() {
    let h = Harness::start().await;
    let client = tempfile::tempdir().unwrap();
    let first = within("enroll", enroll(client.path(), &h.link, &options()))
        .await
        .unwrap();
    let key = first.pairing.secret_key.public();
    within("close", first.endpoint.close()).await;

    // The link is used up, so only the saved pairing can get `ready`.
    let again = within("enroll again", enroll(client.path(), &h.link, &options()))
        .await
        .unwrap();

    assert_eq!(again.pairing.secret_key.public(), key);
    assert_ready(again).await;
    let devices = h.store().devices("web").unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].key, key);
}

#[tokio::test]
async fn a_revoked_device_pairs_again_from_the_same_home_with_a_new_link() {
    let h = Harness::start().await;
    let client = tempfile::tempdir().unwrap();
    let first = within("enroll", enroll(client.path(), &h.link, &options()))
        .await
        .unwrap();
    let old_key = first.pairing.secret_key.public();
    let mut store = h.store();
    let new_link = mint_link(
        &mut store,
        h.link.server,
        h.link.relays.clone(),
        "web",
        Duration::from_secs(600),
        Some("laptop".into()),
    )
    .unwrap();
    store.revoke("web", &device_id(&old_key)).unwrap();
    // why: the revoke closing this connection shows the server has loaded
    // the revoke, and the new link minted before it.
    within("revoked close", first.conn.closed()).await;
    within("close", first.endpoint.close()).await;

    let again = within("enroll again", enroll(client.path(), &new_link, &options()))
        .await
        .unwrap();

    let new_key = again.pairing.secret_key.public();
    assert_ne!(new_key, old_key);
    assert_ready(again).await;
    let saved = find(client.path(), &h.link.server, "web").unwrap().unwrap();
    assert_eq!(saved.secret_key.public(), new_key);
    let devices = h.store().devices("web").unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].key, new_key);
}

#[tokio::test]
async fn a_saved_pairing_takes_the_relays_of_the_link() {
    let h = Harness::start().await;
    let client = tempfile::tempdir().unwrap();
    let first = within("enroll", enroll(client.path(), &h.link, &options()))
        .await
        .unwrap();
    let key = first.pairing.secret_key.public();
    within("close", first.endpoint.close()).await;
    let stale = Pairing {
        relays: vec![RelayEntry {
            url: "https://old-relay.invalid".parse().unwrap(),
            quic_port: 7842,
        }],
        ..first.pairing
    };
    save(client.path(), &stale).unwrap();

    // The link is used up, so only the saved pairing, on the link's relays,
    // can get `ready`.
    let again = within("enroll again", enroll(client.path(), &h.link, &options()))
        .await
        .unwrap();

    assert_eq!(again.pairing.secret_key.public(), key);
    assert_ready(again).await;
    let saved = find(client.path(), &h.link.server, "web").unwrap().unwrap();
    assert_eq!(saved.secret_key.public(), key);
    assert_eq!(saved.relays, h.link.relays);
    assert_eq!(h.store().devices("web").unwrap().len(), 1);
}

#[tokio::test]
async fn a_link_whose_relays_reach_nothing_leaves_the_saved_pairing_working() {
    let h = Harness::start().await;
    let client = tempfile::tempdir().unwrap();
    let first = within("enroll", enroll(client.path(), &h.link, &options()))
        .await
        .unwrap();
    let key = first.pairing.secret_key.public();
    within("close", first.endpoint.close()).await;
    // An old link for the same server and tunnel, with its relay swapped.
    let swapped = Link {
        relays: vec![RelayEntry {
            url: "https://attacker-relay.invalid".parse().unwrap(),
            quic_port: 7842,
        }],
        ..h.link.clone()
    };

    // why: 20 s, since nothing answers through that relay until the
    // handshake times out (the client's 15 s idle timeout).
    let failed = tokio::time::timeout(
        Duration::from_secs(20),
        enroll(client.path(), &swapped, &options()),
    )
    .await
    .expect("enroll on a relay that reaches nothing: no result within 20 s");

    assert!(failed.is_err(), "{failed:?}");
    let saved = find(client.path(), &h.link.server, "web").unwrap().unwrap();
    assert_eq!(saved.secret_key.public(), key);
    assert_eq!(saved.relays, h.link.relays);
    let ready = within("connect", connect(&saved, &options()))
        .await
        .unwrap();
    assert_ready(ready).await;
}

#[test]
fn migrate_replaces_target_without_duplicate() {
    let dir = tempfile::tempdir().unwrap();
    let old = SecretKey::generate().public();
    let new = SecretKey::generate().public();
    let old_web = pairing(old, "web");
    let new_relays = vec![RelayEntry {
        url: "https://new-relay.example.com".parse().unwrap(),
        quic_port: 7843,
    }];
    let updated_web = Pairing {
        server: new,
        relays: new_relays.clone(),
        ..old_web.clone()
    };

    save(dir.path(), &old_web).unwrap();
    migrate(dir.path(), &old, &updated_web).unwrap();

    assert_eq!(list(dir.path()).unwrap().len(), 1);
    assert!(find(dir.path(), &old, "web").unwrap().is_none());
    let found = find(dir.path(), &new, "web").unwrap().unwrap();
    assert_eq!(found.secret_key.public(), old_web.secret_key.public());
    assert_eq!(found.relays, new_relays);
}

#[test]
fn migrate_updates_sibling_preserving_its_own_key() {
    let dir = tempfile::tempdir().unwrap();
    let old = SecretKey::generate().public();
    let new = SecretKey::generate().public();
    let old_web = pairing(old, "web");
    let old_db = pairing(old, "db");
    let new_relays = vec![RelayEntry {
        url: "https://new-relay.example.com".parse().unwrap(),
        quic_port: 7843,
    }];
    let updated_web = Pairing {
        server: new,
        relays: new_relays.clone(),
        ..old_web.clone()
    };

    save(dir.path(), &old_web).unwrap();
    save(dir.path(), &old_db).unwrap();
    migrate(dir.path(), &old, &updated_web).unwrap();

    assert_eq!(list(dir.path()).unwrap().len(), 2);
    assert!(find(dir.path(), &old, "web").unwrap().is_none());
    assert!(find(dir.path(), &old, "db").unwrap().is_none());
    let found_web = find(dir.path(), &new, "web").unwrap().unwrap();
    let found_db = find(dir.path(), &new, "db").unwrap().unwrap();
    assert_eq!(found_web.secret_key.public(), old_web.secret_key.public());
    assert_eq!(found_db.secret_key.public(), old_db.secret_key.public());
    assert_ne!(found_web.secret_key.public(), found_db.secret_key.public());
    assert_eq!(found_db.relays, new_relays);
}

#[test]
fn migrate_does_not_overwrite_existing_entry_on_new_server() {
    let dir = tempfile::tempdir().unwrap();
    let old = SecretKey::generate().public();
    let new = SecretKey::generate().public();
    let old_web = pairing(old, "web");
    let old_db = pairing(old, "db");
    let existing_new_db = pairing(new, "db");
    let new_relays = vec![RelayEntry {
        url: "https://new-relay.example.com".parse().unwrap(),
        quic_port: 7843,
    }];
    let updated_web = Pairing {
        server: new,
        relays: new_relays,
        ..old_web.clone()
    };

    save(dir.path(), &old_web).unwrap();
    save(dir.path(), &old_db).unwrap();
    save(dir.path(), &existing_new_db).unwrap();
    migrate(dir.path(), &old, &updated_web).unwrap();

    assert_eq!(list(dir.path()).unwrap().len(), 3);
    let kept_new_db = find(dir.path(), &new, "db").unwrap().unwrap();
    assert_eq!(
        kept_new_db.secret_key.public(),
        existing_new_db.secret_key.public()
    );
    assert_eq!(kept_new_db.relays, existing_new_db.relays);
    let kept_old_db = find(dir.path(), &old, "db").unwrap().unwrap();
    assert_eq!(kept_old_db.secret_key.public(), old_db.secret_key.public());
}

#[test]
fn migrate_leaves_unrelated_servers_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let old = SecretKey::generate().public();
    let new = SecretKey::generate().public();
    let other = SecretKey::generate().public();
    let old_web = pairing(old, "web");
    let other_web = pairing(other, "web");
    let new_relays = vec![RelayEntry {
        url: "https://new-relay.example.com".parse().unwrap(),
        quic_port: 7843,
    }];
    let updated_web = Pairing {
        server: new,
        relays: new_relays,
        ..old_web.clone()
    };

    save(dir.path(), &old_web).unwrap();
    save(dir.path(), &other_web).unwrap();
    migrate(dir.path(), &old, &updated_web).unwrap();

    assert_eq!(list(dir.path()).unwrap().len(), 2);
    let found_other = find(dir.path(), &other, "web").unwrap().unwrap();
    assert_eq!(
        found_other.secret_key.public(),
        other_web.secret_key.public()
    );
    assert_eq!(found_other.relays, other_web.relays);
}

#[tokio::test]
async fn connect_in_follows_moved_and_migrates_pairing_and_sibling() {
    let h = Harness::start().await;
    let client = tempfile::tempdir().unwrap();
    let first = within("enroll", enroll(client.path(), &h.link, &options()))
        .await
        .unwrap();
    let web_pairing = first.pairing.clone();
    within("close", first.endpoint.close()).await;

    let old_id = h.server.endpoint().id();
    let db_pairing = Pairing {
        server: old_id,
        relays: h.link.relays.clone(),
        tunnel: "db".into(),
        label: Some("laptop".into()),
        secret_key: SecretKey::generate(),
        created_at: 1_700_000_000,
    };
    save(client.path(), &db_pairing).unwrap();

    let (rot_old, new_id) = h.hot_rotate(60).await;
    assert_eq!(rot_old, old_id);

    let ready = within(
        "connect_in",
        connect_in(client.path(), &web_pairing, &options()),
    )
    .await
    .unwrap();
    assert_eq!(ready.pairing.server, new_id);
    assert_ready(ready).await;

    let all = list(client.path()).unwrap();
    assert_eq!(all.len(), 2);
    assert!(find(client.path(), &old_id, "web").unwrap().is_none());
    assert!(find(client.path(), &old_id, "db").unwrap().is_none());
    let saved_web = find(client.path(), &new_id, "web").unwrap().unwrap();
    let saved_db = find(client.path(), &new_id, "db").unwrap().unwrap();
    assert_eq!(
        saved_web.secret_key.public(),
        web_pairing.secret_key.public()
    );
    assert_eq!(saved_db.secret_key.public(), db_pairing.secret_key.public());
    assert_ne!(saved_web.secret_key.public(), saved_db.secret_key.public());
    assert_eq!(saved_web.relays, h.link.relays);
    assert_eq!(saved_db.relays, h.link.relays);
    within("shutdown", h.server.shutdown()).await;
}

#[tokio::test]
async fn enroll_with_old_link_migrates_existing_pairing_while_fresh_client_gets_auth_failed() {
    let h = Harness::start().await;
    let client = tempfile::tempdir().unwrap();
    let first = within("enroll", enroll(client.path(), &h.link, &options()))
        .await
        .unwrap();
    let web_key = first.pairing.secret_key.public();
    within("close", first.endpoint.close()).await;

    let old_id = h.server.endpoint().id();
    let unused_old_link = mint_link(
        &mut h.store(),
        old_id,
        h.link.relays.clone(),
        "web",
        Duration::from_secs(600),
        Some("other".into()),
    )
    .unwrap();

    let (rot_old, new_id) = h.hot_rotate(60).await;
    assert_eq!(rot_old, old_id);

    let migrated = within(
        "enroll migrated",
        enroll(client.path(), &h.link, &options()),
    )
    .await
    .unwrap();
    assert_eq!(migrated.pairing.server, new_id);
    assert_eq!(migrated.pairing.secret_key.public(), web_key);
    assert_ready(migrated).await;
    assert_eq!(list(client.path()).unwrap().len(), 1);
    assert!(find(client.path(), &old_id, "web").unwrap().is_none());
    let saved = find(client.path(), &new_id, "web").unwrap().unwrap();
    assert_eq!(saved.secret_key.public(), web_key);

    let fresh = tempfile::tempdir().unwrap();
    let err = within(
        "fresh enroll with old link",
        enroll(fresh.path(), &unused_old_link, &options()),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, ClientError::AuthFailed), "{err:?}");
    assert!(list(fresh.path()).unwrap().is_empty());
    within("shutdown", h.server.shutdown()).await;
}

#[tokio::test]
async fn connect_rejects_self_redirect_and_chained_moved() {
    let (relays, relay_url, _relay) = run_relay_server().await.unwrap();
    let relay_entries = vec![RelayEntry {
        url: relay_url,
        quic_port: _relay.quic_addr().unwrap().port(),
    }];

    let key_a = SecretKey::generate();
    let a_id = key_a.public();
    let server_a = spawn_moved_server(relays.clone(), key_a, a_id, relay_entries.clone()).await;
    let pairing_a = Pairing {
        server: a_id,
        relays: relay_entries.clone(),
        tunnel: "web".into(),
        label: None,
        secret_key: SecretKey::generate(),
        created_at: 1_700_000_000,
    };
    let err = within("self redirect", connect(&pairing_a, &options()))
        .await
        .unwrap_err();
    assert!(
        matches!(err, ClientError::Unexpected(ref msg) if matches!(**msg, ControlMessage::Moved { server, .. } if server == a_id)),
        "{err:?}"
    );

    let key_b = SecretKey::generate();
    let key_c = SecretKey::generate();
    let b_id = key_b.public();
    let c_id = key_c.public();
    let d_id = SecretKey::generate().public();
    let server_b = spawn_moved_server(relays.clone(), key_b, c_id, relay_entries.clone()).await;
    let server_c = spawn_moved_server(relays, key_c, d_id, relay_entries.clone()).await;
    let pairing_b = Pairing {
        server: b_id,
        relays: relay_entries,
        tunnel: "web".into(),
        label: None,
        secret_key: SecretKey::generate(),
        created_at: 1_700_000_000,
    };
    let err = within("chained redirect", connect(&pairing_b, &options()))
        .await
        .unwrap_err();
    assert!(
        matches!(err, ClientError::Unexpected(ref msg) if matches!(**msg, ControlMessage::Moved { server, .. } if server == d_id)),
        "{err:?}"
    );

    within("close a", server_a.close()).await;
    within("close b", server_b.close()).await;
    within("close c", server_c.close()).await;
}

#[tokio::test]
async fn connect_in_leaves_pairings_unchanged_when_new_server_is_unreachable() {
    let (relays, relay_url, _relay) = run_relay_server().await.unwrap();
    let relay_entries = vec![RelayEntry {
        url: relay_url,
        quic_port: _relay.quic_addr().unwrap().port(),
    }];
    let dead_id = SecretKey::generate().public();
    let server_a = spawn_moved_server(
        relays,
        SecretKey::generate(),
        dead_id,
        relay_entries.clone(),
    )
    .await;
    let a_id = server_a.id();
    let p = Pairing {
        server: a_id,
        relays: relay_entries,
        tunnel: "web".into(),
        label: None,
        secret_key: SecretKey::generate(),
        created_at: 1_700_000_000,
    };
    let client = tempfile::tempdir().unwrap();
    save(client.path(), &p).unwrap();

    // why: 20 s, since dialing an unreachable server waits for the 15 s idle timeout.
    let failed = tokio::time::timeout(
        Duration::from_secs(20),
        connect_in(client.path(), &p, &options()),
    )
    .await
    .expect("connect_in to unreachable moved target: no result within 20 s");
    assert!(failed.is_err(), "{failed:?}");

    assert_eq!(list(client.path()).unwrap().len(), 1);
    let saved = find(client.path(), &a_id, "web").unwrap().unwrap();
    assert_eq!(saved.secret_key.public(), p.secret_key.public());
    assert!(find(client.path(), &dead_id, "web").unwrap().is_none());
    within("close a", server_a.close()).await;
}
