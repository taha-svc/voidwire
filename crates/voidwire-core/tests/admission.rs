//! Tests for `voidwire_core::admission`: which client keys the server's
//! `after_handshake` hook lets in, against an in-process relay.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::{
    ApplicationClose, ConnectingError, Connection, ConnectionError, EndpointHooks, VarInt,
};
use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayUrl, SecretKey, TransportAddr,
    test_utils::run_relay_server, tls::CaTlsConfig,
};
use voidwire_core::admission::{Admission, Admitted};
use voidwire_core::endpoint::{ALPN, BindMode, EndpointOptions, builder};
use voidwire_core::enroll::device_id;
use voidwire_core::store::{Store, Tunnel};

fn options(relays: RelayMap, secret_key: SecretKey) -> EndpointOptions {
    EndpointOptions {
        relays,
        secret_key,
        alpns: vec![],
        relay_only: false,
        bind: BindMode::All,
        portmap: false,
        // why: the in-process relay has a self-signed certificate.
        ca_tls_config: Some(CaTlsConfig::insecure_skip_verify()),
    }
}

async fn bind_online(options: EndpointOptions) -> Endpoint {
    let endpoint = builder(options).await.unwrap().bind().await.unwrap();
    within("client online", endpoint.online()).await;
    endpoint
}

/// Fails the test instead of hanging when `fut` takes over 5 s.
async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: no result within 5 s"))
}

/// A store with one tunnel, `web`.
fn store_with_web() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("voidwire.sqlite");
    let web = Tunnel {
        name: "web".into(),
        target_host: "127.0.0.1".into(),
        target_port: 3000,
        bandwidth: None,
    };
    Store::open(&path).unwrap().add_tunnel(&web).unwrap();
    (dir, path)
}

/// A server endpoint with `admission` as its hook, behind its own relay.
struct Server {
    endpoint: Endpoint,
    relays: RelayMap,
    relay_url: RelayUrl,
    _relay: iroh_relay::server::Server,
}

impl Server {
    async fn start(admission: impl EndpointHooks + 'static) -> Self {
        let (relays, relay_url, relay) = run_relay_server().await.unwrap();
        let options = EndpointOptions {
            alpns: vec![ALPN.to_vec()],
            ..options(relays.clone(), SecretKey::generate())
        };
        let endpoint = builder(options)
            .await
            .unwrap()
            .hooks(admission)
            .bind()
            .await
            .unwrap();
        within("server online", endpoint.online()).await;
        Self {
            endpoint,
            relays,
            relay_url,
            _relay: relay,
        }
    }

    /// Connects as `key`, knowing only the server id and relay, as from a
    /// link. Returns the client endpoint, its connection, and what the
    /// server's accept gave.
    async fn dial(
        &self,
        key: SecretKey,
    ) -> (Endpoint, Connection, Result<Connection, ConnectingError>) {
        let client = bind_online(options(self.relays.clone(), key)).await;
        let addr = EndpointAddr::new(self.endpoint.id()).with_relay_url(self.relay_url.clone());
        let accept = async { self.endpoint.accept().await.unwrap().await };
        let both = async { tokio::join!(client.connect(addr, ALPN), accept) };
        let (conn, accepted) = within("connect and accept", both).await;
        (client, conn.unwrap(), accepted)
    }
}

/// Waits for `conn` to close and checks it closed with code 1, `auth_failed`.
async fn assert_auth_failed(conn: &Connection) {
    // why: literals from the design, not our constants: close code 1 is
    // "auth failed".
    let auth_failed = ApplicationClose {
        error_code: VarInt::from_u32(1),
        reason: "auth_failed".into(),
    };
    assert_eq!(
        within("connection close", conn.closed()).await,
        ConnectionError::ApplicationClosed(auth_failed)
    );
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Stores a new enrollment key for `web`, live until `expires_at`.
fn add_enrollment(store: &mut Store, expires_at: i64) -> SecretKey {
    let key = SecretKey::generate();
    store
        .add_enrollment("web", &key.public(), expires_at, None)
        .unwrap();
    key
}

/// Pins a new device key to `web` through an enrollment, as T10 does.
fn pin_device(store: &mut Store) -> SecretKey {
    let enrollment = add_enrollment(store, now() + 600);
    let device = SecretKey::generate();
    store
        .consume_enrollment("web", &enrollment.public(), &device.public())
        .unwrap();
    device
}

#[tokio::test]
async fn pinned_key_and_live_enrollment_key_are_accepted() {
    let (_dir, path) = store_with_web();
    let mut store = Store::open(&path).unwrap();
    let device = pin_device(&mut store);
    let enrollment = add_enrollment(&mut store, now() + 600);
    let admission = Admission::open(&path).unwrap();
    let web = || "web".to_string();
    assert_eq!(
        admission.admitted(&device.public()),
        Some(Admitted::Device { tunnel: web() })
    );
    assert_eq!(
        admission.admitted(&enrollment.public()),
        Some(Admitted::Enrollment { tunnel: web() })
    );
    let server = Server::start(admission).await;

    for key in [device, enrollment] {
        let id = key.public();
        let (_client, conn, accepted) = server.dial(key).await;

        assert_eq!(accepted.unwrap().remote_id(), id);
        assert_eq!(conn.close_reason(), None);
    }
}

#[tokio::test]
async fn enrollment_key_is_rejected_once_expired() {
    let (_dir, path) = store_with_web();
    // why: 2 s, so the key is still live when the admission loads it.
    let expires_at = now() + 2;
    let enrollment = add_enrollment(&mut Store::open(&path).unwrap(), expires_at);
    let admission = Admission::open(&path).unwrap();
    assert!(admission.admitted(&enrollment.public()).is_some());
    let server = Server::start(admission).await;

    let expiry = UNIX_EPOCH + Duration::from_secs(expires_at as u64);
    tokio::time::sleep(expiry.duration_since(SystemTime::now()).unwrap_or_default()).await;
    let (_client, conn, accepted) = server.dial(enrollment).await;

    assert_auth_failed(&conn).await;
    assert!(accepted.is_err(), "{accepted:?}");
}

#[tokio::test]
async fn consumed_enrollment_key_is_rejected_right_after_refresh() {
    let (_dir, path) = store_with_web();
    let mut store = Store::open(&path).unwrap();
    let enrollment = add_enrollment(&mut store, now() + 600);
    let admission = Admission::open(&path).unwrap();
    let device = SecretKey::generate();
    store
        .consume_enrollment("web", &enrollment.public(), &device.public())
        .unwrap();

    // why: as T10 does after consuming, so the device can reconnect at once
    // instead of waiting for the watcher.
    admission.refresh().unwrap();

    assert_eq!(admission.admitted(&enrollment.public()), None);
    assert!(admission.admitted(&device.public()).is_some());
    let server = Server::start(admission).await;
    let (_client, conn, accepted) = server.dial(enrollment).await;
    assert_auth_failed(&conn).await;
    assert!(accepted.is_err(), "{accepted:?}");
}

#[tokio::test]
async fn revoke_and_new_link_from_another_process_are_seen_within_2_s() {
    let (_dir, path) = store_with_web();
    let device = pin_device(&mut Store::open(&path).unwrap());
    let admission = Admission::open(&path).unwrap();
    assert!(admission.admitted(&device.public()).is_some());

    // why: another process is another handle on the same file.
    let mut other = Store::open(&path).unwrap();
    other.revoke("web", &device_id(&device.public())).unwrap();
    let enrollment = add_enrollment(&mut other, now() + 600);

    let seen = tokio::time::timeout(Duration::from_secs(2), async {
        while admission.admitted(&device.public()).is_some()
            || admission.admitted(&enrollment.public()).is_none()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(seen.is_ok(), "revoke or new link not seen within 2 s");
}

#[tokio::test]
async fn devices_only_accepts_pinned_device_and_rejects_enrollment_and_revoked_device() {
    let (_dir, path) = store_with_web();
    let mut store = Store::open(&path).unwrap();
    let device = pin_device(&mut store);
    let enrollment = add_enrollment(&mut store, now() + 600);
    let admission = Admission::open(&path).unwrap();
    assert!(matches!(
        admission.admitted(&enrollment.public()),
        Some(Admitted::Enrollment { .. })
    ));
    let server = Server::start(admission.devices_only()).await;

    let device_pub = device.public();
    let (_client, conn, accepted) = server.dial(device.clone()).await;
    assert_eq!(accepted.unwrap().remote_id(), device_pub);
    assert_eq!(conn.close_reason(), None);

    let (_client, conn, accepted) = server.dial(enrollment).await;
    assert_auth_failed(&conn).await;
    assert!(accepted.is_err(), "{accepted:?}");

    store.revoke("web", &device_id(&device.public())).unwrap();
    admission.refresh().unwrap();
    let (_client, conn, accepted) = server.dial(device).await;
    assert_auth_failed(&conn).await;
    assert!(accepted.is_err(), "{accepted:?}");
}

#[tokio::test]
async fn stranger_is_rejected_with_code_1_and_learns_no_server_ip() {
    let (_dir, path) = store_with_web();
    let server = Server::start(Admission::open(&path).unwrap()).await;

    let (client, conn, accepted) = server.dial(SecretKey::generate()).await;

    assert_auth_failed(&conn).await;
    assert!(accepted.is_err(), "{accepted:?}");
    // why: an admitted client learns the server's IPs within about 50 ms here.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let learned: Vec<TransportAddr> =
        within("remote_info", client.remote_info(server.endpoint.id()))
            .await
            .into_iter()
            .flat_map(|info| info.into_addrs().map(|a| a.into_addr()))
            .collect();
    assert!(
        !learned.iter().any(|a| matches!(a, TransportAddr::Ip(_))),
        "{learned:?}"
    );
}
