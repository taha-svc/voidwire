//! Tests for `voidwire_core::listener`: local TCP connections through a
//! pairing's tunnel, against a server on an in-process relay and a local
//! HTTP-ish target.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::{EndpointId, SecretKey, test_utils::run_relay_server, tls::CaTlsConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;
use voidwire_core::client::ClientOptions;
use voidwire_core::endpoint::BindMode;
use voidwire_core::home::{lock_key_exclusive, rotate_server_key};
use voidwire_core::link::RelayEntry;
use voidwire_core::listener::{listen, listen_in};
use voidwire_core::pairings::{self, Pairing};
use voidwire_core::server::{Server, ServerOptions, store_path};
use voidwire_core::store::{Store, Tunnel};

/// What the target answers to every request.
const RESPONSE: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

/// Fails the test instead of hanging when `fut` takes over 5 s.
async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: no result within 5 s"))
}

/// Listens on a free loopback port and answers each request with [`RESPONSE`].
async fn http_target() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    match tcp.read(&mut buf).await.unwrap() {
                        0 => return,
                        n => request.extend_from_slice(&buf[..n]),
                    }
                }
                tcp.write_all(RESPONSE.as_bytes()).await.unwrap();
            });
        }
    });
    port
}

/// Sends a GET to `addr` and reads the response to EOF.
async fn get(addr: SocketAddr) -> String {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    tcp.read_to_string(&mut response).await.unwrap();
    response
}

/// Trusts the in-process relay's self-signed certificate.
fn ca() -> Option<CaTlsConfig> {
    Some(CaTlsConfig::insecure_skip_verify())
}

/// A relay, a server with tunnel `web` to an HTTP-ish target, and a pairing
/// whose device the server has pinned.
struct Harness {
    server: Server,
    options: ServerOptions,
    pairing: Pairing,
    home: tempfile::TempDir,
    _relay: iroh_relay::server::Server,
}

impl Harness {
    async fn start() -> Self {
        let (relays, relay_url, relay) = run_relay_server().await.unwrap();
        let home = tempfile::tempdir().unwrap();
        let mut store = Store::open(&store_path(home.path())).unwrap();
        let web = Tunnel {
            name: "web".into(),
            target_host: "127.0.0.1".into(),
            target_port: http_target().await,
            bandwidth: None,
        };
        store.add_tunnel(&web).unwrap();
        // why: pins the device straight in the store; enrollment has its own tests.
        let device = SecretKey::generate();
        let enrollment = SecretKey::generate().public();
        store
            .add_enrollment("web", &enrollment, i64::MAX, None)
            .unwrap();
        store
            .consume_enrollment("web", &enrollment, &device.public())
            .unwrap();
        let options = ServerOptions {
            bind: BindMode::All,
            ca_tls_config: ca(),
            ..ServerOptions::new(home.path().into(), relays)
        };
        let server = Server::spawn(options.clone()).await.unwrap();
        within("server online", server.endpoint().online()).await;
        let pairing = Pairing {
            server: server.endpoint().id(),
            relays: vec![RelayEntry {
                url: relay_url,
                quic_port: relay.quic_addr().unwrap().port(),
            }],
            tunnel: "web".into(),
            label: None,
            secret_key: device,
            created_at: 0,
        };
        Self {
            server,
            options,
            pairing,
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

/// Client options that trust the in-process relay.
fn options() -> ClientOptions {
    ClientOptions {
        ca_tls_config: ca(),
        ..ClientOptions::default()
    }
}

/// A free loopback address for the listener.
fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[tokio::test]
async fn an_http_request_goes_through_the_tunnel() {
    let h = Harness::start().await;
    let listener = within("listen", listen(h.pairing.clone(), loopback(), options()))
        .await
        .unwrap();

    let response = within("GET", get(listener.local_addr())).await;

    assert_eq!(response, RESPONSE);
    within("stop", listener.stop()).await;
}

#[tokio::test]
async fn after_a_server_restart_the_next_local_connection_reconnects() {
    let h = Harness::start().await;
    let listener = within("listen", listen(h.pairing.clone(), loopback(), options()))
        .await
        .unwrap();
    assert_eq!(within("GET", get(listener.local_addr())).await, RESPONSE);

    within("shutdown", h.server.shutdown()).await;
    let server = within("respawn", Server::spawn(h.options)).await.unwrap();
    within("server online", server.endpoint().online()).await;

    let response = within("GET after restart", get(listener.local_addr())).await;

    assert_eq!(response, RESPONSE);
    within("stop", listener.stop()).await;
}

#[tokio::test]
async fn a_hundred_parallel_local_connections_complete() {
    let h = Harness::start().await;
    let listener = within("listen", listen(h.pairing.clone(), loopback(), options()))
        .await
        .unwrap();
    let addr = listener.local_addr();

    let responses = within("100 GETs", async {
        let mut gets: JoinSet<_> = (0..100).map(|_| get(addr)).collect();
        let mut responses = Vec::new();
        while let Some(response) = gets.join_next().await {
            responses.push(response.unwrap());
        }
        responses
    })
    .await;

    assert_eq!(responses.len(), 100);
    assert!(responses.iter().all(|r| r == RESPONSE), "{responses:?}");
    within("stop", listener.stop()).await;
}

#[tokio::test]
async fn stop_unbinds_the_local_address() {
    let h = Harness::start().await;
    let listener = within("listen", listen(h.pairing.clone(), loopback(), options()))
        .await
        .unwrap();
    let addr = listener.local_addr();

    within("stop", listener.stop()).await;

    let refused = within("connect", TcpStream::connect(addr))
        .await
        .unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
}

#[tokio::test]
async fn listen_in_migrates_after_hot_rotation_on_next_request() {
    let h = Harness::start().await;
    let client = tempfile::tempdir().unwrap();
    pairings::save(client.path(), &h.pairing).unwrap();
    let listener = within(
        "listen_in",
        listen_in(
            Some(client.path().to_path_buf()),
            h.pairing.clone(),
            loopback(),
            options(),
        ),
    )
    .await
    .unwrap();
    let old_id = h.pairing.server;
    assert_eq!(listener.server_id(), old_id);
    assert_eq!(within("GET", get(listener.local_addr())).await, RESPONSE);

    let (rot_old, new_id) = h.hot_rotate(60).await;
    assert_eq!(rot_old, old_id);

    let response = within("GET after rotation", get(listener.local_addr())).await;
    assert_eq!(response, RESPONSE);
    assert_eq!(listener.server_id(), new_id);
    assert!(
        pairings::find(client.path(), &old_id, "web")
            .unwrap()
            .is_none()
    );
    let saved = pairings::find(client.path(), &new_id, "web")
        .unwrap()
        .unwrap();
    assert_eq!(saved.secret_key.public(), h.pairing.secret_key.public());

    within("stop", listener.stop()).await;
    within("shutdown", h.server.shutdown()).await;
}

#[tokio::test]
async fn listen_in_migrates_proactively_while_idle_before_grace_expires() {
    let h = Harness::start().await;
    let client = tempfile::tempdir().unwrap();
    pairings::save(client.path(), &h.pairing).unwrap();
    let listener = within(
        "listen_in",
        listen_in(
            Some(client.path().to_path_buf()),
            h.pairing.clone(),
            loopback(),
            options(),
        ),
    )
    .await
    .unwrap();
    let old_id = h.pairing.server;
    assert_eq!(listener.server_id(), old_id);
    assert_eq!(within("GET", get(listener.local_addr())).await, RESPONSE);

    let (rot_old, new_id) = h.hot_rotate(60).await;
    assert_eq!(rot_old, old_id);

    // Send no local TCP requests; wait for the watcher to migrate on CLOSE_MOVED.
    within("proactive migration", async {
        loop {
            if listener.server_id() == new_id
                && pairings::find(client.path(), &new_id, "web")
                    .unwrap()
                    .is_some()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        pairings::find(client.path(), &old_id, "web")
            .unwrap()
            .is_none()
    );

    h.store().end_key_rotation_grace().unwrap();
    within("grace endpoint closed", async {
        while h.server.grace_endpoint().is_some() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    let response = within("GET after grace ended", get(listener.local_addr())).await;
    assert_eq!(response, RESPONSE);

    within("stop", listener.stop()).await;
    within("shutdown", h.server.shutdown()).await;
}
