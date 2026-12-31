//! Tests for `voidwire_core::listener`: local TCP connections through a
//! pairing's tunnel, against a server on an in-process relay and a local
//! HTTP-ish target.

use std::net::SocketAddr;
use std::time::Duration;

use iroh::{SecretKey, test_utils::run_relay_server, tls::CaTlsConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;
use voidwire_core::client::ClientOptions;
use voidwire_core::endpoint::BindMode;
use voidwire_core::link::RelayEntry;
use voidwire_core::listener::listen;
use voidwire_core::pairings::Pairing;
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
    _home: tempfile::TempDir,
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
            _home: home,
            _relay: relay,
        }
    }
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
