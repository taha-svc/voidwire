//! Tests for `voidwire_core::server` applying a changed cap or target to a
//! tunnel's live connections, against an in-process relay and local targets.

use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, SecretKey, test_utils::run_relay_server, tls::CaTlsConfig};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use voidwire_core::control::{ControlMessage, read_frame, write_frame};
use voidwire_core::endpoint::{ALPN, BindMode, EndpointOptions, builder};
use voidwire_core::server::{Server, ServerOptions, store_path};
use voidwire_core::store::{Store, Tunnel};
use voidwire_core::streams::open_tcp_stream;

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

/// Fails the test instead of hanging when `fut` takes over 5 s.
async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: no result within 5 s"))
}

/// Listens on a free loopback port and writes `data` to each connection,
/// once or, with `repeat`, until a write fails.
async fn target(data: &'static [u8], repeat: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move { while tcp.write_all(data).await.is_ok() && repeat {} });
        }
    });
    port
}

/// A relay, a server with `tunnel`, `cli`, a second handle on its store as
/// another process has, and a pinned device connected to it past `ready`.
struct Harness {
    cli: Store,
    conn: Connection,
    _control: (SendStream, RecvStream),
    _client: Endpoint,
    _server: Server,
    _home: tempfile::TempDir,
    _relay: iroh_relay::server::Server,
}

impl Harness {
    async fn start(tunnel: &Tunnel) -> Self {
        let (relays, relay_url, relay) = run_relay_server().await.unwrap();
        let home = tempfile::tempdir().unwrap();
        let mut cli = Store::open(&store_path(home.path())).unwrap();
        cli.add_tunnel(tunnel).unwrap();
        // why: pins the device straight in the store; enrollment has its own tests.
        let device = SecretKey::generate();
        let enrollment = SecretKey::generate().public();
        cli.add_enrollment(&tunnel.name, &enrollment, i64::MAX, None)
            .unwrap();
        cli.consume_enrollment(&tunnel.name, &enrollment, &device.public())
            .unwrap();
        let options = ServerOptions {
            bind: BindMode::All,
            // why: the in-process relay has a self-signed certificate.
            ca_tls_config: Some(CaTlsConfig::insecure_skip_verify()),
            ..ServerOptions::new(home.path().into(), relays.clone())
        };
        let server = Server::spawn(options).await.unwrap();
        within("server online", server.endpoint().online()).await;
        let client = builder(EndpointOptions {
            relays,
            secret_key: device,
            alpns: vec![],
            relay_only: false,
            bind: BindMode::All,
            portmap: false,
            ca_tls_config: Some(CaTlsConfig::insecure_skip_verify()),
        })
        .await
        .unwrap()
        .bind()
        .await
        .unwrap();
        within("client online", client.online()).await;
        let addr = EndpointAddr::new(server.endpoint().id()).with_relay_url(relay_url);
        let conn = within("connect", client.connect(addr, ALPN)).await.unwrap();
        let (mut control, mut control_recv) =
            within("open control stream", conn.open_bi()).await.unwrap();
        let hello = ControlMessage::Hello {
            v: 2,
            tunnel: tunnel.name.clone(),
        };
        write_frame(&mut control, &hello).await.unwrap();
        let ready = within("ready", read_frame(&mut control_recv))
            .await
            .unwrap();
        assert!(matches!(ready, ControlMessage::Ready { .. }), "{ready:?}");
        Self {
            cli,
            conn,
            _control: (control, control_recv),
            _client: client,
            _server: server,
            _home: home,
            _relay: relay,
        }
    }

    /// Opens a TCP data stream.
    async fn stream(&self) -> (SendStream, RecvStream) {
        within("open data stream", open_tcp_stream(&self.conn))
            .await
            .unwrap()
    }
}

/// Reads from `recv` for `time` and returns the bytes read.
async fn bytes_in(recv: &mut RecvStream, time: Duration) -> usize {
    let end = Instant::now() + time;
    let mut buf = vec![0; 64 * KIB];
    let mut read = 0;
    while let Ok(n) = timeout_at(end, recv.read(&mut buf)).await {
        read += n.unwrap().expect("the target floods until the test ends");
    }
    read
}

#[tokio::test]
async fn cap_changed_by_another_handle_applies_to_a_live_stream_within_2_s() {
    const OLD_CAP: usize = 64 * KIB;
    const NEW_CAP: usize = MIB;
    let mut tunnel = Tunnel {
        name: "t".into(),
        target_host: "127.0.0.1".into(),
        // A target that floods each connection with zeros.
        target_port: target(&[0; 16 * KIB], true).await,
        bandwidth: Some(OLD_CAP as u64),
    };
    let h = Harness::start(&tunnel).await;
    let (_send, mut recv) = h.stream().await;

    // why: the first second's tokens pass at once, then one more second's.
    let before = bytes_in(&mut recv, Duration::from_secs(1)).await;
    assert!(
        before <= 3 * OLD_CAP,
        "{before} bytes in 1 s before the change"
    );

    // `serve --port N --name t --bandwidth 1m` in another process: its own handle.
    tunnel.bandwidth = Some(NEW_CAP as u64);
    h.cli.update_tunnel(&tunnel).unwrap();

    // why: the old cap passes at most 2 s of its rate plus a chunk; the new
    // one, applied within 2 s, at most 2 s of its rate plus a chunk.
    let after = bytes_in(&mut recv, Duration::from_secs(2)).await;
    assert!(
        (NEW_CAP / 2..=2 * NEW_CAP + 4 * OLD_CAP).contains(&after),
        "{after} bytes in the 2 s after the change"
    );
    assert_eq!(h.conn.close_reason(), None);
}

#[tokio::test]
async fn target_changed_by_another_handle_reaches_the_next_stream_of_a_live_connection() {
    let mut tunnel = Tunnel {
        name: "t".into(),
        target_host: "127.0.0.1".into(),
        target_port: target(b"old", false).await,
        bandwidth: None,
    };
    let h = Harness::start(&tunnel).await;
    let greeting = async || {
        let (mut send, mut recv) = h.stream().await;
        send.finish().unwrap();
        within("greeting", recv.read_to_end(64)).await.unwrap()
    };
    assert_eq!(greeting().await, b"old");

    // `serve --port N --name t` in another process: its own handle.
    tunnel.target_port = target(b"new", false).await;
    h.cli.update_tunnel(&tunnel).unwrap();

    // why: the server checks the store every 500 ms.
    within("the new target", async {
        while greeting().await != b"new" {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert_eq!(h.conn.close_reason(), None);
}
