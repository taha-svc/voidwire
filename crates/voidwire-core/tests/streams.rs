//! Tests for `voidwire_core::streams`: TCP over data streams, against a server
//! on an in-process relay and a local target.

use std::io;
use std::time::Duration;

use iroh::endpoint::{Connection, ReadError, ReadToEndError, RecvStream, SendStream, VarInt};
use iroh::{Endpoint, EndpointAddr, SecretKey, test_utils::run_relay_server, tls::CaTlsConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
use voidwire_core::control::{ControlMessage, read_frame, write_frame};
use voidwire_core::endpoint::{ALPN, BindMode, EndpointOptions, builder};
use voidwire_core::server::{Server, ServerOptions, store_path};
use voidwire_core::store::{Store, Tunnel};
use voidwire_core::streams::open_tcp_stream;

/// Fails the test instead of hanging when `fut` takes over 5 s.
async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: no result within 5 s"))
}

/// Listens on a free loopback port and runs `serve` on each connection.
async fn target<F, Fut>(serve: F) -> u16
where
    F: Fn(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(serve(tcp));
        }
    });
    port
}

/// Sends back what it reads, then closes its write side at EOF.
async fn echo(mut tcp: TcpStream) {
    let (mut read, mut write) = tcp.split();
    tokio::io::copy(&mut read, &mut write).await.unwrap();
    write.shutdown().await.unwrap();
}

/// A relay, a server with tunnel `t` to `127.0.0.1:target_port`, and a
/// pinned device connected to it past `ready`.
struct Harness {
    conn: Connection,
    _control: (SendStream, RecvStream),
    _client: Endpoint,
    _server: Server,
    _home: tempfile::TempDir,
    _relay: iroh_relay::server::Server,
}

impl Harness {
    async fn start(target_port: u16, bandwidth: Option<u64>) -> Self {
        Self::start_with(target_port, bandwidth, |_| {}).await
    }

    /// Starts with `tweak` applied to the server options.
    async fn start_with(
        target_port: u16,
        bandwidth: Option<u64>,
        tweak: impl FnOnce(&mut ServerOptions),
    ) -> Self {
        let (relays, relay_url, relay) = run_relay_server().await.unwrap();
        let home = tempfile::tempdir().unwrap();
        let mut store = Store::open(&store_path(home.path())).unwrap();
        let tunnel = Tunnel {
            name: "t".into(),
            target_host: "127.0.0.1".into(),
            target_port,
            bandwidth,
        };
        store.add_tunnel(&tunnel).unwrap();
        // why: pins the device straight in the store; enrollment has its own tests.
        let device = SecretKey::generate();
        let enrollment = SecretKey::generate().public();
        store
            .add_enrollment("t", &enrollment, i64::MAX, None)
            .unwrap();
        store
            .consume_enrollment("t", &enrollment, &device.public())
            .unwrap();

        let mut options = ServerOptions {
            bind: BindMode::All,
            // why: the in-process relay has a self-signed certificate.
            ca_tls_config: Some(CaTlsConfig::insecure_skip_verify()),
            ..ServerOptions::new(home.path().into(), relays.clone())
        };
        tweak(&mut options);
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
        let (mut send, mut recv) = within("open control stream", conn.open_bi()).await.unwrap();
        let hello = ControlMessage::Hello {
            v: 2,
            tunnel: "t".into(),
        };
        write_frame(&mut send, &hello).await.unwrap();
        // why: syncs on the server's reply; connect() can return before its hook ran.
        let ready = within("ready", read_frame(&mut recv)).await.unwrap();
        assert!(matches!(ready, ControlMessage::Ready { .. }), "{ready:?}");
        Self {
            conn,
            _control: (send, recv),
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

#[tokio::test]
async fn echo_target_returns_the_data() {
    let h = Harness::start(target(echo).await, None).await;
    let (mut send, mut recv) = h.stream().await;
    // why: a prime period, so reordered 16 KiB chunks would not compare equal.
    let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();

    let write = async {
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
    };
    let (_, echoed) = within("echo", async {
        tokio::join!(write, recv.read_to_end(2 << 20))
    })
    .await;

    assert_eq!(echoed.unwrap(), data);
}

#[tokio::test]
async fn client_finish_leaves_the_target_sending() {
    // The target answers only once it has read to EOF.
    let port = target(|mut tcp| async move {
        let mut request = Vec::new();
        tcp.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        tcp.write_all(b"response").await.unwrap();
    })
    .await;
    let h = Harness::start(port, None).await;
    let (mut send, mut recv) = h.stream().await;

    send.write_all(b"request").await.unwrap();
    send.finish().unwrap();

    let response = within("response", recv.read_to_end(64)).await.unwrap();
    assert_eq!(response, b"response");
}

#[tokio::test]
async fn target_finish_leaves_the_client_sending() {
    let (read_tx, mut read_rx) = mpsc::unbounded_channel();
    let port = target(move |mut tcp| {
        let read_tx = read_tx.clone();
        async move {
            tcp.write_all(b"greeting").await.unwrap();
            tcp.shutdown().await.unwrap();
            let mut rest = Vec::new();
            tcp.read_to_end(&mut rest).await.unwrap();
            read_tx.send(rest).unwrap();
        }
    })
    .await;
    let h = Harness::start(port, None).await;
    let (mut send, mut recv) = h.stream().await;

    let greeting = within("greeting", recv.read_to_end(64)).await.unwrap();
    assert_eq!(greeting, b"greeting");
    send.write_all(b"after").await.unwrap();
    send.finish().unwrap();

    assert_eq!(
        within("target read", read_rx.recv()).await.unwrap(),
        b"after"
    );
}

/// Reads `recv` until it fails and returns the reset code.
async fn reset_code(recv: &mut RecvStream) -> u64 {
    let read = within("stream reset", recv.read_to_end(1 << 20)).await;
    match read {
        Err(ReadToEndError::Read(ReadError::Reset(code))) => code.into(),
        other => panic!("not reset: {other:?}"),
    }
}

#[tokio::test]
async fn target_reset_resets_the_stream_with_code_2() {
    let port = target(|tcp| async move {
        // why: a zero linger makes the drop send an RST.
        tcp.set_zero_linger().unwrap();
    })
    .await;
    let h = Harness::start(port, None).await;
    let (send, mut recv) = h.stream().await;

    // why: literal from the design: code 2 is "reset by the other side".
    assert_eq!(reset_code(&mut recv).await, 2);
    let stopped = within("stream stopped", send.stopped()).await.unwrap();
    assert_eq!(stopped, Some(VarInt::from_u32(2)));
}

#[tokio::test]
async fn client_reset_aborts_the_target() {
    let (read_tx, mut read_rx) = mpsc::unbounded_channel();
    let port = target(move |mut tcp| {
        let read_tx = read_tx.clone();
        async move {
            tcp.write_all(b"hi").await.unwrap();
            let read = tcp.read(&mut [0; 1]).await;
            read_tx.send(read.map_err(|e| e.kind())).unwrap();
        }
    })
    .await;
    let h = Harness::start(port, None).await;
    let (mut send, mut recv) = h.stream().await;
    within("hi", recv.read_exact(&mut [0; 2])).await.unwrap();

    // As the client's splice does when its local TCP connection resets.
    send.reset(VarInt::from_u32(2)).unwrap();
    recv.stop(VarInt::from_u32(2)).unwrap();

    let read = within("target read", read_rx.recv()).await.unwrap();
    assert_eq!(read, Err(io::ErrorKind::ConnectionReset));
}

#[tokio::test]
async fn client_stop_aborts_an_idle_target() {
    let (aborted_tx, mut aborted_rx) = mpsc::unbounded_channel();
    let port = target(move |mut tcp| {
        let aborted_tx = aborted_tx.clone();
        async move {
            tcp.read_to_end(&mut Vec::new()).await.unwrap();
            tcp.write_all(b"hi").await.unwrap();
            // why: idle after EOF, so only the server's RST sets an error.
            while tcp.take_error().unwrap().is_none() {
                sleep(Duration::from_millis(10)).await;
            }
            aborted_tx.send(()).unwrap();
        }
    })
    .await;
    let h = Harness::start(port, None).await;
    let (mut send, mut recv) = h.stream().await;
    send.finish().unwrap();
    within("hi", recv.read_exact(&mut [0; 2])).await.unwrap();

    recv.stop(VarInt::from_u32(2)).unwrap();

    within("target aborted", aborted_rx.recv()).await.unwrap();
}

#[tokio::test]
async fn closed_target_port_resets_the_stream_with_code_1() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let h = Harness::start(port, None).await;
    let (_send, mut recv) = h.stream().await;

    // why: literal from the design: code 1 is "target unreachable".
    assert_eq!(reset_code(&mut recv).await, 1);
}

#[tokio::test]
async fn unknown_stream_kind_resets_the_stream_with_code_4() {
    let h = Harness::start(target(echo).await, None).await;
    let (mut send, mut recv) = within("open stream", h.conn.open_bi()).await.unwrap();
    send.write_all(&[0x02]).await.unwrap();

    // why: literal from the design: code 4 is "unknown stream kind".
    assert_eq!(reset_code(&mut recv).await, 4);
}

#[tokio::test]
async fn stream_without_a_kind_byte_is_reset_with_code_4_after_the_timeout() {
    let timeout = Duration::from_millis(500);
    let h = Harness::start_with(target(echo).await, None, |o| {
        o.stream_start_timeout = timeout;
    })
    .await;
    let (_silent_send, mut silent) = within("open stream", h.conn.open_bi()).await.unwrap();
    let started = Instant::now();
    // why: a later stream's first byte makes the server accept the silent one too.
    let (mut send, mut recv) = h.stream().await;
    send.write_all(b"hi").await.unwrap();
    send.finish().unwrap();
    assert_eq!(within("echo", recv.read_to_end(64)).await.unwrap(), b"hi");

    assert_eq!(reset_code(&mut silent).await, 4);
    assert!(started.elapsed() >= timeout, "{:?}", started.elapsed());
}

#[tokio::test]
async fn streams_past_the_tunnel_cap_are_reset_with_code_1() {
    let h = Harness::start_with(target(echo).await, None, |o| {
        o.max_target_connections = 2;
    })
    .await;
    let mut open = Vec::new();
    for _ in 0..2 {
        let (mut send, mut recv) = h.stream().await;
        // why: the echo shows the server holds a target connection for it.
        send.write_all(b"hi").await.unwrap();
        within("echo", recv.read_exact(&mut [0; 2])).await.unwrap();
        open.push((send, recv));
    }

    let (_send, mut over) = h.stream().await;
    // why: literal from the design: code 1 is "target unreachable".
    assert_eq!(reset_code(&mut over).await, 1);
    for (mut send, mut recv) in open {
        send.write_all(b"still").await.unwrap();
        send.finish().unwrap();
        let echoed = within("echo", recv.read_to_end(64)).await.unwrap();
        assert_eq!(echoed, b"still");
    }
    // A stream that ended gives its place back.
    let (mut send, mut recv) = h.stream().await;
    send.write_all(b"again").await.unwrap();
    send.finish().unwrap();
    assert_eq!(
        within("echo", recv.read_to_end(64)).await.unwrap(),
        b"again"
    );
}

/// Writes zeros to `w` until a write fails.
async fn flood(mut w: impl AsyncWrite + Unpin) {
    while w.write_all(&[0; 16 * 1024]).await.is_ok() {}
}

/// Reads `burst` bytes from `r`, then times the next `2 * burst`.
async fn time_after_burst(mut r: impl AsyncRead + Unpin, burst: usize) -> Duration {
    r.read_exact(&mut vec![0; burst]).await.unwrap();
    let start = Instant::now();
    r.read_exact(&mut vec![0; 2 * burst]).await.unwrap();
    start.elapsed()
}

#[tokio::test]
async fn capped_tunnel_runs_at_its_cap_each_way() {
    const CAP: usize = 256 * 1024;
    let (up_tx, mut up_rx) = mpsc::unbounded_channel();
    let port = target(move |tcp| {
        let up_tx = up_tx.clone();
        async move {
            let (read, write) = tcp.into_split();
            tokio::spawn(flood(write));
            up_tx.send(time_after_burst(read, CAP).await).unwrap();
        }
    })
    .await;
    let h = Harness::start(port, Some(CAP as u64)).await;
    let (send, recv) = h.stream().await;
    tokio::spawn(flood(send));

    // why: the first second's tokens pass at once; two seconds' worth follows.
    let in_time = Duration::from_millis(1600)..Duration::from_millis(2400);
    let limit = Duration::from_secs(10);
    let down = timeout(limit, time_after_burst(recv, CAP)).await.unwrap();
    assert!(in_time.contains(&down), "target to client: {down:?}");
    let up = timeout(limit, up_rx.recv()).await.unwrap().unwrap();
    assert!(in_time.contains(&up), "client to target: {up:?}");
}

#[tokio::test]
async fn two_hundred_parallel_streams_complete() {
    let h = Harness::start(target(echo).await, None).await;
    let mut streams = JoinSet::new();
    for i in 0..200 {
        let conn = h.conn.clone();
        streams.spawn(async move {
            let (mut send, mut recv) = open_tcp_stream(&conn).await.unwrap();
            let msg = format!("stream {i}");
            send.write_all(msg.as_bytes()).await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(64).await.unwrap(), msg.as_bytes());
        });
    }

    within("200 streams", async {
        while let Some(done) = streams.join_next().await {
            done.unwrap();
        }
    })
    .await;
}
