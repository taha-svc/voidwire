//! Tests for `voidwire_core::server`: the accept loop and the control stream,
//! against an in-process relay.

use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, ReadError, RecvStream, SendStream, VarInt};
use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayUrl, SecretKey, test_utils::run_relay_server,
    tls::CaTlsConfig,
};
use voidwire_core::control::{ControlMessage, read_frame, write_frame};
use voidwire_core::endpoint::{ALPN, BindMode, EndpointOptions, builder};
use voidwire_core::enroll::{enrollment_key, sign_enroll};
use voidwire_core::home::load_or_create_server_key;
use voidwire_core::link::{Link, RelayEntry};
use voidwire_core::server::{Server, ServerOptions, mint_link, store_path};
use voidwire_core::store::{Store, Tunnel};

/// Fails the test instead of hanging when `fut` takes over 5 s.
async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: no result within 5 s"))
}

/// A relay, and a server on a fresh home with tunnels `web` (capped at
/// 2 MiB/s) and `ssh`, and one link for `web` labelled `laptop`.
struct Harness {
    server: Server,
    link: Link,
    relays: RelayMap,
    relay_url: RelayUrl,
    home: tempfile::TempDir,
    _relay: iroh_relay::server::Server,
}

impl Harness {
    async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    /// Starts with `tweak` applied to the server options.
    async fn start_with(tweak: impl FnOnce(&mut ServerOptions)) -> Self {
        let (relays, relay_url, relay) = run_relay_server().await.unwrap();
        let home = tempfile::tempdir().unwrap();
        let server_id = load_or_create_server_key(home.path()).unwrap().public();
        let mut store = Store::open(&store_path(home.path())).unwrap();
        for (name, bandwidth) in [("web", Some(2_097_152)), ("ssh", None)] {
            let tunnel = Tunnel {
                name: name.into(),
                target_host: "127.0.0.1".into(),
                target_port: 3000,
                bandwidth,
            };
            store.add_tunnel(&tunnel).unwrap();
        }
        // why: minted before the server starts, so its admission loads the key
        // at once instead of on the watcher's next reload.
        let relay_entry = RelayEntry {
            url: relay_url.clone(),
            quic_port: 7842,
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

        let mut options = ServerOptions {
            bind: BindMode::All,
            // why: the in-process relay has a self-signed certificate.
            ca_tls_config: Some(CaTlsConfig::insecure_skip_verify()),
            ..ServerOptions::new(home.path().into(), relays.clone())
        };
        tweak(&mut options);
        let server = Server::spawn(options).await.unwrap();
        within("server online", server.endpoint().online()).await;
        Self {
            server,
            link,
            relays,
            relay_url,
            home,
            _relay: relay,
        }
    }

    fn store(&self) -> Store {
        Store::open(&store_path(self.home.path())).unwrap()
    }

    /// A client endpoint with `key`, online at the relay.
    async fn client(&self, key: SecretKey) -> Endpoint {
        let options = EndpointOptions {
            relays: self.relays.clone(),
            secret_key: key,
            alpns: vec![],
            relay_only: false,
            bind: BindMode::All,
            portmap: false,
            ca_tls_config: Some(CaTlsConfig::insecure_skip_verify()),
        };
        let client = builder(options).await.unwrap().bind().await.unwrap();
        within("client online", client.online()).await;
        client
    }

    /// Connects `client` knowing only the server id and relay, as from a link.
    async fn dial(&self, client: &Endpoint) -> Connection {
        let addr =
            EndpointAddr::new(self.server.endpoint().id()).with_relay_url(self.relay_url.clone());
        within("connect", client.connect(addr, ALPN)).await.unwrap()
    }

    /// Connects with a fresh endpoint for `key`.
    async fn connect(&self, key: SecretKey) -> (Endpoint, Connection) {
        let client = self.client(key).await;
        let conn = self.dial(&client).await;
        (client, conn)
    }

    /// The link's enrollment key.
    fn enrollment_key(&self) -> SecretKey {
        enrollment_key(&self.link.code, &self.link.server)
    }

    /// An `enroll` for `tunnel` pinning `pairing`, signed by `pairing`.
    fn enroll(&self, pairing: &SecretKey, tunnel: &str) -> ControlMessage {
        let sig = sign_enroll(
            pairing,
            &self.link.server,
            tunnel,
            &self.enrollment_key().public(),
        );
        ControlMessage::Enroll {
            v: 2,
            tunnel: tunnel.into(),
            key: pairing.public(),
            sig,
            label: None,
        }
    }

    /// Enrolls a fresh pairing key for `web` through the link.
    async fn enroll_device(&self) -> SecretKey {
        let pairing = SecretKey::generate();
        let (_client, conn) = self.connect(self.enrollment_key()).await;
        let (_control, reply) = send_first(&conn, &self.enroll(&pairing, "web")).await;
        assert_eq!(reply, ControlMessage::Enrolled);
        pairing
    }
}

fn hello(tunnel: &str) -> ControlMessage {
    ControlMessage::Hello {
        v: 2,
        tunnel: tunnel.into(),
    }
}

/// Opens the control stream, sends `msg` and reads the reply.
async fn send_first(
    conn: &Connection,
    msg: &ControlMessage,
) -> ((SendStream, RecvStream), ControlMessage) {
    let (mut send, mut recv) = within("open control stream", conn.open_bi()).await.unwrap();
    write_frame(&mut send, msg).await.unwrap();
    let reply = within("reply", read_frame(&mut recv)).await.unwrap();
    ((send, recv), reply)
}

/// Waits for `conn` to close and returns the server's close code.
async fn close_code(conn: &Connection) -> u64 {
    match within("connection close", conn.closed()).await {
        ConnectionError::ApplicationClosed(close) => close.error_code.into(),
        other => panic!("not closed by the server: {other:?}"),
    }
}

#[tokio::test]
async fn enroll_then_hello_gives_ready() {
    let h = Harness::start().await;
    assert_eq!(h.link.server, h.server.endpoint().id());
    assert_eq!(h.link.tunnel, "web");
    assert_eq!(h.link.label.as_deref(), Some("laptop"));
    let pairing = SecretKey::generate();

    let (_client, conn) = h.connect(h.enrollment_key()).await;
    let (_control, reply) = send_first(&conn, &h.enroll(&pairing, "web")).await;
    assert_eq!(reply, ControlMessage::Enrolled);
    // why: literals from the design: close code 0 is "done".
    assert_eq!(close_code(&conn).await, 0);
    let devices = h.store().devices("web").unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].key, pairing.public());
    assert_eq!(devices[0].label.as_deref(), Some("laptop"));

    let (_client, conn) = h.connect(pairing).await;
    let (_control, reply) = send_first(&conn, &hello("web")).await;
    assert_eq!(
        reply,
        ControlMessage::Ready {
            v: 2,
            tunnel: "web".into(),
            bandwidth: Some(2_097_152),
            max_streams: 1024,
        }
    );
    assert_eq!(conn.close_reason(), None);
}

/// Sends `msg`'s frame but its last byte on a new control stream, then checks
/// that a data stream opened now is reset with code 3 (tunnel closing). The
/// reset also shows the server accepted the connection and waits for the
/// first message. Returns the control stream and the byte held back.
async fn start_first(conn: &Connection, msg: &ControlMessage) -> (SendStream, RecvStream, u8) {
    let mut frame = Vec::new();
    write_frame(&mut frame, msg).await.unwrap();
    let last = frame.pop().unwrap();
    let (mut send, recv) = within("open control stream", conn.open_bi()).await.unwrap();
    send.write_all(&frame).await.unwrap();
    let (mut data_send, mut data_recv) = within("open data stream", conn.open_bi()).await.unwrap();
    // why: a stream reaches the server only once it carries a byte; 0x01 is TCP.
    data_send.write_all(&[0x01]).await.unwrap();
    let read = within("data stream reset", data_recv.read(&mut [0; 1])).await;
    assert!(
        matches!(read, Err(ReadError::Reset(code)) if code == VarInt::from_u32(3)),
        "{read:?}"
    );
    (send, recv, last)
}

#[tokio::test]
async fn data_stream_before_ready_is_reset() {
    let h = Harness::start().await;
    let device = h.enroll_device().await;
    let (_client, conn) = h.connect(device).await;

    let (mut send, mut recv, last) = start_first(&conn, &hello("web")).await;

    send.write_all(&[last]).await.unwrap();
    let reply = within("ready", read_frame(&mut recv)).await.unwrap();
    assert!(matches!(reply, ControlMessage::Ready { .. }), "{reply:?}");
}

/// Checks `reply` is the generic `auth_failed` and `conn` then closes with code 1.
async fn assert_auth_failed(conn: &Connection, reply: ControlMessage) {
    let auth_failed = ControlMessage::Error {
        code: "auth_failed".into(),
    };
    assert_eq!(reply, auth_failed);
    // why: literal from the design: close code 1 is "auth failed".
    assert_eq!(close_code(conn).await, 1);
}

#[tokio::test]
async fn used_enrollment_key_gets_auth_failed() {
    let h = Harness::start().await;
    // Both connections are admitted while the key is live; the first enrolls.
    let client = h.client(h.enrollment_key()).await;
    let first = h.dial(&client).await;
    let second = h.dial(&client).await;
    let late = SecretKey::generate();
    let (mut send, mut recv, last) = start_first(&second, &h.enroll(&late, "web")).await;
    let (_control, reply) = send_first(&first, &h.enroll(&SecretKey::generate(), "web")).await;
    assert_eq!(reply, ControlMessage::Enrolled);

    send.write_all(&[last]).await.unwrap();
    let reply = within("reply", read_frame(&mut recv)).await.unwrap();
    assert_auth_failed(&second, reply).await;
    let devices = h.store().devices("web").unwrap();
    assert!(devices.iter().all(|d| d.key != late.public()));

    // A new connection with the used key is rejected in the handshake hook.
    let again = h.dial(&client).await;
    assert_eq!(close_code(&again).await, 1);
}

#[tokio::test]
async fn enrollment_key_for_another_tunnel_gets_auth_failed() {
    let h = Harness::start().await;
    let (_client, conn) = h.connect(h.enrollment_key()).await;

    // The link is for `web`; the request names `ssh`, correctly signed.
    let (_control, reply) = send_first(&conn, &h.enroll(&SecretKey::generate(), "ssh")).await;

    assert_auth_failed(&conn, reply).await;
    let store = h.store();
    assert!(store.devices("ssh").unwrap().is_empty());
    assert!(store.devices("web").unwrap().is_empty());
}

#[tokio::test]
async fn bad_signature_gets_auth_failed() {
    let h = Harness::start().await;
    let pairing = SecretKey::generate();
    let ControlMessage::Enroll { sig: for_ssh, .. } = h.enroll(&pairing, "ssh") else {
        unreachable!()
    };
    let ControlMessage::Enroll { sig: by_other, .. } = h.enroll(&SecretKey::generate(), "web")
    else {
        unreachable!()
    };

    for sig in [for_ssh, by_other] {
        let (_client, conn) = h.connect(h.enrollment_key()).await;
        let enroll = ControlMessage::Enroll {
            v: 2,
            tunnel: "web".into(),
            key: pairing.public(),
            sig,
            label: None,
        };
        let (_control, reply) = send_first(&conn, &enroll).await;
        assert_auth_failed(&conn, reply).await;
    }
    assert!(h.store().devices("web").unwrap().is_empty());
}

#[tokio::test]
async fn enrollment_key_cannot_pin_itself() {
    let h = Harness::start().await;
    let (_client, conn) = h.connect(h.enrollment_key()).await;

    let (_control, reply) = send_first(&conn, &h.enroll(&h.enrollment_key(), "web")).await;

    assert_auth_failed(&conn, reply).await;
    assert!(h.store().devices("web").unwrap().is_empty());
}

#[tokio::test]
async fn pinned_key_naming_another_tunnel_gets_auth_failed() {
    let h = Harness::start().await;
    let device = h.enroll_device().await;
    let (_client, conn) = h.connect(device).await;

    let (_control, reply) = send_first(&conn, &hello("ssh")).await;

    assert_auth_failed(&conn, reply).await;
}

#[tokio::test]
async fn wrong_version_or_message_type_gets_auth_failed() {
    let h = Harness::start().await;
    let mut v3_enroll = h.enroll(&SecretKey::generate(), "web");
    let ControlMessage::Enroll { v, .. } = &mut v3_enroll else {
        unreachable!()
    };
    *v = 3;
    let v3_hello = ControlMessage::Hello {
        v: 3,
        tunnel: "web".into(),
    };
    // why: the enrollment key's cases come first, while the key is still live.
    for msg in [v3_enroll, hello("web")] {
        let (_client, conn) = h.connect(h.enrollment_key()).await;
        let (_control, reply) = send_first(&conn, &msg).await;
        assert_auth_failed(&conn, reply).await;
    }
    let device = h.enroll_device().await;
    for msg in [v3_hello, h.enroll(&SecretKey::generate(), "web")] {
        let (_client, conn) = h.connect(device.clone()).await;
        let (_control, reply) = send_first(&conn, &msg).await;
        assert_auth_failed(&conn, reply).await;
    }
    assert_eq!(h.store().devices("web").unwrap().len(), 1);
}

#[tokio::test]
async fn no_hello_within_timeout_closes_the_connection() {
    let timeout = Duration::from_millis(500);
    let h = Harness::start_with(|o| o.hello_timeout = timeout).await;
    let client = h.client(h.enrollment_key()).await;

    // Nothing at all, then a control stream with half a length prefix.
    let silent = h.dial(&client).await;
    let started = tokio::time::Instant::now();
    let partial = h.dial(&client).await;
    let (mut send, _recv) = partial.open_bi().await.unwrap();
    send.write_all(&[0, 0]).await.unwrap();

    for conn in [silent, partial] {
        // why: literal from the design: close code 3 is "protocol error".
        assert_eq!(close_code(&conn).await, 3);
    }
    assert!(started.elapsed() >= timeout, "{:?}", started.elapsed());
}

#[tokio::test]
async fn malformed_first_frame_closes_with_protocol_error() {
    let h = Harness::start().await;
    let (_client, conn) = h.connect(h.enrollment_key()).await;

    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(b"\0\0\0\x08not json").await.unwrap();

    assert_eq!(close_code(&conn).await, 3);
}

#[tokio::test]
async fn connection_past_max_pending_closes_the_oldest_pending_one() {
    let h = Harness::start_with(|o| o.max_pending = 2).await;
    let client = h.client(h.enroll_device().await).await;
    // A ready connection is no longer pending.
    let ready = h.dial(&client).await;
    let (_control, reply) = send_first(&ready, &hello("web")).await;
    assert!(matches!(reply, ControlMessage::Ready { .. }), "{reply:?}");

    let mut pending = Vec::new();
    for _ in 0..3 {
        let conn = h.dial(&client).await;
        let control = start_first(&conn, &hello("web")).await;
        pending.push((conn, control));
    }

    // why: kept, since dropping its control stream would end the frame early.
    let (oldest, _oldest_control) = pending.remove(0);
    assert_eq!(close_code(&oldest).await, 3);
    assert_eq!(ready.close_reason(), None);
    for (conn, (mut send, mut recv, last)) in pending {
        send.write_all(&[last]).await.unwrap();
        let reply = within("ready", read_frame(&mut recv)).await.unwrap();
        assert!(matches!(reply, ControlMessage::Ready { .. }), "{reply:?}");
        assert_eq!(conn.close_reason(), None);
    }
}

#[tokio::test]
async fn fifth_ready_connection_of_a_key_closes_its_oldest() {
    let h = Harness::start().await;
    let client = h.client(h.enroll_device().await).await;
    let mut ready = Vec::new();
    for _ in 0..5 {
        let conn = h.dial(&client).await;
        let (control, reply) = send_first(&conn, &hello("web")).await;
        assert!(matches!(reply, ControlMessage::Ready { .. }), "{reply:?}");
        ready.push((conn, control));
    }

    let (oldest, _oldest_control) = ready.remove(0);
    // why: literal from the design: close code 3 is "protocol error".
    assert_eq!(close_code(&oldest).await, 3);
    for (conn, _control) in &ready {
        assert_eq!(conn.close_reason(), None);
    }
}

#[test]
fn options_default_to_the_design() {
    let options = ServerOptions::new("home".into(), RelayMap::empty());
    // why: literals from the design: 10 s to send hello, at most 64 pending,
    // 10 s for a stream's kind byte and its dial, at most 256 target
    // connections per tunnel, `serve` binds primary, port mapping is off.
    assert_eq!(options.hello_timeout, Duration::from_secs(10));
    assert_eq!(options.max_pending, 64);
    assert_eq!(options.stream_start_timeout, Duration::from_secs(10));
    assert_eq!(options.max_target_connections, 256);
    assert_eq!(options.bind, BindMode::Primary);
    assert!(!options.relay_only && !options.portmap);
}

#[tokio::test]
async fn shutdown_closes_connections_with_code_4() {
    let h = Harness::start().await;
    let client = h.client(h.enroll_device().await).await;
    let ready = h.dial(&client).await;
    let (_control, reply) = send_first(&ready, &hello("web")).await;
    assert!(matches!(reply, ControlMessage::Ready { .. }), "{reply:?}");
    let pending = h.dial(&client).await;
    let _pending_control = start_first(&pending, &hello("web")).await;

    let Harness { server, .. } = h;
    within("shutdown", server.shutdown()).await;

    // why: literal from the design: close code 4 is "server shutting down".
    assert_eq!(close_code(&ready).await, 4);
    assert_eq!(close_code(&pending).await, 4);
}
