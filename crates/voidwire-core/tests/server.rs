//! Tests for `voidwire_core::server`: the accept loop and the control stream,
//! against an in-process relay.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::{Connection, ConnectionError, ReadError, RecvStream, SendStream, VarInt};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMap, RelayUrl, SecretKey, TransportAddr,
    test_utils::run_relay_server, tls::CaTlsConfig,
};
use voidwire_core::control::{ControlMessage, read_frame, write_frame};
use voidwire_core::endpoint::{ALPN, BindMode, EndpointOptions, builder};
use voidwire_core::enroll::{device_id, enrollment_key, sign_enroll};
use voidwire_core::home::{
    load_old_server_key, load_or_create_server_key, lock_key_exclusive, rotate_server_key,
};
use voidwire_core::link::{Link, RelayEntry, relay_entries};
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

    /// Connects `client` to `target` knowing only its id and the relay.
    async fn dial_id(&self, client: &Endpoint, target: EndpointId) -> Connection {
        let addr = EndpointAddr::new(target).with_relay_url(self.relay_url.clone());
        within("connect", client.connect(addr, ALPN)).await.unwrap()
    }

    /// Connects `client` knowing only the server id and relay, as from a link.
    async fn dial(&self, client: &Endpoint) -> Connection {
        self.dial_id(client, self.server.endpoint().id()).await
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

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Polls `cond` until it returns `true`, failing after `limit`.
async fn wait_for(what: &str, limit: Duration, mut cond: impl FnMut() -> bool) {
    tokio::time::timeout(limit, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: condition not met within {limit:?}"));
}

/// Dials `target` repeatedly until admission stops rejecting `client` in
/// `after_handshake`, returning the accepted connection.
async fn dial_admitted(h: &Harness, client: &Endpoint, target: EndpointId) -> Connection {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let conn = h.dial_id(client, target).await;
            if tokio::time::timeout(Duration::from_millis(200), conn.closed())
                .await
                .is_err()
            {
                return conn;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("client was not admitted within 5 s")
}

/// Rotates the server key on disk and records it in the store.
fn rotate_key(
    h: &Harness,
    keep_old: bool,
    grace_until: Option<i64>,
    revoke_devices: bool,
) -> (EndpointId, EndpointId) {
    let lock = lock_key_exclusive(h.home.path()).unwrap();
    let (old_key, new_key) = rotate_server_key(h.home.path(), keep_old, &lock).unwrap();
    let (old_id, new_id) = (old_key.public(), new_key.public());
    h.store()
        .record_key_rotation(&old_id, &new_id, grace_until, revoke_devices)
        .unwrap();
    (old_id, new_id)
}

fn server_options(home: std::path::PathBuf, relays: RelayMap) -> ServerOptions {
    ServerOptions {
        bind: BindMode::All,
        ca_tls_config: Some(CaTlsConfig::insecure_skip_verify()),
        ..ServerOptions::new(home, relays)
    }
}

#[tokio::test]
async fn hot_rotation_with_grace_moves_live_and_offline_clients_and_cancels_links() {
    let h = Harness::start().await;
    let device = h.enroll_device().await;
    let extra_link = mint_link(
        &mut h.store(),
        h.server.endpoint().id(),
        relay_entries(&h.relays),
        "web",
        Duration::from_secs(600),
        Some("tablet".into()),
    )
    .unwrap();
    let extra_enroll_key = enrollment_key(&extra_link.code, &extra_link.server);
    let extra_client = h.client(extra_enroll_key).await;
    let probe = dial_admitted(&h, &extra_client, h.server.endpoint().id()).await;
    probe.close(VarInt::from_u32(0), b"done");

    let dev_client = h.client(device.clone()).await;
    let live = h.dial(&dev_client).await;
    let (_control, reply) = send_first(&live, &hello("web")).await;
    assert!(matches!(reply, ControlMessage::Ready { .. }), "{reply:?}");

    let (old_id, new_id) = rotate_key(&h, true, Some(now_secs() + 60), false);

    // why: literal from the design: close code 5 is "moved".
    assert_eq!(close_code(&live).await, 5);
    wait_for(
        "new primary and grace active",
        Duration::from_secs(5),
        || {
            h.server.endpoint().id() == new_id
                && h.server.grace_endpoint().map(|e| e.id()) == Some(old_id)
        },
    )
    .await;
    let grace = h.server.grace_endpoint().unwrap();
    within("grace online", grace.online()).await;

    // Pinned device gets Ready on the new primary.
    let on_new = h.dial_id(&dev_client, new_id).await;
    let (_control, reply) = send_first(&on_new, &hello("web")).await;
    assert!(matches!(reply, ControlMessage::Ready { .. }), "{reply:?}");

    // Offline pinned device gets Moved on the grace endpoint and close code 5.
    let on_grace = h.dial_id(&dev_client, old_id).await;
    let (_control, reply) = send_first(&on_grace, &hello("web")).await;
    assert_eq!(
        reply,
        ControlMessage::Moved {
            server: new_id,
            relays: relay_entries(&h.relays),
        }
    );
    assert_eq!(close_code(&on_grace).await, 5);

    // Cancelled unused link is rejected on both endpoints.
    let on_new = h.dial_id(&extra_client, new_id).await;
    assert_eq!(close_code(&on_new).await, 1);
    let on_grace = h.dial_id(&extra_client, old_id).await;
    assert_eq!(close_code(&on_grace).await, 1);

    // New link minted for the new server id enrolls cleanly on the new primary.
    let new_link = mint_link(
        &mut h.store(),
        new_id,
        relay_entries(&h.relays),
        "web",
        Duration::from_secs(600),
        Some("phone".into()),
    )
    .unwrap();
    let new_enroll_key = enrollment_key(&new_link.code, &new_id);
    let new_device = SecretKey::generate();
    let enroll_client = h.client(new_enroll_key.clone()).await;
    let conn = dial_admitted(&h, &enroll_client, new_id).await;
    let sig = sign_enroll(&new_device, &new_id, "web", &new_enroll_key.public());
    let enroll = ControlMessage::Enroll {
        v: 2,
        tunnel: "web".into(),
        key: new_device.public(),
        sig,
        label: None,
    };
    let (_control, reply) = send_first(&conn, &enroll).await;
    assert_eq!(reply, ControlMessage::Enrolled);
}

#[tokio::test]
async fn grace_endpoint_rejects_unauthorized_and_leaks_no_server_ip() {
    let h = Harness::start().await;
    let device = h.enroll_device().await;
    let revoked_link = mint_link(
        &mut h.store(),
        h.server.endpoint().id(),
        relay_entries(&h.relays),
        "web",
        Duration::from_secs(600),
        Some("old-laptop".into()),
    )
    .unwrap();
    let revoked_enroll_key = enrollment_key(&revoked_link.code, &revoked_link.server);
    let revoked_device = SecretKey::generate();
    {
        let client = h.client(revoked_enroll_key.clone()).await;
        let conn = dial_admitted(&h, &client, h.server.endpoint().id()).await;
        let sig = sign_enroll(
            &revoked_device,
            &h.link.server,
            "web",
            &revoked_enroll_key.public(),
        );
        let enroll = ControlMessage::Enroll {
            v: 2,
            tunnel: "web".into(),
            key: revoked_device.public(),
            sig,
            label: None,
        };
        let (_control, reply) = send_first(&conn, &enroll).await;
        assert_eq!(reply, ControlMessage::Enrolled);
    }

    let (old_id, new_id) = rotate_key(&h, true, Some(now_secs() + 60), false);
    wait_for("grace active", Duration::from_secs(5), || {
        h.server.endpoint().id() == new_id
            && h.server.grace_endpoint().map(|e| e.id()) == Some(old_id)
    })
    .await;
    let grace = h.server.grace_endpoint().unwrap();
    within("grace online", grace.online()).await;

    // Mint a fresh enrollment key after rotation and revoke the second device.
    let fresh_link = mint_link(
        &mut h.store(),
        new_id,
        relay_entries(&h.relays),
        "web",
        Duration::from_secs(600),
        None,
    )
    .unwrap();
    let fresh_enroll_key = enrollment_key(&fresh_link.code, &new_id);
    h.store()
        .revoke("web", &device_id(&revoked_device.public()))
        .unwrap();

    // Wait until admission has synced both the fresh link and the revocation.
    let fresh_client = h.client(fresh_enroll_key).await;
    let probe = dial_admitted(&h, &fresh_client, new_id).await;
    probe.close(VarInt::from_u32(0), b"done");
    let revoked_client = h.client(revoked_device).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let c = h.dial_id(&revoked_client, new_id).await;
            if matches!(
                tokio::time::timeout(Duration::from_millis(200), c.closed()).await,
                Ok(ConnectionError::ApplicationClosed(close)) if u64::from(close.error_code) == 1
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("admission did not sync revocation within 5 s");

    // Stranger is rejected with code 1 and learns no server IP from grace.
    let stranger_client = h.client(SecretKey::generate()).await;
    let stranger_conn = h.dial_id(&stranger_client, old_id).await;
    assert_eq!(close_code(&stranger_conn).await, 1);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let learned: Vec<TransportAddr> = within("remote_info", stranger_client.remote_info(old_id))
        .await
        .into_iter()
        .flat_map(|info| info.into_addrs().map(|a| a.into_addr()))
        .collect();
    assert!(
        !learned.iter().any(|a| matches!(a, TransportAddr::Ip(_))),
        "{learned:?}"
    );

    // Live enrollment key and revoked device are rejected in after_handshake.
    let enroll_on_grace = h.dial_id(&fresh_client, old_id).await;
    assert_eq!(close_code(&enroll_on_grace).await, 1);
    let revoked_on_grace = h.dial_id(&revoked_client, old_id).await;
    assert_eq!(close_code(&revoked_on_grace).await, 1);

    // Pinned device naming wrong tunnel or wrong protocol version gets auth_failed.
    let dev_client = h.client(device).await;
    let wrong_tunnel = h.dial_id(&dev_client, old_id).await;
    let (_control, reply) = send_first(&wrong_tunnel, &hello("ssh")).await;
    assert_auth_failed(&wrong_tunnel, reply).await;

    let wrong_version = h.dial_id(&dev_client, old_id).await;
    let v3_hello = ControlMessage::Hello {
        v: 3,
        tunnel: "web".into(),
    };
    let (_control, reply) = send_first(&wrong_version, &v3_hello).await;
    assert_auth_failed(&wrong_version, reply).await;
}

#[tokio::test]
async fn cold_restart_resumes_active_grace_and_cleans_expired_old_key() {
    let h = Harness::start().await;
    let device = h.enroll_device().await;
    let (old_id, new_id) = rotate_key(&h, true, Some(now_secs() + 60), false);
    wait_for("grace active", Duration::from_secs(5), || {
        h.server.endpoint().id() == new_id
            && h.server.grace_endpoint().map(|e| e.id()) == Some(old_id)
    })
    .await;

    let Harness {
        server,
        relays,
        relay_url,
        home,
        _relay,
        ..
    } = h;
    within("shutdown", server.shutdown()).await;
    assert!(home.path().join("server.key.old").exists());

    // Respawn during active grace: grace endpoint resumes and sends Moved.
    let server = Server::spawn(server_options(home.path().into(), relays.clone()))
        .await
        .unwrap();
    within("server online", server.endpoint().online()).await;
    assert_eq!(server.endpoint().id(), new_id);
    let grace = server.grace_endpoint().expect("grace should resume");
    assert_eq!(grace.id(), old_id);
    within("grace online", grace.online()).await;

    let client = builder(EndpointOptions {
        relays: relays.clone(),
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
    let addr = EndpointAddr::new(old_id).with_relay_url(relay_url);
    let conn = within("connect grace", client.connect(addr, ALPN))
        .await
        .unwrap();
    let (_control, reply) = send_first(&conn, &hello("web")).await;
    assert_eq!(
        reply,
        ControlMessage::Moved {
            server: new_id,
            relays: relay_entries(&relays),
        }
    );
    assert_eq!(close_code(&conn).await, 5);

    // Shut down, expire grace_until, and respawn: grace stays off and old key is deleted.
    within("shutdown", server.shutdown()).await;
    assert!(home.path().join("server.key.old").exists());
    Store::open(&store_path(home.path()))
        .unwrap()
        .record_key_rotation(&old_id, &new_id, Some(now_secs() - 1), false)
        .unwrap();

    let server = Server::spawn(server_options(home.path().into(), relays))
        .await
        .unwrap();
    assert!(server.grace_endpoint().is_none());
    assert!(!home.path().join("server.key.old").exists());
    within("shutdown", server.shutdown()).await;
}

#[tokio::test]
async fn natural_grace_expiry_stops_grace_endpoint_and_deletes_old_key() {
    let h = Harness::start().await;
    let (old_id, new_id) = rotate_key(&h, true, Some(now_secs() + 2), false);
    wait_for("grace active", Duration::from_secs(5), || {
        h.server.endpoint().id() == new_id
            && h.server.grace_endpoint().map(|e| e.id()) == Some(old_id)
    })
    .await;
    assert!(h.home.path().join("server.key.old").exists());

    wait_for("grace expired", Duration::from_secs(5), || {
        h.server.grace_endpoint().is_none() && !h.home.path().join("server.key.old").exists()
    })
    .await;
}

#[tokio::test]
async fn immediate_cutover_with_revoke_devices_starts_no_grace_and_rejects_old_devices() {
    let h = Harness::start().await;
    let device = h.enroll_device().await;
    let dev_client = h.client(device).await;
    let live = h.dial(&dev_client).await;
    let (_control, reply) = send_first(&live, &hello("web")).await;
    assert!(matches!(reply, ControlMessage::Ready { .. }), "{reply:?}");

    let (_old_id, new_id) = rotate_key(&h, false, None, true);

    // why: admission refreshes before the new primary comes online, so either
    // the revoke watcher (code 2 "revoked") or the rotation teardown (code 4
    // "shutting down") may close the live connection first — never code 5 "moved".
    let code = close_code(&live).await;
    assert!(
        matches!(code, 2 | 4),
        "expected code 2 (revoked) or 4 (shutting down), got {code}"
    );
    wait_for("new primary active", Duration::from_secs(5), || {
        h.server.endpoint().id() == new_id
    })
    .await;
    assert!(h.server.grace_endpoint().is_none());
    assert!(!h.home.path().join("server.key.old").exists());

    let on_new = h.dial_id(&dev_client, new_id).await;
    assert_eq!(close_code(&on_new).await, 1);
}

#[tokio::test]
async fn double_rotation_replaces_first_grace_endpoint() {
    let h = Harness::start().await;
    let device = h.enroll_device().await;

    let (id_a, id_b) = rotate_key(&h, true, Some(now_secs() + 60), false);
    wait_for("first rotation active", Duration::from_secs(5), || {
        h.server.endpoint().id() == id_b && h.server.grace_endpoint().map(|e| e.id()) == Some(id_a)
    })
    .await;

    let (prev_b, id_c) = rotate_key(&h, true, Some(now_secs() + 60), false);
    assert_eq!(prev_b, id_b);
    wait_for("second rotation active", Duration::from_secs(5), || {
        h.server.endpoint().id() == id_c && h.server.grace_endpoint().map(|e| e.id()) == Some(id_b)
    })
    .await;

    let grace = h.server.grace_endpoint().unwrap();
    within("grace B online", grace.online()).await;
    let dev_client = h.client(device).await;
    let on_grace = h.dial_id(&dev_client, id_b).await;
    let (_control, reply) = send_first(&on_grace, &hello("web")).await;
    assert_eq!(
        reply,
        ControlMessage::Moved {
            server: id_c,
            relays: relay_entries(&h.relays),
        }
    );
    assert_eq!(close_code(&on_grace).await, 5);
    assert_eq!(
        load_old_server_key(h.home.path())
            .unwrap()
            .unwrap()
            .public(),
        id_b
    );
}

#[tokio::test]
async fn end_key_rotation_grace_stops_grace_endpoint_and_deletes_old_key() {
    let h = Harness::start().await;
    let (old_id, new_id) = rotate_key(&h, true, Some(now_secs() + 60), false);
    wait_for("grace active", Duration::from_secs(5), || {
        h.server.endpoint().id() == new_id
            && h.server.grace_endpoint().map(|e| e.id()) == Some(old_id)
    })
    .await;
    assert!(h.home.path().join("server.key.old").exists());

    assert_eq!(h.store().end_key_rotation_grace().unwrap(), Some(old_id));
    wait_for("grace ended", Duration::from_secs(3), || {
        h.server.grace_endpoint().is_none() && !h.home.path().join("server.key.old").exists()
    })
    .await;
}
