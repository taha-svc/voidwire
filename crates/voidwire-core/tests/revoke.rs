//! Tests for revoking live devices (`voidwire_core::revoke`), against an
//! in-process relay.

use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError};
use iroh::{Endpoint, EndpointAddr, SecretKey, test_utils::run_relay_server, tls::CaTlsConfig};
use voidwire_core::control::{ControlMessage, read_frame, write_frame};
use voidwire_core::endpoint::{ALPN, BindMode, EndpointOptions, builder};
use voidwire_core::enroll::{device_id, enrollment_key, sign_enroll};
use voidwire_core::home::load_or_create_server_key;
use voidwire_core::link::RelayEntry;
use voidwire_core::server::{Server, ServerOptions, mint_link, store_path};
use voidwire_core::store::{Store, Tunnel};

/// Fails the test instead of hanging when `fut` takes over `secs` seconds.
async fn within<T>(what: &str, secs: u64, fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(secs), fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: no result within {secs} s"))
}

/// Opens the control stream, sends `msg` and reads the reply. Returns the
/// stream too, since dropping it would end the control stream.
async fn send_first(
    conn: &Connection,
    msg: &ControlMessage,
) -> (iroh::endpoint::SendStream, ControlMessage) {
    let (mut send, mut recv) = within("open control stream", 5, conn.open_bi())
        .await
        .unwrap();
    write_frame(&mut send, msg).await.unwrap();
    let reply = within("reply", 5, read_frame(&mut recv)).await.unwrap();
    (send, reply)
}

/// Waits up to `secs` for `conn` to close; returns the server's code and reason.
async fn closed_by_server(conn: &Connection, secs: u64) -> (u64, Vec<u8>) {
    match within("connection close", secs, conn.closed()).await {
        ConnectionError::ApplicationClosed(close) => {
            (close.error_code.into(), close.reason.to_vec())
        }
        other => panic!("not closed by the server: {other:?}"),
    }
}

#[tokio::test]
async fn revoke_from_another_handle_closes_the_device_and_its_reconnect_is_rejected() {
    let (relays, relay_url, _relay) = run_relay_server().await.unwrap();
    let home = tempfile::tempdir().unwrap();
    let server_id = load_or_create_server_key(home.path()).unwrap().public();
    let mut cli = Store::open(&store_path(home.path())).unwrap();
    let web = Tunnel {
        name: "web".into(),
        target_host: "127.0.0.1".into(),
        target_port: 3000,
        bandwidth: None,
    };
    cli.add_tunnel(&web).unwrap();
    let relay_entry = RelayEntry {
        url: relay_url.clone(),
        quic_port: 7842,
    };
    let ttl = Duration::from_secs(600);
    let link = mint_link(&mut cli, server_id, vec![relay_entry], "web", ttl, None).unwrap();
    let options = ServerOptions {
        bind: BindMode::All,
        // why: the in-process relay has a self-signed certificate.
        ca_tls_config: Some(CaTlsConfig::insecure_skip_verify()),
        ..ServerOptions::new(home.path().into(), relays.clone())
    };
    let server = Server::spawn(options).await.unwrap();
    within("server online", 5, server.endpoint().online()).await;
    let addr = EndpointAddr::new(server_id).with_relay_url(relay_url);
    let client = async |key: SecretKey| -> Endpoint {
        let options = EndpointOptions {
            relays: relays.clone(),
            secret_key: key,
            alpns: vec![],
            relay_only: false,
            bind: BindMode::All,
            portmap: false,
            ca_tls_config: Some(CaTlsConfig::insecure_skip_verify()),
        };
        let client = builder(options).await.unwrap().bind().await.unwrap();
        within("client online", 5, client.online()).await;
        client
    };

    // Enroll a device through the link, then connect it and get `ready`.
    let pairing = SecretKey::generate();
    let enrollment = enrollment_key(&link.code, &server_id);
    let sig = sign_enroll(&pairing, &server_id, "web", &enrollment.public());
    let enroll = ControlMessage::Enroll {
        v: 2,
        tunnel: "web".into(),
        key: pairing.public(),
        sig,
        label: None,
    };
    let enroller = client(enrollment).await;
    let conn = within("connect", 5, enroller.connect(addr.clone(), ALPN))
        .await
        .unwrap();
    let (_control, reply) = send_first(&conn, &enroll).await;
    assert_eq!(reply, ControlMessage::Enrolled);
    let device = client(pairing.clone()).await;
    let conn = within("connect", 5, device.connect(addr.clone(), ALPN))
        .await
        .unwrap();
    let hello = ControlMessage::Hello {
        v: 2,
        tunnel: "web".into(),
    };
    let (_control, reply) = send_first(&conn, &hello).await;
    assert!(matches!(reply, ControlMessage::Ready { .. }), "{reply:?}");

    // `voidwire revoke` in another process: its own store handle.
    cli.revoke("web", &device_id(&pairing.public())).unwrap();

    // why: literals from the design: close code 2 is "revoked", within about 2 s.
    let (code, reason) = closed_by_server(&conn, 2).await;
    assert_eq!((code, reason.as_slice()), (2, &b"revoked"[..]));
    // The hook rejects the reconnect with code 1 before any message: had it
    // accepted, the server would wait the 10 s hello timeout and close with 3.
    let again = within("reconnect", 5, device.connect(addr, ALPN))
        .await
        .unwrap();
    assert_eq!(closed_by_server(&again, 5).await.0, 1);
}
