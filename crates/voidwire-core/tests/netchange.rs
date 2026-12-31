//! Tests for `voidwire_core::netchange`: when `--bind primary` rebuilds the
//! server endpoint, and the rebuild itself against an in-process relay.

use std::net::Ipv4Addr;
use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, SendStream};
use iroh::{EndpointAddr, SecretKey, test_utils::run_relay_server, tls::CaTlsConfig};
use netwatch::interfaces::State;
use voidwire_core::control::{ControlMessage, read_frame, write_frame};
use voidwire_core::endpoint::{ALPN, BindMode, EndpointOptions, builder};
use voidwire_core::netchange::{needs_rebuild, primary};
use voidwire_core::server::{Server, ServerOptions, store_path};
use voidwire_core::store::{Store, Tunnel};

/// Fails the test instead of hanging when `fut` takes over 5 s.
async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: no result within 5 s"))
}

/// Sends `hello` for `web` and reads the reply. Returns the control stream
/// too, since dropping it would end the control stream.
async fn hello(conn: &Connection) -> (SendStream, ControlMessage) {
    let (mut send, mut recv) = within("open control stream", conn.open_bi()).await.unwrap();
    let hello = ControlMessage::Hello {
        v: 2,
        tunnel: "web".into(),
    };
    write_frame(&mut send, &hello).await.unwrap();
    let reply = within("reply", read_frame(&mut recv)).await.unwrap();
    (send, reply)
}

/// netwatch's fake state with its one interface renamed to `name`, which holds
/// the default route.
fn default_route_on(name: &str) -> State {
    let mut state = State::fake();
    let iface = state.interfaces.remove("wifi0").unwrap();
    state.interfaces.insert(name.into(), iface);
    state.default_route_interface = Some(name.into());
    state
}

#[test]
fn primary_is_the_default_route_interface_and_its_first_ipv4_network() {
    // why: literals from netwatch's `State::fake`: wifi0 with 192.168.0.189/24.
    let wifi0 = ("wifi0".to_string(), Ipv4Addr::new(192, 168, 0, 189), 24);
    assert_eq!(primary(&State::fake()), Some(wifi0));
    let mut no_route = State::fake();
    no_route.default_route_interface = None;
    assert_eq!(primary(&no_route), None);
    let mut gone = State::fake();
    gone.interfaces.clear();
    assert_eq!(primary(&gone), None);
}

#[test]
fn a_new_default_route_interface_triggers_one_rebuild() {
    let bound = primary(&State::fake());
    let now = primary(&default_route_on("eth0"));
    assert!(needs_rebuild(bound.as_ref(), now.as_ref()));
    // After the rebuild the new interface is the bound one, so the next poll
    // of the same state rebuilds nothing.
    assert!(!needs_rebuild(now.as_ref(), now.as_ref()));
}

#[test]
fn a_renumbered_address_or_prefix_triggers_a_rebuild() {
    let bound = ("eth0".to_string(), Ipv4Addr::new(192, 168, 1, 10), 24);
    let renumbered = ("eth0".to_string(), Ipv4Addr::new(192, 168, 1, 77), 24);
    let new_prefix = ("eth0".to_string(), Ipv4Addr::new(192, 168, 1, 10), 16);
    assert!(needs_rebuild(Some(&bound), Some(&renumbered)));
    assert!(needs_rebuild(Some(&bound), Some(&new_prefix)));
}

#[test]
fn unrelated_changes_trigger_no_rebuild() {
    let bound = primary(&State::fake());
    let mut now = State::fake();
    let iface = now.interfaces["wifi0"].clone();
    now.interfaces.insert("docker0".into(), iface);
    now.have_v6 = false;
    now.is_expensive = true;
    assert!(!needs_rebuild(bound.as_ref(), primary(&now).as_ref()));
}

#[test]
fn losing_the_default_route_triggers_no_rebuild() {
    // why: with nothing to bind, the old endpoint is the best there is.
    let bound = primary(&State::fake());
    let mut now = State::fake();
    now.default_route_interface = None;
    assert!(!needs_rebuild(bound.as_ref(), primary(&now).as_ref()));
}

#[tokio::test]
async fn after_a_rebuild_the_same_server_id_gives_ready_and_old_connections_drop() {
    let (relays, relay_url, _relay) = run_relay_server().await.unwrap();
    let home = tempfile::tempdir().unwrap();
    let mut store = Store::open(&store_path(home.path())).unwrap();
    let web = Tunnel {
        name: "web".into(),
        target_host: "127.0.0.1".into(),
        target_port: 3000,
        bandwidth: None,
    };
    store.add_tunnel(&web).unwrap();
    // why: pinned before the server starts, so admission loads it at once.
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
        // why: the in-process relay has a self-signed certificate.
        ca_tls_config: Some(CaTlsConfig::insecure_skip_verify()),
        ..ServerOptions::new(home.path().into(), relays.clone())
    };
    let server = Server::spawn(options).await.unwrap();
    let id = server.endpoint().id();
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
    let addr = EndpointAddr::new(id).with_relay_url(relay_url);
    let before = within("connect", client.connect(addr.clone(), ALPN))
        .await
        .unwrap();
    let (_control, reply) = hello(&before).await;
    assert!(matches!(reply, ControlMessage::Ready { .. }), "{reply:?}");

    within("rebuild", server.rebuild_endpoint()).await.unwrap();

    assert_eq!(server.endpoint().id(), id);
    let closed = within("old connection closes", before.closed()).await;
    assert!(
        matches!(closed, ConnectionError::ApplicationClosed(_)),
        "{closed:?}"
    );
    within("server online again", server.endpoint().online()).await;
    let after = within("reconnect", client.connect(addr, ALPN))
        .await
        .unwrap();
    let (_control, reply) = hello(&after).await;
    assert!(matches!(reply, ControlMessage::Ready { .. }), "{reply:?}");
    client.close().await;
    server.shutdown().await;
}
