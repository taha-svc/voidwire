//! Tests for `voidwire_core::endpoint`: the v2 settings, read back from the
//! builder, and endpoints bound against an in-process relay.

use std::net::IpAddr;

use iroh::{
    Endpoint, EndpointAddr, RelayConfig, RelayMap, SecretKey, test_utils::run_relay_server,
    tls::CaTlsConfig,
};
use netwatch::interfaces::{IpNet, State};
use voidwire_core::endpoint::{ALPN, BindMode, EndpointOptions, builder};

fn options(relays: RelayMap) -> EndpointOptions {
    EndpointOptions {
        relays,
        secret_key: SecretKey::generate(),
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
    endpoint.online().await;
    endpoint
}

fn example_relays() -> RelayMap {
    RelayConfig::new("https://relay.example".parse().unwrap(), None).into()
}

// why: iroh's Builder keeps its fields private; its Debug output is the only
// way to read the settings back before binding.
#[tokio::test]
async fn builder_has_v2_transport_and_privacy_settings() {
    let b = builder(options(example_relays())).await.unwrap();
    let settings = format!("{b:?}");
    for want in [
        "max_concurrent_bidi_streams: 1024,",
        "max_concurrent_uni_streams: 0,",
        // why: 16 MiB; the leading space keeps stream_receive_window out.
        " receive_window: 16777216,",
        "max_idle_timeout: Some(15000),",
        "default_path_max_idle_timeout: Some(5s)",
        "default_path_keep_alive_interval: Some(2s)",
        " keep_alive_interval: Some(2s)",
        "address_lookup: []",
        "portmapper_config: Disabled",
        "https://relay.example",
    ] {
        assert!(settings.contains(want), "{want:?} not in {settings}");
    }
}

#[tokio::test]
async fn client_connects_to_server_through_the_relay() {
    let (relays, relay_url, _relay) = run_relay_server().await.unwrap();
    let server = bind_online(EndpointOptions {
        alpns: vec![ALPN.to_vec()],
        ..options(relays.clone())
    })
    .await;
    let client = bind_online(options(relays)).await;
    // why: only the server id and relay, as a link gives them; no IP address.
    let server_addr = EndpointAddr::new(server.id()).with_relay_url(relay_url);

    let accepted = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        (conn.remote_id(), server)
    });
    let conn = client.connect(server_addr.clone(), ALPN).await.unwrap();
    let (seen_by_server, _server) = accepted.await.unwrap();

    assert_eq!(conn.remote_id(), server_addr.id);
    assert_eq!(conn.alpn(), b"voidwire/2");
    assert_eq!(seen_by_server, client.id());
}

#[tokio::test]
async fn relay_only_endpoint_advertises_no_ip_address() {
    let (relays, relay_url, _relay) = run_relay_server().await.unwrap();
    let endpoint = bind_online(EndpointOptions {
        relay_only: true,
        ..options(relays)
    })
    .await;

    let addr = endpoint.addr();
    assert_eq!(addr.ip_addrs().count(), 0, "{addr:?}");
    assert_eq!(addr.relay_urls().collect::<Vec<_>>(), [&relay_url]);
}

#[tokio::test]
async fn primary_endpoint_advertises_only_default_route_ipv4_addresses() {
    let (relays, _relay_url, _relay) = run_relay_server().await.unwrap();
    let endpoint = bind_online(EndpointOptions {
        bind: BindMode::Primary,
        ..options(relays)
    })
    .await;
    let state = State::new().await;
    let default_iface = &state.interfaces[state.default_route_interface.as_ref().unwrap()];
    let default_v4: Vec<IpAddr> = default_iface
        .addrs()
        .filter(|net| matches!(net, IpNet::V4(_)))
        .map(|net| net.addr())
        .collect();

    // why: the relay runs on loopback, so the address it observes (the
    // "public" one) is the bound LAN address itself.
    let addr = endpoint.addr();
    let advertised_v4: Vec<IpAddr> = addr
        .ip_addrs()
        .map(|a| a.ip())
        .filter(IpAddr::is_ipv4)
        .collect();
    assert!(!advertised_v4.is_empty(), "{addr:?}");
    assert!(
        advertised_v4.iter().all(|ip| default_v4.contains(ip)),
        "{addr:?} has IPv4 addresses outside {default_v4:?}"
    );
}
