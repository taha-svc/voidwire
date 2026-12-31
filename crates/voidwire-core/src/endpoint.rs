//! Endpoint construction with the v2 settings. Design: "Paths and privacy",
//! "Which local addresses become candidates" and "Transport settings" in
//! `docs/protocol-v2.md`.

use std::{net::SocketAddr, time::Duration};

use iroh::{
    RelayMap, RelayMode, SecretKey,
    endpoint::{
        BindOpts, Builder, InvalidSocketAddr, PortmapperConfig, QuicTransportConfig, VarInt,
        presets,
    },
    tls::CaTlsConfig,
};
use netwatch::interfaces::{IpNet, State};

/// ALPN of voidwire protocol v2.
pub const ALPN: &[u8] = b"voidwire/2";

/// Which local addresses the endpoint binds, and so offers as hole-punch
/// candidates (`--bind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindMode {
    /// IPv4 and IPv6 on every interface (`0.0.0.0` and `[::]`).
    All,
    /// IPv4 only on the default-route interface, IPv6 on `[::]`.
    Primary,
}

/// What differs between endpoints; [`builder`] fixes everything else.
#[derive(Debug, Clone)]
pub struct EndpointOptions {
    /// Relays from the link (client) or the home (server).
    pub relays: RelayMap,
    /// The endpoint's identity.
    pub secret_key: SecretKey,
    /// ALPNs the endpoint accepts: [`ALPN`] for a server, none for a client.
    pub alpns: Vec<Vec<u8>>,
    /// `--relay-only`: no IP transports, so no peer learns our addresses.
    /// Overrides `bind`.
    pub relay_only: bool,
    /// `--bind`.
    pub bind: BindMode,
    /// `--portmap`: ask the router for a port mapping (UPnP, PCP, NAT-PMP).
    pub portmap: bool,
    /// Roots for the relay's TLS certificate; `None` keeps iroh's default.
    pub ca_tls_config: Option<CaTlsConfig>,
}

/// Why `--bind primary` found no address to bind.
#[derive(Debug, thiserror::Error)]
pub enum PrimaryBindError {
    /// The OS reports no default route.
    #[error("--bind primary: no default route interface")]
    NoDefaultRoute,
    /// The default-route interface has no IPv4 address.
    #[error("--bind primary: default route interface {0} has no IPv4 address")]
    NoIpv4(String),
    /// iroh refused the address.
    #[error("--bind primary: {0}")]
    InvalidAddr(#[from] InvalidSocketAddr),
}

/// Returns an endpoint builder with the v2 settings. Callers add hooks and
/// call `bind`.
pub async fn builder(options: EndpointOptions) -> Result<Builder, PrimaryBindError> {
    // why: Minimal sets only the crypto provider, so no n0 relays and no
    // address lookup; peers find each other through our relays alone.
    let mut b = Builder::new(presets::Minimal)
        .secret_key(options.secret_key)
        .alpns(options.alpns)
        .relay_mode(RelayMode::Custom(options.relays))
        .transport_config(transport_config());
    if let Some(ca) = options.ca_tls_config {
        b = b.ca_tls_config(ca);
    }
    if !options.portmap {
        b = b.portmapper_config(PortmapperConfig::Disabled);
    }
    if options.relay_only {
        return Ok(b.clear_ip_transports());
    }
    match options.bind {
        BindMode::All => Ok(b),
        BindMode::Primary => bind_primary(b).await,
    }
}

/// Binds IPv4 to the default-route interface only, and IPv6 to `[::]`.
// why: with 0.0.0.0 iroh offers every interface (Docker bridges, VPNs) as a
// candidate. On [::] netwatch already drops link-local and unique local
// addresses, which is where those put theirs.
async fn bind_primary(b: Builder) -> Result<Builder, PrimaryBindError> {
    let state = State::new().await;
    let name = state
        .default_route_interface
        .ok_or(PrimaryBindError::NoDefaultRoute)?;
    let v4 = state
        .interfaces
        .get(&name)
        .and_then(|iface| {
            iface.addrs().find_map(|net| match net {
                IpNet::V4(net) => Some(net),
                IpNet::V6 { .. } => None,
            })
        })
        .ok_or(PrimaryBindError::NoIpv4(name))?;
    Ok(b.clear_ip_transports()
        .bind_addr_with_opts(
            SocketAddr::new(v4.addr().into(), 0),
            BindOpts::default()
                .set_prefix_len(v4.prefix_len())
                .set_is_default_route(true),
        )?
        .bind_addr_with_opts("[::]:0", BindOpts::default().set_is_required(false))?)
}

/// Path timers, stream limits and the receive window from "Transport settings".
fn transport_config() -> QuicTransportConfig {
    // why: the relay path is never abandoned while it is the last path, so
    // only this timeout notices a hard-killed peer (noq's default: 30 s); 15 s
    // still rides out a relay restart and its reconnect.
    QuicTransportConfig::builder()
        .max_idle_timeout(Some(VarInt::from_u32(15_000).into()))
        .default_path_max_idle_timeout(Duration::from_secs(5))
        .default_path_keep_alive_interval(Duration::from_secs(2))
        .keep_alive_interval(Duration::from_secs(2))
        .max_concurrent_bidi_streams(VarInt::from_u32(1024))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        // why: noq's default is unbounded, so one peer filling 1024 streams
        // of 1.25 MB each could make us buffer over a gigabyte.
        .receive_window(VarInt::from_u32(16 << 20))
        .build()
}
