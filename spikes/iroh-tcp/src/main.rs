//! Spike: TCP tunnels over iroh QUIC with hole punching, using our own relay.
//!
//! Throwaway code to measure direct-connection success, time to direct,
//! throughput (direct vs relayed) and failover. Not production: the relay uses a
//! self-signed certificate and clients skip relay certificate checks.
//!
//!   relay   --host <ip> [--https-port 8443] [--quic-port 7842] [--rx-bps N]
//!   serve   --relay https://<ip>:8443 --target 127.0.0.1:PORT [--key FILE]
//!   connect --relay https://<ip>:8443 --server <endpoint-id> --listen 127.0.0.1:PORT
//!   sink    --listen 0.0.0.0:PORT          (target app: "UP n" / "DOWN n" test protocol)
//!   blast   --to 127.0.0.1:PORT --up|--down --mib N

use std::{
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    endpoint::{Connection, PathEvent, presets},
};
use iroh_relay::{
    RelayQuicConfig,
    server::{
        AllowAll, CertConfig, ClientRateLimit, QuicConfig, RelayConfig as RelayServerConfig,
        RelayUrls, Server, ServerConfig, TlsConfig,
    },
    tls::CaTlsConfig,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tracing::{info, warn};

const ALPN: &[u8] = b"voidwire-spike/0";

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Relay {
        /// Address clients use to reach the relay (put in the relay URL).
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 8443)]
        https_port: u16,
        #[arg(long, default_value_t = 7842)]
        quic_port: u16,
        /// Per-connection receive limit (bytes/s); unlimited if absent.
        #[arg(long)]
        rx_bps: Option<u32>,
    },
    Serve {
        #[arg(long)]
        relay: RelayUrl,
        #[arg(long, default_value_t = 7842)]
        relay_quic_port: u16,
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        key: Option<PathBuf>,
    },
    Connect {
        #[arg(long)]
        relay: RelayUrl,
        #[arg(long, default_value_t = 7842)]
        relay_quic_port: u16,
        #[arg(long)]
        server: EndpointId,
        #[arg(long)]
        listen: SocketAddr,
    },
    Sink {
        #[arg(long)]
        listen: SocketAddr,
    },
    /// Connect as an unenrolled stranger and report which server addresses we learn.
    Leak {
        #[arg(long)]
        relay: RelayUrl,
        #[arg(long, default_value_t = 7842)]
        relay_quic_port: u16,
        #[arg(long)]
        server: EndpointId,
        #[arg(long, default_value_t = 5000)]
        wait_ms: u64,
        /// ALPN to offer, e.g. voidwire/2 against a real voidwire serve.
        #[arg(long, default_value = "voidwire-spike/0")]
        alpn: String,
    },
    Blast {
        #[arg(long)]
        to: SocketAddr,
        #[arg(long)]
        down: bool,
        #[arg(long, default_value_t = 64)]
        mib: u64,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,iroh=warn,noq=warn,iroh_relay=warn,iroh_tcp_spike=info".into()),
        )
        .init();
    match Cli::parse().cmd {
        Cmd::Relay { host, https_port, quic_port, rx_bps } => relay(host, https_port, quic_port, rx_bps).await,
        Cmd::Serve { relay, relay_quic_port, target, key } => serve(relay, relay_quic_port, target, key).await,
        Cmd::Connect { relay, relay_quic_port, server, listen } => {
            connect(relay, relay_quic_port, server, listen).await
        }
        Cmd::Sink { listen } => sink(listen).await,
        Cmd::Leak { relay, relay_quic_port, server, wait_ms, alpn } => {
            leak(relay, relay_quic_port, server, wait_ms, alpn).await
        }
        Cmd::Blast { to, down, mib } => blast(to, down, mib).await,
    }
}

// ---------------------------------------------------------------- relay

async fn relay(host: String, https_port: u16, quic_port: u16, rx_bps: Option<u32>) -> Result<()> {
    let (_certs, server_tls) = iroh_relay::server::testing::self_signed_tls_certs_and_config();
    let https = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, https_port))?;
    let tls = TlsConfig::from_https_listener(https, CertConfig::Manual { server_config: server_tls })?;
    let url: RelayUrl = format!("https://{host}:{https_port}").parse()?;
    let mut relay = RelayServerConfig::new((Ipv4Addr::UNSPECIFIED, 0));
    relay.tls = Some(tls);
    relay.key_cache_capacity = Some(1024);
    relay.access = Arc::new(AllowAll);
    relay.relay_urls = Some(RelayUrls::new([url.clone()])?);
    if let Some(bps) = rx_bps {
        let mut limit = ClientRateLimit::new(NonZeroU32::new(bps).context("rx-bps > 0")?);
        limit.max_burst_bytes = NonZeroU32::new(bps);
        relay.limits.client_rx = Some(limit);
    }
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    config.quic = Some(QuicConfig::new((Ipv4Addr::UNSPECIFIED, quic_port)));
    let server = Server::spawn(config).await?;
    info!(
        %url,
        https = ?server.https_addr(),
        quic = ?server.quic_addr(),
        rx_bps = ?rx_bps,
        "relay up"
    );
    tokio::signal::ctrl_c().await?;
    server.shutdown().await.ok();
    Ok(())
}

// ---------------------------------------------------------------- endpoints

async fn endpoint(relay: RelayUrl, quic_port: u16, key: Option<SecretKey>, alpn: bool) -> Result<Endpoint> {
    // No n0 discovery, no n0 relays: only our relay, with QUIC address discovery.
    let map: RelayMap = RelayConfig::new(relay, Some(RelayQuicConfig::new(quic_port))).into();
    let mut b = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Custom(map))
        .ca_tls_config(CaTlsConfig::insecure_skip_verify());
    if let Some(k) = key {
        b = b.secret_key(k);
    }
    // SPIKE_PATH_IDLE_MS / SPIKE_PATH_KEEPALIVE_MS: tune how fast a dead path is dropped.
    let env_ms = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok()).map(Duration::from_millis);
    if let (Some(idle), Some(ka)) = (env_ms("SPIKE_PATH_IDLE_MS"), env_ms("SPIKE_PATH_KEEPALIVE_MS")) {
        info!(?idle, ?ka, "custom path timeouts");
        let cfg = iroh::endpoint::QuicTransportConfig::builder()
            .default_path_max_idle_timeout(idle)
            .default_path_keep_alive_interval(ka)
            .keep_alive_interval(ka)
            .build();
        b = b.transport_config(cfg);
    }
    if alpn {
        b = b.alpns(vec![ALPN.to_vec()]);
    }
    // SPIKE_REJECT=hook: reject every peer in after_handshake, the earliest point
    // where the peer's endpoint id is known.
    if alpn && std::env::var("SPIKE_REJECT").as_deref() == Ok("hook") {
        info!("rejecting every peer in after_handshake");
        b = b.hooks(RejectAll);
    }
    // SPIKE_BIND=primary: bind IPv4 only to the interface that holds the default route,
    // so Docker bridges, VPN tunnels and other interfaces never become hole-punch
    // candidates. IPv6 stays unspecified (netwatch already drops link-local and ULA).
    if std::env::var("SPIKE_BIND").as_deref() == Ok("primary") {
        b = bind_primary(b).await?;
    }
    // SPIKE_NO_PORTMAP: no UPnP/PCP/NAT-PMP, so only hole punching can open a direct path.
    if std::env::var("SPIKE_NO_PORTMAP").is_ok() {
        b = b.portmapper_config(iroh::endpoint::PortmapperConfig::Disabled);
    }
    // SPIKE_RELAY_ONLY: never open a direct path, so the peer never learns our IP.
    if std::env::var("SPIKE_RELAY_ONLY").is_ok() {
        info!("relay only: IP transports off");
        b = b.clear_ip_transports();
    }
    let ep = b.bind().await?;
    ep.online().await;
    // Give net_report a moment to learn our public address through QAD.
    tokio::time::sleep(Duration::from_millis(500)).await;
    info!(addr = ?ep.addr(), "endpoint online");
    Ok(ep)
}

async fn bind_primary(b: iroh::endpoint::Builder) -> Result<iroh::endpoint::Builder> {
    use iroh::endpoint::BindOpts;
    use netwatch::interfaces::{IpNet, State};
    let state = State::new().await;
    let name = state.default_route_interface.clone().context("no default route interface")?;
    let iface = state.interfaces.get(&name).context("default route interface vanished")?;
    let v4 = iface
        .addrs()
        .find_map(|n| match n {
            IpNet::V4(n) => Some(n),
            _ => None,
        })
        .context("default route interface has no IPv4 address")?;
    info!(interface = %name, addr = %v4, "binding IPv4 to the default route interface only");
    let b = b
        .clear_ip_transports()
        .bind_addr_with_opts(
            SocketAddr::new(std::net::IpAddr::V4(v4.addr()), 0),
            BindOpts::default().set_prefix_len(v4.prefix_len()).set_is_default_route(true),
        )?
        .bind_addr_with_opts("[::]:0", BindOpts::default().set_is_required(false))?;
    Ok(b)
}

fn load_key(path: Option<PathBuf>) -> Result<Option<SecretKey>> {
    let Some(path) = path else { return Ok(None) };
    if path.exists() {
        let bytes: [u8; 32] = std::fs::read(&path)?.try_into().map_err(|_| anyhow::anyhow!("bad key file"))?;
        return Ok(Some(SecretKey::from_bytes(&bytes)));
    }
    let key = SecretKey::generate();
    std::fs::write(&path, key.to_bytes())?;
    Ok(Some(key))
}

/// Log every change of the selected path, with the time since the connection started.
fn watch_paths(conn: Connection, started: Instant, side: &'static str) {
    tokio::spawn(async move {
        use futures_lite_stream::StreamExt as _;
        let mut events = conn.path_events();
        report_selected(&conn, started, side);
        while let Some(ev) = events.next().await {
            match ev {
                PathEvent::Selected { .. } | PathEvent::Opened { .. } | PathEvent::Closed { .. } => {
                    report_selected(&conn, started, side)
                }
                _ => {}
            }
        }
    });
}

fn report_selected(conn: &Connection, started: Instant, side: &str) {
    let all: Vec<String> = conn.paths().iter().map(|p| format!("{:?}{}", p.remote_addr(), if p.is_selected() { "*" } else { "" })).collect();
    tracing::debug!(side, paths = ?all, "paths");
    for p in conn.paths().iter() {
        if p.is_selected() {
            let kind = if p.is_ip() { "DIRECT" } else if p.is_relay() { "RELAY" } else { "OTHER" };
            info!(
                side,
                path = kind,
                remote = ?p.remote_addr(),
                rtt_ms = p.rtt().as_millis() as u64,
                t_ms = started.elapsed().as_millis() as u64,
                "selected path"
            );
        }
    }
}

async fn serve(relay: RelayUrl, quic_port: u16, target: SocketAddr, key: Option<PathBuf>) -> Result<()> {
    let ep = endpoint(relay.clone(), quic_port, load_key(key)?, true).await?;
    info!(id = %ep.id(), %relay, "serving; give the client --server {}", ep.id());
    let reject = std::env::var("SPIKE_REJECT").unwrap_or_default();
    while let Some(incoming) = ep.accept().await {
        if reject == "incoming" {
            info!(remote = ?incoming.remote_addr(), "refused before the handshake");
            incoming.refuse();
            continue;
        }
        let reject = reject.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => return warn!("handshake failed: {e:#}"),
            };
            info!(remote = %conn.remote_id(), "connection");
            if reject == "app" {
                // What voidwire's own auth check would do. SPIKE_REJECT_DELAY_MS models the
                // time spent waiting for the hello on the control stream.
                let delay = std::env::var("SPIKE_REJECT_DELAY_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(0u64);
                tokio::time::sleep(Duration::from_millis(delay)).await;
                info!(remote = %conn.remote_id(), delay_ms = delay, "rejected by the application");
                conn.close(1u32.into(), b"auth_failed");
                return;
            }
            watch_paths(conn.clone(), started, "server");
            loop {
                let (send, recv) = match conn.accept_bi().await {
                    Ok(s) => s,
                    Err(e) => return info!("connection closed: {e}"),
                };
                tokio::spawn(async move {
                    match TcpStream::connect(target).await {
                        Ok(tcp) => pipe(tcp, send, recv).await,
                        Err(e) => warn!("target connect failed: {e}"),
                    }
                });
            }
        });
    }
    Ok(())
}

async fn connect(relay: RelayUrl, quic_port: u16, server: EndpointId, listen: SocketAddr) -> Result<()> {
    let ep = endpoint(relay.clone(), quic_port, None, false).await?;
    let addr = EndpointAddr::new(server).with_relay_url(relay);
    let started = Instant::now();
    let conn = ep.connect(addr, ALPN).await.context("connect")?;
    info!(handshake_ms = started.elapsed().as_millis() as u64, "connected to server");
    watch_paths(conn.clone(), started, "client");
    let listener = TcpListener::bind(listen).await?;
    info!(%listen, "listening");
    loop {
        let (tcp, _) = listener.accept().await?;
        let conn = conn.clone();
        tokio::spawn(async move {
            match conn.open_bi().await {
                Ok((send, recv)) => pipe(tcp, send, recv).await,
                Err(e) => warn!("open stream failed: {e}"),
            }
        });
    }
}

/// Copy both ways between a TCP socket and a QUIC stream, passing half-closes on.
async fn pipe(tcp: TcpStream, mut send: iroh::endpoint::SendStream, mut recv: iroh::endpoint::RecvStream) {
    let (mut tr, mut tw) = tcp.into_split();
    let up = async {
        tokio::io::copy(&mut tr, &mut send).await.ok();
        send.finish().ok();
    };
    let down = async {
        tokio::io::copy(&mut recv, &mut tw).await.ok();
        tw.shutdown().await.ok();
    };
    tokio::join!(up, down);
}

#[derive(Debug, Clone)]
struct RejectAll;

impl iroh::endpoint::EndpointHooks for RejectAll {
    async fn after_handshake(&self, conn: &Connection) -> iroh::endpoint::AfterHandshakeOutcome {
        // SPIKE_REJECT_DELAY_MS models a slow admission check (a database query, say).
        let delay = std::env::var("SPIKE_REJECT_DELAY_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(0u64);
        tokio::time::sleep(Duration::from_millis(delay)).await;
        info!(remote = %conn.remote_id(), delay_ms = delay, "rejected in after_handshake");
        iroh::endpoint::AfterHandshakeOutcome::Reject { error_code: 1u32.into(), reason: b"auth_failed".to_vec() }
    }
}

async fn leak(relay: RelayUrl, quic_port: u16, server: EndpointId, wait_ms: u64, alpn: String) -> Result<()> {
    let ep = endpoint(relay.clone(), quic_port, None, false).await?;
    let started = Instant::now();
    let res = ep.connect(EndpointAddr::new(server).with_relay_url(relay), alpn.as_bytes()).await;
    let connect = match &res {
        Ok(_) => "ok".to_string(),
        Err(e) => format!("error: {e}"),
    };
    let close = match &res {
        Ok(conn) => {
            let r = tokio::time::timeout(Duration::from_millis(wait_ms), conn.closed()).await;
            match r {
                Ok(reason) => format!("{reason}"),
                Err(_) => "still open".to_string(),
            }
        }
        Err(_) => "-".to_string(),
    };
    let connect_ms = started.elapsed().as_millis();
    // Keep the endpoint alive a little longer, then list every address it learned.
    let mut learned = std::collections::BTreeSet::new();
    let until = Instant::now() + Duration::from_millis(wait_ms);
    while Instant::now() < until {
        if let Some(info) = ep.remote_info(server).await {
            for a in info.addrs() {
                learned.insert(format!("{:?}", a.addr()));
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let ips: Vec<&String> = learned.iter().filter(|a| a.starts_with("Ip(")).collect();
    println!(
        "{{\"connect\": {:?}, \"close\": {:?}, \"ms\": {}, \"learned\": {:?}, \"leaked_ips\": {}}}",
        connect, close, connect_ms, learned, ips.len()
    );
    ep.close().await;
    Ok(())
}

// ---------------------------------------------------------------- test target + load

async fn sink(listen: SocketAddr) -> Result<()> {
    let l = TcpListener::bind(listen).await?;
    info!(%listen, "sink listening");
    loop {
        let (s, _) = l.accept().await?;
        tokio::spawn(async move {
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            let mut line = String::new();
            if r.read_line(&mut line).await.is_err() {
                return;
            }
            let mut parts = line.split_whitespace();
            let (cmd, n) = (parts.next().unwrap_or(""), parts.next().and_then(|n| n.parse::<u64>().ok()).unwrap_or(0));
            match cmd {
                "UP" => {
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut got = 0u64;
                    while got < n {
                        match r.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(k) => got += k as u64,
                        }
                    }
                    w.write_all(format!("{got}\n").as_bytes()).await.ok();
                }
                "DOWN" => {
                    let buf = vec![0xabu8; 64 * 1024];
                    let mut sent = 0u64;
                    while sent < n {
                        let k = (n - sent).min(buf.len() as u64) as usize;
                        if w.write_all(&buf[..k]).await.is_err() {
                            break;
                        }
                        sent += k as u64;
                    }
                }
                _ => {}
            }
            w.shutdown().await.ok();
        });
    }
}

async fn blast(to: SocketAddr, down: bool, mib: u64) -> Result<()> {
    let n = mib * 1024 * 1024;
    let mut s = TcpStream::connect(to).await?;
    let started = Instant::now();
    if down {
        s.write_all(format!("DOWN {n}\n").as_bytes()).await?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0u64;
        let (mut tick, mut last) = (Instant::now(), 0u64);
        let progress = std::env::var("SPIKE_PROGRESS").is_ok();
        loop {
            let k = s.read(&mut buf).await?;
            if k == 0 {
                break;
            }
            got += k as u64;
            if progress && tick.elapsed() >= Duration::from_secs(1) {
                eprintln!("t={:.0}s {:.1} Mbit/s", started.elapsed().as_secs_f64(), ((got - last) as f64 * 8.0) / tick.elapsed().as_secs_f64() / 1e6);
                (tick, last) = (Instant::now(), got);
            }
        }
        if got != n {
            bail!("short download: {got} of {n}");
        }
    } else {
        s.write_all(format!("UP {n}\n").as_bytes()).await?;
        let buf = vec![0x5au8; 64 * 1024];
        let mut sent = 0u64;
        while sent < n {
            let k = (n - sent).min(buf.len() as u64) as usize;
            s.write_all(&buf[..k]).await?;
            sent += k as u64;
        }
        let mut reply = String::new();
        BufReader::new(&mut s).read_line(&mut reply).await?;
        if reply.trim().parse::<u64>().ok() != Some(n) {
            bail!("sink got {} of {n}", reply.trim());
        }
    }
    let secs = started.elapsed().as_secs_f64();
    println!(
        "{} {} MiB in {:.2} s = {:.1} Mbit/s",
        if down { "down" } else { "up" },
        mib,
        secs,
        (n as f64 * 8.0) / secs / 1e6
    );
    Ok(())
}

mod futures_lite_stream {
    pub use n0_future::StreamExt;
}
