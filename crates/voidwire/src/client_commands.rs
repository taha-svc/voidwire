//! The client commands: `connect`, `probe` and `whoami`.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Args;
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::{Instant, sleep, timeout};
use voidwire_core::client::{self, ClientError, ClientOptions};
use voidwire_core::endpoint::BindMode;
use voidwire_core::enroll::device_id;
use voidwire_core::link::Link;
use voidwire_core::listener::listen_in;
use voidwire_core::pairings::{self, Pairing};

use crate::relay_ca::relay_ca_tls_config;

/// `connect`'s arguments.
#[derive(Args)]
pub struct ConnectArgs {
    /// Pairing link, `-` to read the link from stdin, or the tunnel name of a
    /// saved pairing
    #[arg(value_name = "LINK|-|TUNNEL")]
    target: String,
    /// Local port to listen on; 0 picks a free one
    #[arg(long, short, default_value_t = 0)]
    port: u16,
    /// Local address to listen on
    #[arg(long, default_value = "127.0.0.1")]
    host: IpAddr,
    /// Reach the server only through the relay, so it never learns this
    /// host's IP
    #[arg(long)]
    relay_only: bool,
    /// Local addresses offered to the server: every interface, or only the
    /// default-route one
    #[arg(long, default_value = "all", value_parser = ["all", "primary"])]
    bind: String,
}

/// `connect`: listens on `--host`:`--port` for the tunnel until ctrl-c or
/// SIGTERM.
pub async fn connect(home: &Path, args: ConnectArgs) -> anyhow::Result<()> {
    let bind = match args.bind.as_str() {
        "primary" => BindMode::Primary,
        _ => BindMode::All,
    };
    let options = ClientOptions {
        relay_only: args.relay_only,
        bind,
        ca_tls_config: relay_ca_tls_config()?,
    };
    let pairing = pairing(home, &args.target, &options).await?;
    let (tunnel, initial_server) = (pairing.tunnel.clone(), pairing.server);
    let local = SocketAddr::new(args.host, args.port);
    let listener = listen_in(Some(home.to_path_buf()), pairing, local, options).await?;
    let server = listener.server_id();
    if server != initial_server {
        eprintln!(
            "server key rotated: {} -> {}; updated saved pairing",
            initial_server.fmt_short(),
            server.fmt_short()
        );
    }
    let local = listener.local_addr();
    println!(
        "listening on {local} for tunnel {tunnel} (server {})",
        server.fmt_short()
    );
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        stopped = tokio::signal::ctrl_c() => stopped?,
        _ = terminate.recv() => {}
    }
    listener.stop().await;
    Ok(())
}

/// `probe`: connects once, prints what `ready` granted, then whether the
/// selected path is direct or through the relay, and its round trip.
pub async fn probe(home: &Path, target: &str) -> anyhow::Result<()> {
    let options = ClientOptions {
        ca_tls_config: relay_ca_tls_config()?,
        ..ClientOptions::default()
    };
    let pairing = pairing(home, target, &options).await?;
    let initial_server = pairing.server;
    let ready = client::connect_in(home, &pairing, &options).await?;
    let server = ready.pairing.server;
    if server != initial_server {
        eprintln!(
            "server key rotated: {} -> {}; updated saved pairing",
            initial_server.fmt_short(),
            server.fmt_short()
        );
    }
    let bandwidth = ready.bandwidth.map_or("none".into(), |b| {
        format!(
            "{}/s each direction",
            crate::server_commands::format_rate(b)
        )
    });
    println!(
        "ready: tunnel {} (server {}), bandwidth {bandwidth}, max streams {}",
        pairing.tunnel,
        server.fmt_short(),
        ready.max_streams
    );
    let mut paths = ready.conn.paths_stream();
    // why: connections start on the relay; when hole punching works a
    // direct path is selected well within 3 s.
    let direct = timeout(
        Duration::from_secs(3),
        paths.wait_any(|p| p.is_selected() && p.is_ip()),
    )
    .await;
    let path = match direct {
        Ok(path) => path.map(|p| ("direct", p.rtt())),
        Err(_) => paths
            .wait_any(|p| p.is_selected())
            .await
            .map(|p| ("relay", p.rtt())),
    };
    let (kind, rtt) = path.context("the connection closed during the probe")?;
    println!("path: {kind} (rtt {} ms)", rtt.as_millis());
    ready.endpoint.close().await;
    Ok(())
}

/// `whoami`: each pairing's device id, tunnel, server, relays and label.
pub fn whoami(home: &Path) -> anyhow::Result<()> {
    let pairings = pairings::list(home)?;
    if pairings.is_empty() {
        println!("(no pairings)");
    }
    for p in pairings {
        let device = device_id(&p.secret_key.public());
        let relays: Vec<&str> = p.relays.iter().map(|r| r.url.as_str()).collect();
        let label = p.label.map(|l| format!("  ({l})")).unwrap_or_default();
        let (tunnel, server, relays) = (&p.tunnel, &p.server, relays.join(" "));
        println!("{device}  tunnel {tunnel}  server {server}  relays {relays}{label}");
    }
    Ok(())
}

/// The pairing `target` names. A link, or `-` for one on stdin, reuses the
/// pairing saved for its server and tunnel, or enrolls if there is none or the
/// server refuses it; a tunnel name looks the saved pairing up.
async fn pairing(home: &Path, target: &str, options: &ClientOptions) -> anyhow::Result<Pairing> {
    let link = match target {
        "-" => link_from_stdin()?,
        link if link.starts_with("voidwire://") => Link::parse(link)?,
        tunnel => return saved_pairing(home, tunnel),
    };
    // why: a running serve loads links another process minted every 500 ms,
    // so a link minted moments ago can be refused at first.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match client::enroll(home, &link, options).await {
            Ok(ready) => {
                ready.endpoint.close().await;
                return Ok(ready.pairing);
            }
            Err(ClientError::AuthFailed) if Instant::now() < deadline => {
                sleep(Duration::from_millis(250)).await;
            }
            Err(ClientError::AuthFailed) => {
                bail!("link was refused: it may be used, expired, or for another server")
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// The link on stdin's first line, trimmed.
// why: an argument is readable by other local users in /proc/<pid>/cmdline.
fn link_from_stdin() -> anyhow::Result<Link> {
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .context("reading the link from stdin")?;
    Link::parse(line.trim()).context("the link on stdin")
}

/// The saved pairing for `tunnel`; an error if there is none, or if several
/// servers have a tunnel of that name.
fn saved_pairing(home: &Path, tunnel: &str) -> anyhow::Result<Pairing> {
    let pairings = pairings::list(home)?;
    let found: Vec<Pairing> = pairings
        .into_iter()
        .filter(|p| p.tunnel == tunnel)
        .collect();
    match found.as_slice() {
        [] => bail!(
            "no pairing for tunnel \"{tunnel}\" in {}; connect with a pairing link first",
            home.display()
        ),
        [pairing] => Ok(pairing.clone()),
        several => {
            let servers: Vec<String> = several.iter().map(|p| p.server.to_string()).collect();
            bail!(
                "tunnel \"{tunnel}\" is paired with several servers ({}); pass that server's pairing link instead",
                servers.join(", ")
            )
        }
    }
}
