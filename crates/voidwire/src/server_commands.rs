//! The server commands: `serve`, `link`, `devices`, `revoke`, `rotate-key`,
//! `status` and `audit`.

use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow, bail};
use clap::{Args, ValueEnum};
use tokio::signal::unix::{SignalKind, signal};
use voidwire_core::endpoint::BindMode;
use voidwire_core::home::{
    HomeError, load_old_server_key, load_or_create_server_key, lock_key_exclusive, lock_key_shared,
    lock_server, remove_old_server_key_if_matches, rotate_server_key,
};
use voidwire_core::link::{RelayEntry, is_valid_tunnel_name, relay_map};
use voidwire_core::server::{Server, ServerOptions, mint_link, store_path};
use voidwire_core::store::{Store, StoreError, Tunnel};
use voidwire_core::target::validate_target;

use crate::relay_ca::relay_ca_tls_config;
use crate::relay_choice::{choose_relays, read_saved_relays, terminal_prompt};

/// `<home>/serve-options`: the last serve's `--bind`, `--relay-only` and
/// `--portmap`, for `status`.
const SERVE_OPTIONS: &str = "serve-options";

/// Seconds a pairing link stays usable unless `--ttl` says otherwise.
const LINK_TTL: u64 = 600;

/// Maximum grace period accepted by `rotate-key --grace`: 90 days.
const MAX_GRACE_SECS: u64 = 90 * 86_400;

/// `serve`'s flags.
#[derive(Args)]
pub struct ServeArgs {
    /// Port of the app to expose; registers or updates the tunnel
    #[arg(long, short)]
    port: Option<u16>,
    /// Tunnel name [default: web]
    #[arg(long, short)]
    name: Option<String>,
    /// Host of the app: loopback or private
    #[arg(long, default_value = "127.0.0.1", requires = "port")]
    host: String,
    /// Cap per direction: 512k, 2m, 8mbit, bytes/s, or 0/off to clear it
    #[arg(long, short, requires = "port")]
    bandwidth: Option<String>,
    /// Relay to serve on (https://host[:port], or http:// on a private host);
    /// repeat for fallbacks [default: $VOIDWIRE_RELAY, saved relays, or
    /// https://relay.voidwire.dev with risk acceptance]
    #[arg(long, value_name = "URL")]
    relay: Vec<String>,
    /// Accept the risks of using the default shared relay
    /// (https://relay.voidwire.dev) when no relay is configured
    #[arg(long)]
    accept_default_relay: bool,
    /// Reach devices only through the relay, so none learns this host's IP
    #[arg(long)]
    relay_only: bool,
    /// Local addresses offered to devices: every interface, or only the
    /// default-route one
    #[arg(long, value_enum, default_value_t = Bind::Primary)]
    bind: Bind,
    /// Ask the router for a port mapping (UPnP, PCP, NAT-PMP)
    #[arg(long)]
    portmap: bool,
    /// Also print a pairing link, for --name or the only tunnel
    #[arg(long)]
    link: bool,
    /// Seconds the link stays usable, 30 to 86400
    #[arg(long, requires = "link", default_value_t = LINK_TTL, value_parser = clap::value_parser!(u64).range(30..=86400))]
    ttl: u64,
    /// Label for the device that uses the link
    #[arg(long, requires = "link")]
    label: Option<String>,
}

/// `--bind`.
#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Bind {
    /// Every interface
    All,
    /// Only the default-route interface
    Primary,
}

/// `link`'s flags.
#[derive(Args)]
pub struct LinkArgs {
    /// Tunnel the link enrolls a device for
    #[arg(long, short)]
    name: String,
    /// Seconds the link stays usable, 30 to 86400
    #[arg(long, default_value_t = LINK_TTL, value_parser = clap::value_parser!(u64).range(30..=86400))]
    ttl: u64,
    /// Label for the device that uses the link
    #[arg(long)]
    label: Option<String>,
}

/// `rotate-key`'s flags.
#[derive(Args)]
pub struct RotateKeyArgs {
    /// Keep the old key serving redirects for this long (e.g. 7d, 24h, 30m,
    /// 600s, or 0/off/none for immediate cutover; max 90d)
    #[arg(long, default_value = "7d", conflicts_with = "end_grace")]
    grace: String,
    /// End an active grace period early and delete server.key.old without
    /// minting another key
    #[arg(long)]
    end_grace: bool,
    /// Also revoke every pinned device across all tunnels (requires
    /// --grace 0/off/none)
    #[arg(long, conflicts_with = "end_grace")]
    revoke_devices: bool,
}

/// Registers the `--port` tunnel, if any, then serves every tunnel in `home`.
pub async fn serve(home: &Path, args: ServeArgs) -> anyhow::Result<()> {
    let registration = args
        .port
        .map(|port| {
            registration(
                args.name.as_deref(),
                &args.host,
                port,
                args.bandwidth.as_deref(),
            )
        })
        .transpose()?;
    // why: taken before registering, since lock_server creates the home.
    let lock = match lock_server(home) {
        Ok(lock) => Some(lock),
        Err(HomeError::ServerRunning(_)) => None,
        Err(e) => return Err(e.into()),
    };
    let mut store = Store::open(&store_path(home))?;
    if let Some((tunnel, cap)) = &registration {
        register(&store, tunnel, *cap)?;
    }
    let tunnels = store.tunnels()?;
    let only_tunnel = (tunnels.len() == 1).then(|| tunnels[0].name.clone());
    let registered = registration.as_ref().map(|(t, _)| t.name.clone());
    let link_tunnel = args.name.clone().or(registered);
    let link_tunnel = link_tunnel.or(only_tunnel);
    let mut print_requested_link = |relays| {
        let tunnel = link_tunnel.as_deref();
        let tunnel = tunnel.context("--link needs --name when several tunnels are registered")?;
        print_link(
            home,
            &mut store,
            relays,
            tunnel,
            args.ttl,
            args.label.clone(),
        )
    };
    let Some(_lock) = lock else {
        // why: the running server reads tunnels from the store per connection.
        match &registration {
            Some((t, _)) => println!(
                "registered tunnel \"{}\" -> {}:{} with the serve already running for {}",
                t.name,
                t.target_host,
                t.target_port,
                home.display()
            ),
            None => println!("a voidwire serve is already running for {}", home.display()),
        }
        if args.link {
            print_requested_link(saved_relays(home)?)?;
        }
        return Ok(());
    };
    if tunnels.is_empty() {
        bail!("no tunnels registered; pass --port <port> [--name web]");
    }
    let env = std::env::var("VOIDWIRE_RELAY").ok();
    let relays = choose_relays(
        &args.relay,
        env.as_deref(),
        home,
        args.accept_default_relay,
        terminal_prompt(),
    )?;
    let (bind, bind_name) = match args.bind {
        Bind::All => (BindMode::All, "all"),
        Bind::Primary => (BindMode::Primary, "primary"),
    };
    let options = ServerOptions {
        relay_entries: Some(relays.clone()),
        relay_only: args.relay_only,
        bind,
        portmap: args.portmap,
        ca_tls_config: relay_ca_tls_config()?,
        ..ServerOptions::new(home.into(), relay_map(&relays))
    };
    let server = Server::spawn(options).await?;
    let on_off = |on| if on { "on" } else { "off" };
    let network = format!(
        "bind {bind_name}, relay-only {}, portmap {}\n",
        on_off(args.relay_only),
        on_off(args.portmap)
    );
    fs::write(home.join(SERVE_OPTIONS), network)?;
    for t in &tunnels {
        let cap = t.bandwidth.map_or("none".into(), |b| {
            format!("{}/s each direction", format_rate(b))
        });
        let (name, host, port) = (&t.name, &t.target_host, t.target_port);
        println!("tunnel \"{name}\" -> {host}:{port}  bandwidth cap {cap}");
    }
    println!("server id {}", server.endpoint().id());
    println!("relays    {}", urls(&relays));
    println!("state     {}", home.display());
    if args.link {
        print_requested_link(relays)?;
    }
    let endpoint = server.endpoint().clone();
    tokio::spawn(async move {
        endpoint.online().await;
        println!("online; ctrl-c stops the server");
    });
    // why: SIGTERM too, as 0.1 did, since service managers stop with it.
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        stopped = tokio::signal::ctrl_c() => stopped?,
        _ = terminate.recv() => {}
    }
    server.shutdown().await;
    Ok(())
}

/// `link`: mints a pairing link with the relays the last serve saved.
pub fn link(home: &Path, args: LinkArgs) -> anyhow::Result<()> {
    let mut store = open_store(home)?;
    let relays = saved_relays(home)?;
    print_link(home, &mut store, relays, &args.name, args.ttl, args.label)
}

/// `devices`: the devices pinned to `tunnel` and its pending links.
pub fn devices(home: &Path, tunnel: &str) -> anyhow::Result<()> {
    let store = open_store(home)?;
    find_tunnel(&store, tunnel)?;
    let devices = store.devices(tunnel)?;
    let enrollments = store.allowed_keys()?.enrollments.into_values();
    let mut pending: Vec<_> = enrollments.filter(|e| e.tunnel == tunnel).collect();
    pending.sort_by_key(|e| e.expires_at);
    for d in &devices {
        let enrolled = utc(d.enrolled_at);
        println!("{}  enrolled {enrolled}{}", d.id, label_suffix(&d.label));
    }
    for e in &pending {
        let expires = utc(e.expires_at);
        println!("pending link  expires {expires}{}", label_suffix(&e.label));
    }
    if devices.is_empty() && pending.is_empty() {
        println!("(no devices)");
    }
    Ok(())
}

/// `revoke`: unpins `device` from `tunnel`; a running server closes its
/// connections.
pub fn revoke(home: &Path, tunnel: &str, device: &str) -> anyhow::Result<()> {
    let mut store = open_store(home)?;
    find_tunnel(&store, tunnel)?;
    store.revoke(tunnel, device).map_err(|e| match e {
        StoreError::NoSuchDevice => anyhow!("no device {device} on tunnel \"{tunnel}\""),
        e => e.into(),
    })?;
    println!("revoked {device} from tunnel \"{tunnel}\"");
    Ok(())
}

/// `rotate-key`: replaces the server key, optionally keeping the old key
/// alive for a grace period to redirect pinned devices, or ends an active
/// grace period early.
pub fn rotate_key(home: &Path, args: RotateKeyArgs) -> anyhow::Result<()> {
    let mut store = open_store(home)?;
    let key_lock = lock_key_exclusive(home)?;
    if args.end_grace {
        let active =
            store
                .key_rotation()?
                .and_then(|rot| match (rot.old_server, rot.grace_until) {
                    (Some(old_id), Some(_until)) => Some(old_id),
                    _ => None,
                });
        if let Some(old_id) = active {
            remove_old_server_key_if_matches(home, &old_id, &key_lock)?;
            store.end_key_rotation_grace()?;
            println!("grace period ended; removed old key {old_id}");
            println!("a running serve stops the old endpoint within a couple of seconds");
        } else {
            if let Some(stale) = load_old_server_key(home)? {
                remove_old_server_key_if_matches(home, &stale.public(), &key_lock)?;
            }
            println!("no active grace period");
        }
        return Ok(());
    }
    let grace = parse_grace(&args.grace)?;
    if args.revoke_devices && grace.is_some() {
        bail!("--revoke-devices requires --grace 0 (or off/none)");
    }
    let current_now = now();
    let prev_grace = store
        .key_rotation()?
        .filter(|r| r.old_server.is_some() && r.grace_until.is_some_and(|u| u > current_now));
    let (old_key, new_key) =
        rotate_server_key(home, grace.is_some(), &key_lock).map_err(|e| match e {
            HomeError::NoKey(p) => {
                anyhow!("no server key at {}; run voidwire serve first", p.display())
            }
            e => e.into(),
        })?;
    let grace_until = grace.map(|secs| current_now + secs as i64);
    let summary = store.record_key_rotation(
        &old_key.public(),
        &new_key.public(),
        grace_until,
        args.revoke_devices,
    )?;
    println!(
        "server key rotated: {} -> {}",
        old_key.public(),
        new_key.public()
    );
    if let (Some(secs), Some(until)) = (grace, summary.grace_until) {
        println!(
            "grace key active until {} ({})",
            utc(until),
            format_grace(secs)
        );
    } else {
        println!("old key removed immediately (no grace period)");
    }
    if let Some(prev_old) = prev_grace.and_then(|p| p.old_server) {
        println!("previous grace key {prev_old} was replaced; devices still on it need a new link");
    }
    if summary.cancelled_enrollments > 0 {
        let noun = if summary.cancelled_enrollments == 1 {
            "link"
        } else {
            "links"
        };
        println!(
            "cancelled {} unused pairing {noun}",
            summary.cancelled_enrollments
        );
    }
    if args.revoke_devices {
        let noun = if summary.revoked_devices == 1 {
            "device"
        } else {
            "devices"
        };
        println!(
            "revoked {} {noun} across all tunnels; every device needs a new link",
            summary.revoked_devices
        );
    } else if grace.is_none() {
        println!("every device needs a new link from `voidwire link`");
    }
    println!("a running serve picks this up within a couple of seconds");
    Ok(())
}

/// `audit`: the newest `limit` audit log entries, newest first.
pub fn audit(home: &Path, limit: u32) -> anyhow::Result<()> {
    let entries = open_store(home)?.audit(limit)?;
    if entries.is_empty() {
        println!("(no audit entries)");
    }
    for e in entries {
        let tunnel = e.tunnel.map(|t| format!("  tunnel={t}"));
        let detail = e.detail.map(|d| format!("  {d}"));
        let (tunnel, detail) = (tunnel.unwrap_or_default(), detail.unwrap_or_default());
        println!("{}  {}{tunnel}{detail}", utc(e.at), e.event);
    }
    Ok(())
}

/// `status`: the server id, saved relays, whether a serve runs, the last
/// serve's options, and each tunnel with its target, cap and devices.
pub fn status(home: &Path) -> anyhow::Result<()> {
    let store = open_store(home)?;
    let server = load_or_create_server_key(home)?.public();
    let relays = saved_relays(home).map_or_else(|_| "none saved".into(), |r| urls(&r));
    let running = match lock_server(home) {
        Ok(_) => "not running",
        Err(HomeError::ServerRunning(_)) => "running",
        Err(e) => return Err(e.into()),
    };
    let options = match fs::read_to_string(home.join(SERVE_OPTIONS)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => "not saved yet".into(),
        read => read?.trim().to_owned(),
    };
    println!("home        {}", home.display());
    println!("server id   {server}");
    if let Some(rot) = store.key_rotation()?
        && let (Some(old_id), Some(until)) = (rot.old_server, rot.grace_until)
        && until > now()
        && load_old_server_key(home)?.is_some_and(|k| k.public() == old_id)
    {
        println!("grace key   {old_id} (until {})", utc(until));
    }
    println!("relays      {relays}");
    println!("serve       {running}");
    println!("network     {options}");
    for t in store.tunnels()? {
        let devices = store.devices(&t.name)?.len();
        let cap = t
            .bandwidth
            .map_or("none".into(), |b| format!("{}/s", format_rate(b)));
        println!(
            "tunnel {}  -> {}:{}  cap {cap}  devices {devices}",
            t.name, t.target_host, t.target_port
        );
    }
    Ok(())
}

/// Adds `tunnel`, or updates the one with its name. A `cap` of `None` keeps
/// an existing tunnel's cap.
pub(crate) fn register(
    store: &Store,
    tunnel: &Tunnel,
    cap: Option<Option<u64>>,
) -> anyhow::Result<()> {
    let existing = store.tunnels()?.into_iter().find(|t| t.name == tunnel.name);
    let Some(existing) = existing else {
        return Ok(store.add_tunnel(tunnel)?);
    };
    let bandwidth = cap.unwrap_or(existing.bandwidth);
    Ok(store.update_tunnel(&Tunnel {
        bandwidth,
        ..tunnel.clone()
    })?)
}

/// Mints a link for `tunnel` on the server of `home` and prints it.
fn print_link(
    home: &Path,
    store: &mut Store,
    relays: Vec<RelayEntry>,
    tunnel: &str,
    ttl: u64,
    label: Option<String>,
) -> anyhow::Result<()> {
    find_tunnel(store, tunnel)?;
    // why: serialize with rotate-key so the minted link's server id matches
    // the active key when enrollment is recorded.
    let _key_lock = lock_key_shared(home)?;
    let server = load_or_create_server_key(home)?.public();
    let link = mint_link(
        store,
        server,
        relays,
        tunnel,
        Duration::from_secs(ttl),
        label,
    )?;
    let expires = utc(now() + ttl as i64);
    println!("pairing link for \"{tunnel}\", single use, expires {expires}:");
    println!("{link}");
    Ok(())
}

/// `  (label)`, or nothing without a label.
fn label_suffix(label: &Option<String>) -> String {
    label
        .as_ref()
        .map(|l| format!("  ({l})"))
        .unwrap_or_default()
}

/// The tunnel called `name`.
fn find_tunnel(store: &Store, name: &str) -> anyhow::Result<Tunnel> {
    let tunnel = store.tunnels()?.into_iter().find(|t| t.name == name);
    tunnel.with_context(|| format!("unknown tunnel \"{name}\""))
}

/// The store in `home`; an error if no serve has registered a tunnel there.
fn open_store(home: &Path) -> anyhow::Result<Store> {
    let path = store_path(home);
    if !path.exists() {
        bail!("no state at {}; run voidwire serve first", path.display());
    }
    Ok(Store::open(&path)?)
}

/// The relays the last serve saved in `home`.
fn saved_relays(home: &Path) -> anyhow::Result<Vec<RelayEntry>> {
    read_saved_relays(home)
}

/// The relays' URLs, separated by spaces.
fn urls(relays: &[RelayEntry]) -> String {
    let urls: Vec<&str> = relays.iter().map(|r| r.url.as_str()).collect();
    urls.join(" ")
}

/// A rate as 0.1's `formatRate`: `2m`, `512k`, else bytes.
pub(crate) fn format_rate(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if bytes.is_multiple_of(MIB) {
        format!("{}m", bytes / MIB)
    } else if bytes.is_multiple_of(1024) {
        format!("{}k", bytes / 1024)
    } else {
        bytes.to_string()
    }
}

/// The tunnel `--port`, `--name` and `--host` describe, and the `--bandwidth`
/// cap: `None` keeps the tunnel's cap, `Some(None)` clears it.
pub(crate) fn registration(
    name: Option<&str>,
    host: &str,
    port: u16,
    bandwidth: Option<&str>,
) -> anyhow::Result<(Tunnel, Option<Option<u64>>)> {
    let name = name.unwrap_or("web");
    if !is_valid_tunnel_name(name) {
        bail!("invalid tunnel name \"{name}\" (up to 63 lowercase letters, digits, _ and -)");
    }
    if let Err(e) = validate_target(host, port) {
        bail!("target {host}:{port}: {e}");
    }
    let cap = bandwidth.map(parse_rate).transpose()?;
    let tunnel = Tunnel {
        name: name.into(),
        target_host: host.trim().into(),
        target_port: port,
        bandwidth: cap.flatten(),
    };
    Ok((tunnel, cap))
}

/// Parses a `--bandwidth` rate into bytes per second, as 0.1's `parseRate`:
/// `512k` (KiB/s), `2m` (MiB/s), `8mbit`, plain bytes/s. `0` and `off` give
/// `None`, no cap.
fn parse_rate(input: &str) -> anyhow::Result<Option<u64>> {
    let lower = input.trim().to_ascii_lowercase();
    if ["0", "off", "none", "unlimited"].contains(&lower.as_str()) {
        return Ok(None);
    }
    let split = lower
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(lower.len());
    let (number, unit) = lower.split_at(split);
    let factor = match unit.trim() {
        "" | "b" => 1.0,
        "k" | "kb" => 1024.0,
        "kbit" => 1024.0 / 8.0,
        "m" | "mb" => 1024.0 * 1024.0,
        "mbit" => 1024.0 * 1024.0 / 8.0,
        "g" | "gb" => 1024.0 * 1024.0 * 1024.0,
        _ => 0.0,
    };
    // why: `as` floors, as 0.1 did, and saturates instead of wrapping.
    let bytes = (number.parse::<f64>().unwrap_or(0.0) * factor) as u64;
    if bytes == 0 {
        bail!("invalid --bandwidth \"{input}\" (try 512k, 2m, 8mbit, or off)");
    }
    Ok(Some(bytes))
}

/// Parses a `--grace` duration into seconds. `0`, `off` and `none` return
/// `None` (immediate cutover). Non-zero values accept `s`, `m`, `h`, `d` or
/// plain integer seconds, up to 90 days.
fn parse_grace(input: &str) -> anyhow::Result<Option<u64>> {
    let lower = input.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "0" | "off" | "none") {
        return Ok(None);
    }
    let bad = || anyhow!("invalid --grace \"{input}\" (try 7d, 24h, 30m, 600s, or 0/off; max 90d)");
    let (digits, factor) = if let Some(rest) = lower.strip_suffix('s') {
        (rest, 1u64)
    } else if let Some(rest) = lower.strip_suffix('m') {
        (rest, 60u64)
    } else if let Some(rest) = lower.strip_suffix('h') {
        (rest, 3_600u64)
    } else if let Some(rest) = lower.strip_suffix('d') {
        (rest, 86_400u64)
    } else {
        (lower.as_str(), 1u64)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let secs = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .ok_or_else(bad)?;
    if !(1..=MAX_GRACE_SECS).contains(&secs) {
        return Err(bad());
    }
    Ok(Some(secs))
}

/// Formats a non-zero grace period in seconds using the largest exact unit.
fn format_grace(secs: u64) -> String {
    if secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs.is_multiple_of(3_600) {
        format!("{}h", secs / 3_600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
// why: Howard Hinnant's civil_from_days; the workspace has no date crate.
fn utc(unix: i64) -> String {
    let (days, secs) = (unix.div_euclid(86_400), unix.rem_euclid(86_400));
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = era * 400 + yoe + i64::from(month <= 2);
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Unix seconds, as the store counts them.
fn now() -> i64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
    since_epoch.map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_formats_unix_seconds_as_iso_8601() {
        // Known dates, not derived here: the epoch, the 1.7 billion second
        // mark, a leap day, and the second before 2100.
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc(4_102_444_799), "2099-12-31T23:59:59Z");
    }

    #[test]
    fn parse_grace_accepts_units_zero_and_rejects_bad_values() {
        assert_eq!(parse_grace("0").unwrap(), None);
        assert_eq!(parse_grace(" off ").unwrap(), None);
        assert_eq!(parse_grace("NONE").unwrap(), None);
        assert_eq!(parse_grace("1s").unwrap(), Some(1));
        assert_eq!(parse_grace("600").unwrap(), Some(600));
        assert_eq!(parse_grace("30m").unwrap(), Some(1_800));
        assert_eq!(parse_grace("24h").unwrap(), Some(86_400));
        assert_eq!(parse_grace("7d").unwrap(), Some(604_800));
        assert_eq!(parse_grace("90d").unwrap(), Some(7_776_000));
        for bad in [
            "",
            " ",
            "0s",
            "0d",
            "0.5d",
            "91d",
            "-5s",
            "abc",
            "d",
            "9999999999999999999999d",
        ] {
            assert!(parse_grace(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn format_grace_picks_largest_exact_unit() {
        assert_eq!(format_grace(7 * 86_400), "7d");
        assert_eq!(format_grace(86_400), "1d");
        assert_eq!(format_grace(2 * 3_600), "2h");
        assert_eq!(format_grace(90 * 60), "90m");
        assert_eq!(format_grace(61), "61s");
        assert_eq!(format_grace(1), "1s");
    }
}
