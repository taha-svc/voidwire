//! CLI tests for the server commands: serve, link, devices, revoke, status
//! and audit.

use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use assert_cmd::Command;
use iroh_relay::server::{RelayConfig, ServerConfig};
use predicates::str::contains;
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout};
use tokio::time::{Instant, sleep, timeout};
use voidwire_cli::relay_choice::choose_relays;
use voidwire_core::client::{ClientError, ClientOptions, PairingConnection, connect, enroll};
use voidwire_core::enroll::device_id;
use voidwire_core::home::lock_server;
use voidwire_core::link::Link;
use voidwire_core::pairings::Pairing;
use voidwire_core::server::store_path;
use voidwire_core::store::Store;

/// `voidwire --home <home>`, with the relay and home variables cleared.
fn voidwire(home: &Path) -> Command {
    let mut cmd = Command::cargo_bin("voidwire").unwrap();
    cmd.arg("--home")
        .arg(home)
        .env_remove("VOIDWIRE_RELAY")
        .env_remove("VOIDWIRE_HOME")
        // why: a command that wrongly starts serving fails instead of hanging.
        .timeout(Duration::from_secs(30));
    cmd
}

#[test]
fn serve_refuses_a_bad_name_target_or_rate_before_touching_the_home() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let refused: [(&[&str], &str); 8] = [
        (&["--host", "10.0.0.2"], "--port"),
        (&["--bandwidth", "2m"], "--port"),
        (&["--port", "3000", "--name", "Web"], "invalid tunnel name"),
        (
            &["--port", "3000", "--host", "8.8.8.8"],
            "loopback or private",
        ),
        (
            &["--port", "3000", "--host", "169.254.169.254"],
            "link-local",
        ),
        (&["--port", "0"], "port must be 1-65535"),
        (
            &["--port", "3000", "--bandwidth", "fast"],
            "invalid --bandwidth",
        ),
        (&["--port", "3000", "--bandwidth=-5"], "invalid --bandwidth"),
    ];
    for (args, why) in refused {
        voidwire(&home)
            .arg("serve")
            .args(args)
            .assert()
            .failure()
            .stderr(contains(why));
    }
    assert!(!home.exists());
}

#[test]
fn serve_while_a_server_runs_registers_or_updates_the_tunnel_and_exits() {
    let home = tempfile::tempdir().unwrap();
    // why: holding the lock is what a running serve does.
    let _running = lock_server(home.path()).unwrap();
    let serve = |args: &[&str]| voidwire(home.path()).arg("serve").args(args).assert();

    serve(&["--port", "3000", "--bandwidth", "2m"])
        .success()
        .stdout(contains("registered tunnel \"web\" -> 127.0.0.1:3000"));
    serve(&["--port", "5432", "--name", "db", "--host", "10.0.0.2"]).success();
    let status = || voidwire(home.path()).arg("status").assert().success();
    status()
        .stdout(contains("serve       running"))
        .stdout(contains("tunnel db  -> 10.0.0.2:5432  cap none  devices 0"))
        .stdout(contains(
            "tunnel web  -> 127.0.0.1:3000  cap 2m/s  devices 0",
        ));

    // A new target without --bandwidth keeps the cap; --bandwidth off clears it.
    serve(&["--port", "3001"]).success();
    status().stdout(contains("tunnel web  -> 127.0.0.1:3001  cap 2m/s"));
    serve(&["--port", "3001", "--bandwidth", "off"]).success();
    status().stdout(contains("tunnel web  -> 127.0.0.1:3001  cap none"));

    serve(&[]).success().stdout(contains("already running"));
}

#[test]
fn bandwidth_takes_0_1_rates_and_status_shows_them_as_0_1_did() {
    let home = tempfile::tempdir().unwrap();
    // Rates and formats from 0.1's test/poc-gaps.test.ts (tag v0.1.1), plus spellings its
    // parseRate allowed.
    let rates = [
        ("512k", "512k"),
        ("2m", "2m"),
        ("8mbit", "1m"),
        ("65536", "64k"),
        ("1000", "1000"),
        ("1.5m", "1536k"),
        (" 2 MB ", "2m"),
        ("1g", "1024m"),
    ];
    for (rate, shown) in rates {
        register(home.path(), &["--port", "3000", "--bandwidth", rate]);
        let status = stdout(home.path(), &["status"]);
        let line = format!("tunnel web  -> 127.0.0.1:3000  cap {shown}/s  devices 0");
        assert!(status.contains(&line), "{rate}: {status}");
    }
    register(home.path(), &["--port", "3000", "--bandwidth", "0"]);
    assert!(stdout(home.path(), &["status"]).contains("cap none"));
}

/// Registers a tunnel with `serve <args>` the way a second serve does.
fn register(home: &Path, args: &[&str]) {
    let _running = lock_server(home).unwrap();
    voidwire(home).arg("serve").args(args).assert().success();
}

/// Saves `relays` in `home` as serve does.
fn save_relays(home: &Path, relays: &[&str]) {
    let relays: Vec<String> = relays.iter().map(|r| r.to_string()).collect();
    let no_prompt = None::<fn(&str) -> std::io::Result<String>>;
    choose_relays(&relays, None, home, false, no_prompt).unwrap();
}

/// The stdout of a successful `voidwire --home <home> <args>`.
fn stdout(home: &Path, args: &[&str]) -> String {
    let out = voidwire(home).args(args).assert().success();
    String::from_utf8(out.get_output().stdout.clone()).unwrap()
}

/// The value after `label` and a space on a line of `out`.
fn field<'a>(out: &'a str, label: &str) -> &'a str {
    let mut values = out.lines().filter_map(|l| l.strip_prefix(label));
    let value = values.find(|rest| rest.starts_with(' '));
    value
        .unwrap_or_else(|| panic!("no {label} in {out}"))
        .trim()
}

#[test]
fn status_needs_state_and_shows_what_is_saved_when_no_serve_runs() {
    let home = tempfile::tempdir().unwrap();
    voidwire(home.path())
        .arg("status")
        .assert()
        .failure()
        .stderr(contains("no state at"))
        .stderr(contains("run voidwire serve first"));
    register(home.path(), &["--port", "3000"]);

    let out = stdout(home.path(), &["status"]);
    assert_eq!(field(&out, "serve"), "not running");
    assert_eq!(field(&out, "relays"), "none saved");
    assert_eq!(field(&out, "network"), "not saved yet");
    let id = field(&out, "server id");
    assert!(
        id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "{out}"
    );

    save_relays(home.path(), &["http://127.0.0.1:3340", "relay.example.com"]);
    let out = stdout(home.path(), &["status"]);
    assert_eq!(
        field(&out, "relays"),
        "http://127.0.0.1:3340/ https://relay.example.com/"
    );
    assert_eq!(field(&out, "server id"), id, "the id stays");
}

#[test]
fn link_mints_a_link_for_the_tunnel_with_the_saved_relays_and_server_id() {
    let home = tempfile::tempdir().unwrap();
    let link = |args: &[&str]| voidwire(home.path()).arg("link").args(args).assert();
    link(&["--name", "web"])
        .failure()
        .stderr(contains("no state at"));
    register(home.path(), &["--port", "3000"]);
    link(&["--name", "web"])
        .failure()
        .stderr(contains("no relays saved in"))
        .stderr(contains("voidwire serve first"));
    save_relays(home.path(), &["http://127.0.0.1:3340"]);
    link(&["--name", "api"])
        .failure()
        .stderr(contains("unknown tunnel \"api\""));
    for ttl in ["29", "86401", "1.5"] {
        link(&["--name", "web", "--ttl", ttl])
            .failure()
            .stderr(contains("--ttl"));
    }

    let out = stdout(
        home.path(),
        &["link", "--name", "web", "--ttl", "300", "--label", "laptop"],
    );
    assert!(out.contains("pairing link for \"web\""), "{out}");
    assert!(out.contains("single use"), "{out}");
    let minted = link_in(&out);
    assert_eq!(minted.tunnel, "web");
    assert_eq!(minted.label.as_deref(), Some("laptop"));
    assert_eq!(minted.relays[0].url.as_str(), "http://127.0.0.1:3340/");
    let status = stdout(home.path(), &["status"]);
    assert_eq!(minted.server.to_string(), field(&status, "server id"));
}

/// The pairing link printed in `out`.
fn link_in(out: &str) -> Link {
    let line = out.lines().find(|l| l.starts_with("voidwire://"));
    let line = line.unwrap_or_else(|| panic!("no link in {out}"));
    Link::parse(line).unwrap_or_else(|e| panic!("{e}: {out}"))
}

/// A home with tunnel `web` and a saved relay, as after a first serve.
fn served_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    register(home.path(), &["--port", "3000"]);
    save_relays(home.path(), &["http://127.0.0.1:3340"]);
    home
}

#[test]
fn devices_lists_pending_links_and_refuses_an_unknown_tunnel() {
    let home = served_home();
    voidwire(home.path())
        .args(["devices", "--name", "api"])
        .assert()
        .failure()
        .stderr(contains("unknown tunnel \"api\""));
    assert_eq!(
        stdout(home.path(), &["devices", "--name", "web"]),
        "(no devices)\n"
    );

    stdout(home.path(), &["link", "--name", "web", "--label", "laptop"]);
    stdout(home.path(), &["link", "--name", "web"]);
    let out = stdout(home.path(), &["devices", "--name", "web"]);
    let pending: Vec<&str> = out.lines().collect();
    assert_eq!(pending.len(), 2, "{out}");
    assert!(
        pending
            .iter()
            .all(|l| l.starts_with("pending link  expires 20"))
    );
    assert_eq!(
        pending.iter().filter(|l| l.ends_with("  (laptop)")).count(),
        1
    );
}

#[test]
fn revoke_refuses_an_unknown_tunnel_or_device() {
    let home = served_home();
    let revoke = |args: &[&str]| voidwire(home.path()).arg("revoke").args(args).assert();
    revoke(&["--name", "api", "--device", "abc"])
        .failure()
        .stderr(contains("unknown tunnel \"api\""));
    revoke(&["--name", "web", "--device", "abc"])
        .failure()
        .stderr(contains("no device abc on tunnel \"web\""));
    revoke(&["--name", "web"])
        .failure()
        .stderr(contains("--device"));
}

#[test]
fn audit_shows_the_newest_entries_first_up_to_the_limit() {
    let fresh = tempfile::tempdir().unwrap();
    voidwire(fresh.path())
        .arg("audit")
        .assert()
        .failure()
        .stderr(contains("no state at"));
    let empty = tempfile::tempdir().unwrap();
    save_relays(empty.path(), &["http://127.0.0.1:3340"]);
    voidwire_core::store::Store::open(&voidwire_core::server::store_path(empty.path())).unwrap();
    assert_eq!(stdout(empty.path(), &["audit"]), "(no audit entries)\n");
    let home = served_home();
    for label in ["laptop", "phone"] {
        stdout(home.path(), &["link", "--name", "web", "--label", label]);
    }

    let out = stdout(home.path(), &["audit"]);
    let entries: Vec<&str> = out.lines().collect();
    assert_eq!(entries.len(), 3, "{out}");
    assert!(
        entries[0].ends_with("Z  enrollment_added  tunnel=web  phone"),
        "{out}"
    );
    assert!(
        entries[1].ends_with("Z  enrollment_added  tunnel=web  laptop"),
        "{out}"
    );
    assert!(
        entries[2].ends_with("Z  tunnel_added  tunnel=web  target=127.0.0.1:3000 bandwidth=none"),
        "{out}"
    );
    let newest = stdout(home.path(), &["audit", "--limit", "1"]);
    assert_eq!(newest.lines().collect::<Vec<_>>(), &entries[..1]);
    for limit in ["0", "1001"] {
        voidwire(home.path())
            .args(["audit", "--limit", limit])
            .assert()
            .failure()
            .stderr(contains("--limit"));
    }
}

#[test]
fn serve_needs_a_tunnel_and_validates_relay_flags() {
    let home = tempfile::tempdir().unwrap();
    let serve = |args: &[&str]| voidwire(home.path()).arg("serve").args(args).assert();
    serve(&[])
        .failure()
        .stderr(contains("no tunnels registered; pass --port"));
    // Non-interactive serve without --accept-default-relay lists risks and refuses.
    serve(&["--port", "3000"])
        .failure()
        .stderr(contains("Risks of using the default relay:"))
        .stderr(contains("--accept-default-relay"));
    serve(&["--port", "3000", "--relay", "http://relay.example.com"])
        .failure()
        .stderr(contains("--relay: relay http://relay.example.com"));
    for flag in ["--ttl=300", "--label=laptop"] {
        serve(&[flag]).failure().stderr(contains("--link"));
    }

    let status = stdout(home.path(), &["status"]);
    assert_eq!(field(&status, "serve"), "not running");
    assert!(status.contains("tunnel web  -> 127.0.0.1:3000"), "{status}");
}

/// Fails the test instead of hanging when `fut` takes over 10 s.
async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(10), fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: no result within 10 s"))
}

/// An in-process relay without TLS, and a `voidwire serve` child on it.
struct Serving {
    child: Child,
    /// What serve printed up to its `online` line.
    startup: String,
    relay_url: String,
    home: tempfile::TempDir,
    // why: kept open, so the child's later prints don't hit a closed pipe.
    _stdout: Lines<BufReader<ChildStdout>>,
    _relay: iroh_relay::server::Server,
}

impl Serving {
    /// Runs `voidwire serve <args> --relay <relay> --bind all` until it is online.
    async fn start(args: &[&str]) -> Self {
        let mut config = ServerConfig::default();
        config.relay = Some(RelayConfig::new((Ipv4Addr::LOCALHOST, 0)));
        let relay = iroh_relay::server::Server::spawn(config).await.unwrap();
        let relay_url = format!("http://{}", relay.http_addr().unwrap());
        let home = tempfile::tempdir().unwrap();
        // why: --bind all, so the test doesn't depend on a default route.
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_voidwire"))
            .arg("--home")
            .arg(home.path())
            .arg("serve")
            .args(args)
            .args(["--relay", &relay_url, "--bind", "all"])
            .env_remove("VOIDWIRE_RELAY")
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut startup = String::new();
        within("serve online", async {
            while let Some(line) = lines.next_line().await.unwrap() {
                startup.push_str(&line);
                startup.push('\n');
                if line.starts_with("online") {
                    return;
                }
            }
            panic!("serve exited: {startup}");
        })
        .await;
        Self {
            child,
            startup,
            relay_url,
            home,
            _stdout: lines,
            _relay: relay,
        }
    }
}

/// Enrolls from a fresh client home with `link`, retrying while the running
/// serve hasn't loaded the link's key yet.
async fn enroll_with(link: &Link) -> PairingConnection {
    let client = tempfile::tempdir().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match within(
            "enroll",
            enroll(client.path(), link, &ClientOptions::default()),
        )
        .await
        {
            Ok(ready) => return ready,
            // why: serve reloads keys that another process added every 500 ms.
            Err(ClientError::AuthFailed) if Instant::now() < deadline => {
                sleep(Duration::from_millis(200)).await;
            }
            Err(e) => panic!("enroll: {e}"),
        }
    }
}

// why: multi_thread, so the in-process relay keeps running while the test
// thread waits on a CLI command.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_from_the_running_serve_enrolls_a_device_that_revoke_cuts_off() {
    let s = Serving::start(&["--port", "3000", "--bandwidth", "2m"]).await;
    let home = s.home.path();
    assert!(
        s.startup
            .contains("tunnel \"web\" -> 127.0.0.1:3000  bandwidth cap 2m/s each direction"),
        "{}",
        s.startup
    );

    let link = link_in(&stdout(
        home,
        &["link", "--name", "web", "--label", "laptop"],
    ));
    let ready = enroll_with(&link).await;

    // why: 2m is 2 MiB/s, and the server allows 1024 streams (design).
    assert_eq!(ready.bandwidth, Some(2_097_152));
    assert_eq!(ready.max_streams, 1024);
    assert_eq!(field(&s.startup, "server id"), link.server.to_string());
    let device = device_id(&ready.pairing.secret_key.public());
    let devices = stdout(home, &["devices", "--name", "web"]);
    let line = format!("{device}  enrolled ");
    assert!(
        devices.starts_with(&line) && devices.ends_with("  (laptop)\n"),
        "{devices}"
    );
    let status = stdout(home, &["status"]);
    assert_eq!(field(&status, "server id"), link.server.to_string());
    assert_eq!(field(&status, "relays"), format!("{}/", s.relay_url));
    assert_eq!(field(&status, "serve"), "running");
    assert_eq!(
        field(&status, "network"),
        "bind all, relay-only off, portmap off"
    );
    assert!(
        status.contains("tunnel web  -> 127.0.0.1:3000  cap 2m/s  devices 1"),
        "{status}"
    );

    let revoked = stdout(home, &["revoke", "--name", "web", "--device", &device]);
    assert_eq!(revoked, format!("revoked {device} from tunnel \"web\"\n"));
    let closed = within("revoked close", ready.conn.closed()).await;
    assert_eq!(closed.to_string(), "closed by peer: revoked (code 2)");
    within("close", ready.endpoint.close()).await;
    let audit = stdout(home, &["audit"]);
    let events: Vec<&str> = audit
        .lines()
        .map(|l| l.split("  ").nth(1).unwrap())
        .collect();
    assert_eq!(
        events,
        [
            "device_revoked",
            "device_enrolled",
            "enrollment_added",
            "tunnel_added"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_serve_registers_a_tunnel_that_the_running_serve_then_serves() {
    let mut s = Serving::start(&["--port", "3000", "--link", "--label", "laptop"]).await;
    let home = s.home.path();
    let web = enroll_with(&link_in(&s.startup)).await;
    assert_eq!(web.pairing.tunnel, "web");
    assert_eq!(web.pairing.label.as_deref(), Some("laptop"));

    let out = stdout(
        home,
        &["serve", "--port", "4000", "--name", "api", "--link"],
    );
    assert!(
        out.starts_with(
            "registered tunnel \"api\" -> 127.0.0.1:4000 with the serve already running"
        ),
        "{out}"
    );
    let api = enroll_with(&link_in(&out)).await;
    assert_eq!(api.bandwidth, None);
    let status = stdout(home, &["status"]);
    assert!(
        status.contains("tunnel api  -> 127.0.0.1:4000  cap none  devices 1"),
        "{status}"
    );
    assert!(
        status.contains("tunnel web  -> 127.0.0.1:3000  cap none  devices 1"),
        "{status}"
    );

    // SIGTERM stops serve cleanly: devices see code 4 and the lock is free.
    let pid = s.child.id().unwrap().to_string();
    std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap();
    let exit = within("serve exit", s.child.wait()).await.unwrap();
    assert!(exit.success(), "{exit}");
    for ready in [web, api] {
        let closed = within("shutdown close", ready.conn.closed()).await;
        assert_eq!(closed.to_string(), "closed by peer: shutting down (code 4)");
        within("close", ready.endpoint.close()).await;
    }
    assert_eq!(field(&stdout(home, &["status"]), "serve"), "not running");
}

#[test]
fn rotate_key_validates_home_and_flags() {
    let missing = tempfile::tempdir().unwrap();
    voidwire(missing.path())
        .arg("rotate-key")
        .assert()
        .failure()
        .stderr(contains("no state at"));

    let home = tempfile::tempdir().unwrap();
    Store::open(&store_path(home.path())).unwrap();
    voidwire(home.path())
        .arg("rotate-key")
        .assert()
        .failure()
        .stderr(contains("no server key at"));

    register(home.path(), &["--port", "3000"]);
    stdout(home.path(), &["status"]);
    for bad in ["0.5d", "91d", "-5s", "abc", ""] {
        let arg = format!("--grace={bad}");
        voidwire(home.path())
            .args(["rotate-key", &arg])
            .assert()
            .failure()
            .stderr(contains("invalid --grace"));
    }
    voidwire(home.path())
        .args(["rotate-key", "--grace", "1d", "--revoke-devices"])
        .assert()
        .failure()
        .stderr(contains("--revoke-devices requires --grace 0"));
    voidwire(home.path())
        .args(["rotate-key", "--end-grace", "--grace", "1d"])
        .assert()
        .failure();
    voidwire(home.path())
        .args(["rotate-key", "--end-grace", "--revoke-devices"])
        .assert()
        .failure();
}

#[test]
fn rotate_key_offline_grace_status_audit_and_end_grace() {
    let home = served_home();
    let old_id = field(&stdout(home.path(), &["status"]), "server id").to_owned();
    stdout(home.path(), &["link", "--name", "web", "--label", "laptop"]);
    stdout(home.path(), &["link", "--name", "web", "--label", "phone"]);

    let rotated = stdout(home.path(), &["rotate-key"]);
    assert!(rotated.contains("server key rotated:"), "{rotated}");
    assert!(rotated.contains("grace key active until"), "{rotated}");
    assert!(
        rotated.contains("cancelled 2 unused pairing links"),
        "{rotated}"
    );
    assert!(home.path().join("server.key.old").exists());

    let status = stdout(home.path(), &["status"]);
    let new_id = field(&status, "server id").to_owned();
    assert_ne!(new_id, old_id);
    assert!(
        status.contains(&format!("grace key   {old_id} (until ")),
        "{status}"
    );

    let audit = stdout(home.path(), &["audit"]);
    let key_rotated = audit
        .lines()
        .find(|l| l.contains("  key_rotated  "))
        .unwrap_or_else(|| panic!("no key_rotated in {audit}"));
    assert!(!key_rotated.contains("tunnel="), "{key_rotated}");

    let ended = stdout(home.path(), &["rotate-key", "--end-grace"]);
    assert!(
        ended.contains(&format!("grace period ended; removed old key {old_id}")),
        "{ended}"
    );
    assert!(!home.path().join("server.key.old").exists());
    assert!(!stdout(home.path(), &["status"]).contains("grace key"));

    let audit = stdout(home.path(), &["audit"]);
    let grace_ended = audit
        .lines()
        .find(|l| l.contains("  grace_ended  "))
        .unwrap_or_else(|| panic!("no grace_ended in {audit}"));
    assert!(!grace_ended.contains("tunnel="), "{grace_ended}");

    let again = stdout(home.path(), &["rotate-key", "--end-grace"]);
    assert!(again.contains("no active grace period"), "{again}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rotate_key_immediate_cutover_with_revoke_devices() {
    let s = Serving::start(&["--port", "3000"]).await;
    let home = s.home.path();
    let old_id = field(&s.startup, "server id").to_owned();
    let link = link_in(&stdout(
        home,
        &["link", "--name", "web", "--label", "laptop"],
    ));
    let ready = enroll_with(&link).await;

    let rotated = stdout(home, &["rotate-key", "--grace", "0", "--revoke-devices"]);
    assert!(
        rotated.contains("old key removed immediately (no grace period)"),
        "{rotated}"
    );
    assert!(
        rotated.contains("revoked 1 device across all tunnels"),
        "{rotated}"
    );
    assert!(!home.join("server.key.old").exists());
    assert_eq!(
        stdout(home, &["devices", "--name", "web"]),
        "(no devices)\n"
    );

    let status = stdout(home, &["status"]);
    let new_id = field(&status, "server id").to_owned();
    assert_ne!(new_id, old_id);
    assert!(!status.contains("grace key"), "{status}");

    let audit = stdout(home, &["audit"]);
    let key_rotated = audit
        .lines()
        .find(|l| l.contains("  key_rotated  "))
        .unwrap_or_else(|| panic!("no key_rotated in {audit}"));
    assert!(
        key_rotated.contains("grace=none revoked=1"),
        "{key_rotated}"
    );

    let new_pairing = Pairing {
        server: new_id.parse().unwrap(),
        ..ready.pairing.clone()
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match timeout(
            Duration::from_secs(3),
            connect(&new_pairing, &ClientOptions::default()),
        )
        .await
        {
            Ok(Err(ClientError::AuthFailed)) => break,
            Ok(Ok(conn)) => {
                conn.endpoint.close().await;
                panic!("revoked device connected to new server id");
            }
            _ if Instant::now() < deadline => sleep(Duration::from_millis(200)).await,
            other => panic!("revoked device was not refused with auth_failed: {other:?}"),
        }
    }
    within("close", ready.endpoint.close()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rotate_key_on_live_serve_updates_status_cancels_old_link_and_accepts_new_link() {
    let s = Serving::start(&["--port", "3000"]).await;
    let home = s.home.path();
    let old_id = field(&s.startup, "server id").to_owned();
    let old_link = link_in(&stdout(
        home,
        &["link", "--name", "web", "--label", "unused"],
    ));

    stdout(home, &["rotate-key"]);
    let status = stdout(home, &["status"]);
    let new_id = field(&status, "server id").to_owned();
    assert_ne!(new_id, old_id);
    assert!(
        status.contains(&format!("grace key   {old_id} (until ")),
        "{status}"
    );

    // Enrolling on the new server key proves the running serve has picked up
    // the rotation and moved the old key into grace mode.
    let new_link = link_in(&stdout(
        home,
        &["link", "--name", "web", "--label", "fresh"],
    ));
    assert_eq!(new_link.server.to_string(), new_id);
    let ready = enroll_with(&new_link).await;
    within("close", ready.endpoint.close()).await;

    let fresh = tempfile::tempdir().unwrap();
    let old_res = within(
        "old link enroll",
        enroll(fresh.path(), &old_link, &ClientOptions::default()),
    )
    .await;
    assert!(
        matches!(old_res, Err(ClientError::AuthFailed)),
        "expected AuthFailed for cancelled link, got {old_res:?}"
    );
}
