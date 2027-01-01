//! End to end: an in-process relay, `voidwire serve` and `voidwire connect`
//! as child processes, and an echo app behind the tunnel.

use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use iroh_relay::server::{RelayConfig, ServerConfig};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdout};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

/// Fails the test instead of hanging when `fut` takes longer than `limit`.
async fn within<T>(what: &str, limit: Duration, fut: impl Future<Output = T>) -> T {
    timeout(limit, fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: no result within {limit:?}"))
}

/// Reads `lines` until one starts with `prefix`, and returns it.
async fn line_starting(lines: &mut Lines<BufReader<ChildStdout>>, prefix: &str) -> String {
    within(prefix, Duration::from_secs(10), async {
        let mut seen = String::new();
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.starts_with(prefix) {
                return line;
            }
            seen.push_str(&line);
            seen.push('\n');
        }
        panic!("exited before {prefix:?}: {seen}");
    })
    .await
}

/// A `voidwire` child with stdout piped, killed when dropped.
fn spawn(args: &[&str]) -> (Child, Lines<BufReader<ChildStdout>>) {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_voidwire"))
        .args(args)
        .env_remove("VOIDWIRE_RELAY")
        .env_remove("VOIDWIRE_RELAY_CA")
        .env_remove("VOIDWIRE_HOME")
        .env_remove("VOIDWIRE_CLIENT_HOME")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap()).lines();
    (child, lines)
}

/// A running `voidwire --home <home> serve --relay <relay> --bind all <args>`.
struct Serve {
    child: Child,
    /// What serve printed up to its `online` line.
    startup: String,
    // why: kept open, so the child's later prints don't hit a closed pipe.
    _stdout: Lines<BufReader<ChildStdout>>,
}

/// Starts serve and waits until it is online.
async fn serve(home: &Path, relay: &str, args: &[&str]) -> Serve {
    let home = home.to_str().unwrap();
    // why: --bind all, so the test doesn't depend on a default route.
    let base = ["--home", home, "serve", "--relay", relay, "--bind", "all"];
    let (child, mut lines) = spawn(&[&base[..], args].concat());
    let mut startup = String::new();
    within("serve online", Duration::from_secs(10), async {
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
    Serve {
        child,
        startup,
        _stdout: lines,
    }
}

/// An app on loopback that echoes every connection back to it.
async fn echo_app() -> u16 {
    let app = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = app.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = app.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut read, mut write) = tcp.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    port
}

/// `len` bytes that don't repeat in any short period, so a reordered or
/// dropped chunk changes the digest.
fn pattern(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            // why: xorshift32, a cheap generator with no dependency.
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// Sends `data` through `addr` and returns the SHA-256 of what came back.
async fn echo_digest(addr: &str, data: Vec<u8>) -> std::io::Result<Vec<u8>> {
    let tcp = TcpStream::connect(addr).await?;
    let (mut read, mut write) = tcp.into_split();
    let send = tokio::spawn(async move {
        write.write_all(&data).await?;
        write.shutdown().await
    });
    let mut hash = Sha256::new();
    let mut buf = vec![0; 64 * 1024];
    loop {
        let n = read.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    send.await.unwrap()?;
    Ok(hash.finalize().to_vec())
}

// why: multi_thread, so the in-process relay and the echo app keep running
// while the test thread waits on the tunnel.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_moves_32_mib_and_4_connections_and_comes_back_after_serve_is_killed() {
    let mut config = ServerConfig::default();
    config.relay = Some(RelayConfig::new((Ipv4Addr::LOCALHOST, 0)));
    let relay = iroh_relay::server::Server::spawn(config).await.unwrap();
    let relay = format!("http://{}", relay.http_addr().unwrap());
    let app = echo_app().await.to_string();
    let home = tempfile::tempdir().unwrap();
    let client = tempfile::tempdir().unwrap();

    let mut server = serve(home.path(), &relay, &["--port", &app, "--link"]).await;
    let link = server
        .startup
        .lines()
        .find(|l| l.starts_with("voidwire://"));
    let link = link.unwrap_or_else(|| panic!("no link in {}", server.startup));
    let client_home = client.path().to_str().unwrap();
    let (_connect, mut connect_out) = spawn(&["--client-home", client_home, "connect", link]);
    let listening = line_starting(&mut connect_out, "listening on ").await;
    let addr = listening.split(' ').nth(2).unwrap().to_owned();

    let data = pattern(1, 32 * 1024 * 1024);
    let sent = Sha256::digest(&data).to_vec();
    let echoed = within("32 MiB", Duration::from_secs(20), echo_digest(&addr, data)).await;
    assert_eq!(echoed.unwrap(), sent, "32 MiB came back changed");

    let mut connections = JoinSet::new();
    for seed in 2..6 {
        let addr = addr.clone();
        connections.spawn(async move {
            let data = pattern(seed, 1024 * 1024);
            let sent = Sha256::digest(&data).to_vec();
            (echo_digest(&addr, data).await.unwrap(), sent)
        });
    }
    let results = within(
        "4 connections",
        Duration::from_secs(10),
        connections.join_all(),
    )
    .await;
    for (echoed, sent) in results {
        assert_eq!(echoed, sent, "a concurrent connection came back changed");
    }

    // A hard kill: the client only notices when the 15 s connection idle
    // timeout ends its relay path, so local connections fail until then.
    server.child.start_kill().unwrap();
    within("serve exit", Duration::from_secs(5), server.child.wait())
        .await
        .unwrap();
    let _restarted = serve(home.path(), &relay, &[]).await;
    let restarted_at = Instant::now();
    let data = pattern(6, 64 * 1024);
    let sent = Sha256::digest(&data).to_vec();
    loop {
        let attempt = timeout(Duration::from_secs(8), echo_digest(&addr, data.clone())).await;
        if matches!(&attempt, Ok(Ok(echoed)) if *echoed == sent) {
            break;
        }
        assert!(
            restarted_at.elapsed() < Duration::from_secs(25),
            "no working connection 25 s after the restart: {attempt:?}"
        );
        sleep(Duration::from_millis(200)).await;
    }
}

/// Runs `voidwire <args>` to completion and returns its stdout.
fn run_cli(args: &[&str]) -> String {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_voidwire"))
        .args(args)
        .env_remove("VOIDWIRE_RELAY")
        .env_remove("VOIDWIRE_RELAY_CA")
        .env_remove("VOIDWIRE_HOME")
        .env_remove("VOIDWIRE_CLIENT_HOME")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "voidwire {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

// why: multi_thread, so the in-process relay and the echo app keep running
// while the test thread drives live rotation.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_connect_migrates_across_live_rotate_key() {
    let mut config = ServerConfig::default();
    config.relay = Some(RelayConfig::new((Ipv4Addr::LOCALHOST, 0)));
    let relay = iroh_relay::server::Server::spawn(config).await.unwrap();
    let relay = format!("http://{}", relay.http_addr().unwrap());
    let app = echo_app().await.to_string();
    let home = tempfile::tempdir().unwrap();
    let client = tempfile::tempdir().unwrap();
    let home_arg = home.path().to_str().unwrap();
    let client_arg = client.path().to_str().unwrap();

    let server = serve(home.path(), &relay, &["--port", &app, "--link"]).await;
    let old_server = server
        .startup
        .lines()
        .find_map(|l| l.strip_prefix("server id "))
        .unwrap_or_else(|| panic!("no server id in {}", server.startup))
        .trim()
        .to_owned();
    let link = server
        .startup
        .lines()
        .find(|l| l.starts_with("voidwire://"))
        .unwrap_or_else(|| panic!("no link in {}", server.startup));
    let (_connect, mut connect_out) = spawn(&["--client-home", client_arg, "connect", link]);
    let listening = line_starting(&mut connect_out, "listening on ").await;
    let addr = listening.split(' ').nth(2).unwrap().to_owned();

    let data = pattern(7, 64 * 1024);
    let sent = Sha256::digest(&data).to_vec();
    let echoed = within(
        "initial echo",
        Duration::from_secs(10),
        echo_digest(&addr, data.clone()),
    )
    .await;
    assert_eq!(echoed.unwrap(), sent);

    let rotated = run_cli(&["--home", home_arg, "rotate-key"]);
    let new_server = rotated
        .lines()
        .find_map(|l| l.strip_prefix("server key rotated: "))
        .and_then(|rest| rest.split(" -> ").nth(1))
        .unwrap_or_else(|| panic!("no rotated line in {rotated}"))
        .trim()
        .to_owned();
    assert_ne!(new_server, old_server);

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let whoami = run_cli(&["--client-home", client_arg, "whoami"]);
        if whoami.contains(&new_server) && !whoami.contains(&old_server) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "connect did not migrate to {new_server} within 10 s; whoami={whoami}"
        );
        sleep(Duration::from_millis(200)).await;
    }

    let data = pattern(8, 64 * 1024);
    let sent = Sha256::digest(&data).to_vec();
    let echoed = within(
        "post-rotation echo",
        Duration::from_secs(10),
        echo_digest(&addr, data),
    )
    .await;
    assert_eq!(echoed.unwrap(), sent);

    run_cli(&["--home", home_arg, "rotate-key", "--end-grace"]);
    let data = pattern(9, 64 * 1024);
    let sent = Sha256::digest(&data).to_vec();
    let echoed = within(
        "post-end-grace echo",
        Duration::from_secs(10),
        echo_digest(&addr, data),
    )
    .await;
    assert_eq!(echoed.unwrap(), sent);
    let whoami = run_cli(&["--client-home", client_arg, "whoami"]);
    assert!(whoami.contains(&new_server), "{whoami}");
    assert!(!whoami.contains(&old_server), "{whoami}");
}

// why: rotating the server key closes the old QUIC connection with code 5, so
// a TCP stream open mid-transfer drops cleanly instead of hanging, and the
// next local TCP connection migrates to the new server key.
#[tokio::test(flavor = "multi_thread")]
async fn an_in_flight_tcp_stream_drops_cleanly_on_rotate_key_and_the_next_succeeds() {
    let mut config = ServerConfig::default();
    config.relay = Some(RelayConfig::new((Ipv4Addr::LOCALHOST, 0)));
    let relay = iroh_relay::server::Server::spawn(config).await.unwrap();
    let relay = format!("http://{}", relay.http_addr().unwrap());
    let app = echo_app().await.to_string();
    let home = tempfile::tempdir().unwrap();
    let client = tempfile::tempdir().unwrap();
    let home_arg = home.path().to_str().unwrap();
    let client_arg = client.path().to_str().unwrap();

    let server = serve(home.path(), &relay, &["--port", &app, "--link"]).await;
    let old_server = server
        .startup
        .lines()
        .find_map(|l| l.strip_prefix("server id "))
        .unwrap_or_else(|| panic!("no server id in {}", server.startup))
        .trim()
        .to_owned();
    let link = server
        .startup
        .lines()
        .find(|l| l.starts_with("voidwire://"))
        .unwrap_or_else(|| panic!("no link in {}", server.startup));
    let (_connect, mut connect_out) = spawn(&["--client-home", client_arg, "connect", link]);
    let listening = line_starting(&mut connect_out, "listening on ").await;
    let addr = listening.split(' ').nth(2).unwrap().to_owned();

    // Open a TCP stream and exchange a chunk without closing either half.
    let mut inflight = within("open inflight tcp", Duration::from_secs(5), async {
        TcpStream::connect(&addr).await.unwrap()
    })
    .await;
    let probe = b"in-flight-before-rotate";
    within("inflight echo", Duration::from_secs(5), async {
        inflight.write_all(probe).await.unwrap();
        let mut buf = vec![0; probe.len()];
        inflight.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, probe);
    })
    .await;

    let rotated = run_cli(&["--home", home_arg, "rotate-key"]);
    let new_server = rotated
        .lines()
        .find_map(|l| l.strip_prefix("server key rotated: "))
        .and_then(|rest| rest.split(" -> ").nth(1))
        .unwrap_or_else(|| panic!("no rotated line in {rotated}"))
        .trim()
        .to_owned();
    assert_ne!(new_server, old_server);

    // The in-flight stream must terminate promptly (EOF or reset), not hang.
    let mut buf = [0u8; 64];
    let drop_result = within(
        "inflight stream drop",
        Duration::from_secs(10),
        inflight.read(&mut buf),
    )
    .await;
    match drop_result {
        Ok(0) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("expected in-flight stream to close cleanly, got {other:?}"),
    }

    // A new local TCP connection succeeds against the rotated server.
    let data = pattern(10, 64 * 1024);
    let sent = Sha256::digest(&data).to_vec();
    let echoed = within(
        "post-rotation echo",
        Duration::from_secs(10),
        echo_digest(&addr, data),
    )
    .await;
    assert_eq!(echoed.unwrap(), sent);

    let whoami = run_cli(&["--client-home", client_arg, "whoami"]);
    assert!(whoami.contains(&new_server), "{whoami}");
    assert!(!whoami.contains(&old_server), "{whoami}");
}
