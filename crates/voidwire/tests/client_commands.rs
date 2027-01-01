//! CLI tests for the client commands: connect, probe and whoami.

use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use assert_cmd::Command;
use iroh_relay::server::{RelayConfig, ServerConfig};
use predicates::str::contains;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdout};
use tokio::time::{Instant, sleep, timeout};
use voidwire_core::link::Link;

/// `voidwire --client-home <client_home>`, with the home variables cleared.
fn voidwire(client_home: &Path) -> Command {
    let mut cmd = Command::cargo_bin("voidwire").unwrap();
    cmd.arg("--client-home")
        .arg(client_home)
        .env_remove("VOIDWIRE_CLIENT_HOME")
        .env_remove("VOIDWIRE_HOME")
        // why: a command that wrongly starts listening fails instead of hanging.
        .timeout(Duration::from_secs(30));
    cmd
}

#[test]
fn whoami_says_so_when_there_are_no_pairings() {
    let client = tempfile::tempdir().unwrap();
    voidwire(client.path())
        .arg("whoami")
        .assert()
        .success()
        .stdout("(no pairings)\n");
}

#[test]
fn connect_and_probe_refuse_an_unknown_tunnel_or_a_0_1_link() {
    let client = tempfile::tempdir().unwrap();
    for command in ["connect", "probe"] {
        voidwire(client.path())
            .args([command, "api"])
            .assert()
            .failure()
            .stderr(contains("no pairing for tunnel \"api\""))
            .stderr(contains("pairing link"));
        voidwire(client.path())
            .args([command, "voidwire://v1#abc"])
            .assert()
            .failure()
            .stderr(contains("0.1 link"))
            .stderr(contains("ask the server for a new link"));
        // `-` takes a link from stdin, not a tunnel name.
        voidwire(client.path())
            .args([command, "-"])
            .write_stdin("api\n")
            .assert()
            .failure()
            .stderr(contains("the link on stdin: not a voidwire pairing link"));
    }
}

/// The stdout of a successful `voidwire --client-home <client_home> <args>`.
fn stdout(client_home: &Path, args: &[&str]) -> String {
    let out = voidwire(client_home).args(args).assert().success();
    String::from_utf8(out.get_output().stdout.clone()).unwrap()
}

/// Fails the test instead of hanging when `fut` takes over 10 s.
async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(10), fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: no result within 10 s"))
}

/// Reads `lines` until one starts with `prefix`, and returns it.
async fn line_starting(lines: &mut Lines<BufReader<ChildStdout>>, prefix: &str) -> String {
    within(prefix, async {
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
        .env_remove("VOIDWIRE_HOME")
        .env_remove("VOIDWIRE_CLIENT_HOME")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap()).lines();
    (child, lines)
}

/// Sends SIGTERM to `child` and checks it exits cleanly.
async fn terminate(child: &mut Child) {
    let pid = child.id().unwrap().to_string();
    std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap();
    let exit = within("exit", child.wait()).await.unwrap();
    assert!(exit.success(), "{exit}");
}

/// A tiny HTTP app on loopback that answers every request with `200 OK`.
async fn http_app() -> u16 {
    let app = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = app.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = app.accept().await.unwrap();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    let n = tcp.read(&mut buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                let response =
                    "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
                tcp.write_all(response.as_bytes()).await.unwrap();
                tcp.shutdown().await.unwrap();
            });
        }
    });
    port
}

/// An in-process relay without TLS, and a `voidwire serve` child on it.
struct Serving {
    child: Child,
    home: tempfile::TempDir,
    // why: kept open, so the child's later prints don't hit a closed pipe.
    _stdout: Lines<BufReader<ChildStdout>>,
    relay: iroh_relay::server::Server,
}

impl Serving {
    /// Runs `voidwire serve --port <port> --relay <relay> --bind all` until it
    /// is online.
    async fn start(port: u16) -> Self {
        let mut config = ServerConfig::default();
        config.relay = Some(RelayConfig::new((Ipv4Addr::LOCALHOST, 0)));
        let relay = iroh_relay::server::Server::spawn(config).await.unwrap();
        let relay_url = format!("http://{}", relay.http_addr().unwrap());
        let home = tempfile::tempdir().unwrap();
        let home_arg = home.path().to_str().unwrap();
        let port = port.to_string();
        // why: --bind all, so the test doesn't depend on a default route.
        let (child, mut lines) = spawn(&[
            "--home", home_arg, "serve", "--port", &port, "--relay", &relay_url, "--bind", "all",
        ]);
        line_starting(&mut lines, "online").await;
        Self {
            child,
            home,
            _stdout: lines,
            relay,
        }
    }

    /// A fresh pairing link for tunnel `web`, with `label`.
    fn link(&self, label: &str) -> String {
        let out = Command::cargo_bin("voidwire")
            .unwrap()
            .arg("--home")
            .arg(self.home.path())
            .args(["link", "--name", "web", "--label", label])
            .assert()
            .success();
        let out = String::from_utf8(out.get_output().stdout.clone()).unwrap();
        let link = out.lines().find(|l| l.starts_with("voidwire://"));
        link.unwrap_or_else(|| panic!("no link in {out}"))
            .to_owned()
    }
}

/// Sends a GET through `addr` and returns the whole response.
async fn get(addr: &str) -> String {
    let mut tcp = within("tcp connect", TcpStream::connect(addr))
        .await
        .unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\nhost: app\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    within("response", tcp.read_to_string(&mut response))
        .await
        .unwrap();
    response
}

// why: multi_thread, so the in-process relays keep running while the test
// thread waits on a CLI command.
#[tokio::test(flavor = "multi_thread")]
async fn connect_carries_http_whoami_lists_the_pairing_and_probe_finds_a_direct_path() {
    let app = http_app().await;
    let mut s = Serving::start(app).await;
    let client = tempfile::tempdir().unwrap();
    let client_arg = client.path().to_str().unwrap();
    let link = s.link("laptop");

    // why: the link was minted moments ago, so connect may need its retries.
    let (mut connect, mut lines) =
        spawn(&["--client-home", client_arg, "connect", &link, "--port", "0"]);
    let listening = line_starting(&mut lines, "listening on ").await;
    let server = Link::parse(&link).unwrap().server;
    let suffix = format!(" for tunnel web (server {})", server.fmt_short());
    assert!(listening.ends_with(&suffix), "{listening}");
    let addr = listening.split(' ').nth(2).unwrap();
    assert!(addr.starts_with("127.0.0.1:"), "{listening}");
    let response = get(addr).await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("\r\n\r\nok"), "{response}");
    terminate(&mut connect).await;
    let elsewhere = tempfile::tempdir().unwrap();
    voidwire(elsewhere.path())
        .args(["probe", &link])
        .assert()
        .failure()
        .stderr(contains("link was refused: it may be used, expired"));

    let whoami = stdout(client.path(), &["whoami"]);
    let device = whoami.split("  ").next().unwrap();
    assert!(
        device.len() == 32 && device.bytes().all(|c| c.is_ascii_hexdigit()),
        "{whoami}"
    );
    let relay = format!("http://{}/", s.relay.http_addr().unwrap());
    let rest = format!("  tunnel web  server {server}  relays {relay}  (laptop)\n");
    assert_eq!(whoami, format!("{device}{rest}"));
    let devices = Command::cargo_bin("voidwire")
        .unwrap()
        .arg("--home")
        .arg(s.home.path())
        .args(["devices", "--name", "web"])
        .assert()
        .success();
    let devices = String::from_utf8(devices.get_output().stdout.clone()).unwrap();
    assert!(
        devices.starts_with(&format!("{device}  enrolled ")),
        "{devices}"
    );

    // The tunnel name now finds the saved pairing.
    let started = Instant::now();
    let probe = stdout(client.path(), &["probe", "web"]);
    let took = started.elapsed();
    assert!(
        probe.starts_with("ready: tunnel web (server ")
            && probe.contains("bandwidth none, max streams 1024\n"),
        "{probe}"
    );
    let path = probe.lines().nth(1).unwrap();
    assert!(path.starts_with("path: direct (rtt "), "{probe}");
    assert!(took < Duration::from_secs(2), "probe took {took:?}");

    // A second server with a tunnel web: probe enrolls from its link, then
    // the bare name is ambiguous.
    let other = Serving::start(app).await;
    let other_link = other.link("phone");
    let probe = stdout(client.path(), &["probe", &other_link]);
    assert!(probe.contains("\npath: "), "{probe}");
    let other_server = Link::parse(&other_link).unwrap().server;
    voidwire(client.path())
        .args(["connect", "web"])
        .assert()
        .failure()
        .stderr(contains("tunnel \"web\" is paired with several servers"))
        .stderr(contains(server.to_string()))
        .stderr(contains(other_server.to_string()));
    assert_eq!(stdout(client.path(), &["whoami"]).lines().count(), 2);
    terminate(&mut s.child).await;
}

// why: multi_thread, as above.
#[tokio::test(flavor = "multi_thread")]
async fn connect_and_probe_read_the_link_from_stdin_given_a_dash() {
    let app = http_app().await;
    let mut s = Serving::start(app).await;
    let client = tempfile::tempdir().unwrap();
    let client_arg = client.path().to_str().unwrap();
    let link = s.link("laptop");

    // why: the link was minted moments ago, so probe may need its retries.
    let out = voidwire(client.path())
        .args(["probe", "-"])
        .write_stdin(format!("  {link}  \n"))
        .assert()
        .success();
    let probe = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(probe.starts_with("ready: tunnel web (server "), "{probe}");

    // The used link on stdin finds the pairing probe saved. stdin stays open,
    // since connect reads one line.
    let mut connect = tokio::process::Command::new(env!("CARGO_BIN_EXE_voidwire"))
        .args(["--client-home", client_arg, "connect", "-"])
        .env_remove("VOIDWIRE_CLIENT_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = connect.stdin.take().unwrap();
    let line = format!("{link}\n");
    within("stdin", stdin.write_all(line.as_bytes()))
        .await
        .unwrap();
    let mut lines = BufReader::new(connect.stdout.take().unwrap()).lines();
    let listening = line_starting(&mut lines, "listening on ").await;
    assert!(listening.contains(" for tunnel web "), "{listening}");
    let response = get(listening.split(' ').nth(2).unwrap()).await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    terminate(&mut connect).await;
    assert_eq!(stdout(client.path(), &["whoami"]).lines().count(), 1);
    terminate(&mut s.child).await;
}

// why: multi_thread, so the in-process relay keeps running while the test
// thread waits on CLI commands.
#[tokio::test(flavor = "multi_thread")]
async fn probe_migrates_pairing_and_sibling_tunnel_after_rotation() {
    let app = http_app().await;
    let mut s = Serving::start(app).await;
    let app_str = app.to_string();
    let db_out = Command::cargo_bin("voidwire")
        .unwrap()
        .arg("--home")
        .arg(s.home.path())
        .args(["serve", "--port", &app_str, "--name", "db", "--link"])
        .assert()
        .success();
    let db_out = String::from_utf8(db_out.get_output().stdout.clone()).unwrap();
    let db_link = db_out
        .lines()
        .find(|l| l.starts_with("voidwire://"))
        .unwrap_or_else(|| panic!("no link in {db_out}"))
        .to_owned();
    let web_link = s.link("laptop");
    let old_server = Link::parse(&web_link).unwrap().server;

    let client = tempfile::tempdir().unwrap();
    voidwire(client.path())
        .args(["probe", &web_link])
        .assert()
        .success();
    voidwire(client.path())
        .args(["probe", &db_link])
        .assert()
        .success();
    let before = stdout(client.path(), &["whoami"]);
    assert_eq!(before.lines().count(), 2, "{before}");
    assert!(
        before
            .lines()
            .all(|l| l.contains(&format!("server {old_server}"))),
        "{before}"
    );

    Command::cargo_bin("voidwire")
        .unwrap()
        .arg("--home")
        .arg(s.home.path())
        .arg("rotate-key")
        .assert()
        .success();
    let new_server = Link::parse(&s.link("post-rotate")).unwrap().server;
    assert_ne!(new_server, old_server);

    // why: serve polls for key rotation every 500 ms and rebinds the old
    // endpoint as relay-only for grace, so retry until `probe web` sees `moved`
    // and connects to the new server key.
    let deadline = Instant::now() + Duration::from_secs(10);
    let expected = format!("ready: tunnel web (server {})", new_server.fmt_short());
    let (probe_out, probe_err) = loop {
        let out = voidwire(client.path())
            .args(["probe", "web"])
            .output()
            .unwrap();
        let stdout_s = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr_s = String::from_utf8_lossy(&out.stderr).into_owned();
        if out.status.success() && stdout_s.starts_with(&expected) {
            break (stdout_s, stderr_s);
        }
        assert!(
            Instant::now() < deadline,
            "probe web did not migrate to {new_server}: status={} stdout={stdout_s:?} stderr={stderr_s:?}",
            out.status
        );
        sleep(Duration::from_millis(200)).await;
    };
    assert!(probe_out.starts_with(&expected), "{probe_out}");
    assert!(probe_err.contains("server key rotated:"), "{probe_err}");

    let after = stdout(client.path(), &["whoami"]);
    let lines: Vec<&str> = after.lines().collect();
    assert_eq!(lines.len(), 2, "{after}");
    assert!(
        lines.iter().any(|l| l.contains("  tunnel web  ")),
        "{after}"
    );
    assert!(lines.iter().any(|l| l.contains("  tunnel db  ")), "{after}");
    assert!(
        lines
            .iter()
            .all(|l| l.contains(&format!("server {new_server}"))),
        "{after}"
    );

    Command::cargo_bin("voidwire")
        .unwrap()
        .arg("--home")
        .arg(s.home.path())
        .args(["rotate-key", "--end-grace"])
        .assert()
        .success();
    let db_probe = stdout(client.path(), &["probe", "db"]);
    assert!(
        db_probe.starts_with(&format!(
            "ready: tunnel db (server {})",
            new_server.fmt_short()
        )),
        "{db_probe}"
    );
    terminate(&mut s.child).await;
}
