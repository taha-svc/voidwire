//! CLI tests for `VOIDWIRE_RELAY_CA`: extra PEM roots for the relay's TLS
//! certificate, for relays with a private CA.

use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use assert_cmd::Command;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use iroh_relay::server::testing::self_signed_tls_certs_and_config;
use iroh_relay::server::{CertConfig, RelayConfig, ServerConfig, TlsConfig};
use predicates::str::contains;
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout};
use tokio::time::timeout;

/// `voidwire --home <dir>/server --client-home <dir>/client` with
/// `VOIDWIRE_RELAY_CA=<ca>` and the other variables cleared.
fn voidwire_command(dir: &Path, ca: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_voidwire"));
    cmd.arg("--home")
        .arg(dir.join("server"))
        .arg("--client-home")
        .arg(dir.join("client"))
        .env("VOIDWIRE_RELAY_CA", ca)
        .env_remove("VOIDWIRE_RELAY")
        .env_remove("VOIDWIRE_HOME")
        .env_remove("VOIDWIRE_CLIENT_HOME");
    cmd
}

/// [`voidwire_command`] for assertions.
fn voidwire(dir: &Path, ca: &Path) -> Command {
    let mut cmd = Command::from_std(voidwire_command(dir, ca));
    // why: a command that wrongly starts serving fails instead of hanging.
    cmd.timeout(Duration::from_secs(30));
    cmd
}

#[test]
fn a_missing_or_certificate_free_relay_ca_file_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty.pem");
    fs::write(&empty, "").unwrap();
    let no_certs = dir.path().join("no-certs.pem");
    fs::write(&no_certs, "not a certificate\n").unwrap();
    let cases = [
        (dir.path().join("missing.pem"), "reading"),
        (empty, "no certificates in"),
        (no_certs, "no certificates in"),
    ];
    let commands: [&[&str]; 3] = [
        &[
            "serve",
            "--port",
            "3000",
            "--relay",
            "http://127.0.0.1:3340",
        ],
        &["connect", "web"],
        &["probe", "web"],
    ];
    for (ca, why) in &cases {
        for args in commands {
            voidwire(dir.path(), ca)
                .args(args)
                .assert()
                .failure()
                .stderr(contains("VOIDWIRE_RELAY_CA"))
                .stderr(contains(*why))
                .stderr(contains(ca.display().to_string()));
        }
    }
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

/// [`voidwire_command`] with `args` as a child with stdout piped, killed
/// when dropped.
fn spawn(dir: &Path, ca: &Path, args: &[&str]) -> (Child, Lines<BufReader<ChildStdout>>) {
    let mut child = tokio::process::Command::from(voidwire_command(dir, ca))
        .args(args)
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap()).lines();
    (child, lines)
}

// why: multi_thread, so the in-process relay keeps running while the test
// thread waits on a CLI command.
#[tokio::test(flavor = "multi_thread")]
async fn serve_connect_and_probe_trust_a_relay_certificate_from_voidwire_relay_ca() {
    let (certs, server_config) = self_signed_tls_certs_and_config();
    let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
    let cert = CertConfig::Manual { server_config };
    relay.tls = Some(TlsConfig::new((Ipv4Addr::LOCALHOST, 0), cert));
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let relay = iroh_relay::server::Server::spawn(config).await.unwrap();
    let relay_url = format!("https://{}", relay.https_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(&certs[0])
    );
    fs::write(&ca, pem).unwrap();

    // why: --bind all, so the test doesn't depend on a default route.
    let serve_args = [
        "serve", "--port", "3000", "--relay", &relay_url, "--bind", "all", "--link",
    ];
    let (_serve, mut serve_out) = spawn(dir.path(), &ca, &serve_args);
    let link = line_starting(&mut serve_out, "voidwire://").await;
    line_starting(&mut serve_out, "online").await;
    let (mut connect, mut connect_out) = spawn(dir.path(), &ca, &["connect", &link]);
    line_starting(&mut connect_out, "listening on ").await;
    connect.start_kill().unwrap();
    within("connect exit", connect.wait()).await.unwrap();
    let probe = voidwire(dir.path(), &ca)
        .args(["probe", "web"])
        .assert()
        .success();
    let probe = String::from_utf8(probe.get_output().stdout.clone()).unwrap();
    assert!(probe.starts_with("ready: tunnel web "), "{probe}");
}
