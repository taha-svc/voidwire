//! CLI tests for `service`: the systemd unit and launchd plist, and
//! `--install`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use assert_cmd::Command;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use predicates::str::contains;
use voidwire_cli::service::{render_launchd_plist, render_systemd_unit};

// why: `&` and the space need quoting in the unit and escaping in the plist.
const HOME: &str = "/srv/tom & jerry";
const EXE: &str = "/opt/voidwire/bin/voidwire";

#[test]
fn systemd_unit_runs_serve_for_the_home_and_restarts_it() {
    // 0.1's unit with ExecStart running the binary; the name's hash is
    // `printf '%s' '/srv/tom & jerry' | sha256sum`, first 8 hex digits.
    let expected = r#"[Unit]
Description=voidwire "server-7f2a0f36" (end-to-end encrypted tunnel server)
Documentation=https://github.com/taha-svc/voidwire
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/voidwire/bin/voidwire serve --home "/srv/tom & jerry"
Environment="VOIDWIRE_HOME=/srv/tom & jerry"
Restart=always
RestartSec=3
# Hardening: the daemon only needs its state directory and outbound network.
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths="/srv/tom & jerry"
LimitNOFILE=4096

[Install]
WantedBy=default.target
"#;
    let unit = render_systemd_unit(Path::new(HOME), Path::new(EXE), None, &[]).unwrap();
    assert_eq!(unit, expected);
}

#[test]
fn launchd_plist_runs_serve_for_the_home_and_keeps_it_alive() {
    // 0.1's plist with ProgramArguments running the binary.
    let expected = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>dev.voidwire.server-7f2a0f36</string>
    <key>ProgramArguments</key>
    <array>
      <string>/opt/voidwire/bin/voidwire</string>
      <string>serve</string>
      <string>--home</string>
      <string>/srv/tom &amp; jerry</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
      <key>VOIDWIRE_HOME</key>
      <string>/srv/tom &amp; jerry</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/srv/tom &amp; jerry/logs/server-7f2a0f36.out.log</string>
    <key>StandardErrorPath</key>
    <string>/srv/tom &amp; jerry/logs/server-7f2a0f36.err.log</string>
</dict>
</plist>
"#;
    let plist = render_launchd_plist(Path::new(HOME), Path::new(EXE), None, &[]);
    assert_eq!(plist, expected);
}

#[test]
fn a_relay_ca_goes_into_the_unit_and_plist_environment() {
    let ca = Path::new("/etc/voidwire/relay & ca.pem");
    let unit = render_systemd_unit(Path::new(HOME), Path::new(EXE), Some(ca), &[]).unwrap();
    let env = "Environment=\"VOIDWIRE_HOME=/srv/tom & jerry\"
Environment=\"VOIDWIRE_RELAY_CA=/etc/voidwire/relay & ca.pem\"
Restart=always
";
    assert!(unit.contains(env), "{unit}");
    let plist = render_launchd_plist(Path::new(HOME), Path::new(EXE), Some(ca), &[]);
    let env = "      <key>VOIDWIRE_HOME</key>
      <string>/srv/tom &amp; jerry</string>
      <key>VOIDWIRE_RELAY_CA</key>
      <string>/etc/voidwire/relay &amp; ca.pem</string>
    </dict>
";
    assert!(plist.contains(env), "{plist}");
}

#[test]
fn systemd_unit_escapes_specifiers_in_every_word_and_variables_in_exec_start() {
    // why: systemd reads `%h` as the user's home in all three settings, and
    // `${HOME}` as a variable in ExecStart= only.
    let ca = Path::new("/etc/%i/$CA.pem");
    let unit = render_systemd_unit(Path::new("/srv/%h"), Path::new(EXE), Some(ca), &[]).unwrap();
    let lines = "ExecStart=/opt/voidwire/bin/voidwire serve --home /srv/%%h
Environment=VOIDWIRE_HOME=/srv/%%h
Environment=\"VOIDWIRE_RELAY_CA=/etc/%%i/$CA.pem\"
Restart=always
";
    assert!(unit.contains(lines), "{unit}");
    assert!(unit.contains("\nReadWritePaths=/srv/%%h\n"), "{unit}");

    let exe = Path::new("/opt/$v/%n/voidwire");
    let unit = render_systemd_unit(Path::new("/srv/${HOME}"), exe, None, &[]).unwrap();
    let lines = "ExecStart=\"/opt/$$v/%%n/voidwire\" serve --home \"/srv/$${HOME}\"
Environment=\"VOIDWIRE_HOME=/srv/${HOME}\"
Restart=always
";
    assert!(unit.contains(lines), "{unit}");
    assert!(
        unit.contains("\nReadWritePaths=\"/srv/${HOME}\"\n"),
        "{unit}"
    );
}

/// `voidwire --home <home> service`, with HOME and XDG_CONFIG_HOME in `user`
/// and `systemctl` and `launchctl` stubs that leave `<user>/ran` if run.
fn service(user: &Path, home: &Path) -> Command {
    let bin = user.join("bin");
    fs::create_dir_all(&bin).unwrap();
    for tool in ["systemctl", "launchctl"] {
        let stub = bin.join(tool);
        fs::write(
            &stub,
            format!("#!/bin/sh\ntouch '{}'\n", user.join("ran").display()),
        )
        .unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let mut cmd = Command::cargo_bin("voidwire").unwrap();
    cmd.arg("--home")
        .arg(home)
        .arg("service")
        .env("HOME", user)
        .env("XDG_CONFIG_HOME", user.join("config"))
        .env("PATH", path)
        .env_remove("VOIDWIRE_RELAY")
        .env_remove("VOIDWIRE_RELAY_CA")
        .env_remove("VOIDWIRE_HOME")
        .timeout(Duration::from_secs(30));
    cmd
}

/// The stdout of a successful `cmd`.
fn stdout(cmd: &mut Command) -> String {
    let out = cmd.assert().success();
    String::from_utf8(out.get_output().stdout.clone()).unwrap()
}

/// The voidwire binary the tests run, as a unit names it.
fn exe() -> PathBuf {
    fs::canonicalize(assert_cmd::cargo::cargo_bin("voidwire")).unwrap()
}

#[test]
fn install_registers_the_tunnel_saves_the_relays_writes_the_unit_and_prints_how_to_start_it() {
    let user = tempfile::tempdir().unwrap();
    // why: the default home under the temp HOME, so the unit is `server`.
    let home = user.path().join(".voidwire");
    let args = [
        "--systemd",
        "--install",
        "--port",
        "3000",
        "--bandwidth",
        "2m",
        "--relay",
        "http://127.0.0.1:3340",
    ];
    let out = stdout(service(user.path(), &home).args(args));

    let unit = user
        .path()
        .join("config/systemd/user/voidwire-server.service");
    let expected = format!(
        "registered tunnel \"web\" -> 127.0.0.1:3000
wrote {} (systemd); it serves every tunnel registered in {}
activate with:
  systemctl --user daemon-reload
  systemctl --user enable --now voidwire-server.service
  # optional, to start at boot without an active login session: loginctl enable-linger $USER
",
        unit.display(),
        home.display()
    );
    assert_eq!(out, expected);
    let text = fs::read_to_string(&unit).unwrap();
    let exec = format!(
        "\nExecStart={} serve --home {}\n",
        exe().display(),
        home.display()
    );
    assert!(text.contains(&exec), "{text}");
    assert!(text.contains("Description=voidwire \"server\" "), "{text}");
    assert!(
        !user.path().join("ran").exists(),
        "an activation command ran"
    );

    let mut status = Command::cargo_bin("voidwire").unwrap();
    let status = stdout(status.arg("--home").arg(&home).arg("status"));
    assert!(
        status.contains("relays      http://127.0.0.1:3340/\n"),
        "{status}"
    );
    assert!(
        status.contains("tunnel web  -> 127.0.0.1:3000  cap 2m/s  devices 0"),
        "{status}"
    );
}

#[test]
fn launchd_install_writes_the_agent_makes_its_log_dir_and_prints_how_to_load_it() {
    let user = tempfile::tempdir().unwrap();
    let home = user.path().join("other home");
    let args = ["--launchd", "--install", "--relay", "relay.example.com"];
    let out = stdout(service(user.path(), &home).args(args));

    // why: the hash is not recomputed here; the snapshot tests pin it.
    let agents = user.path().join("Library/LaunchAgents");
    let plist = fs::read_dir(&agents)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let file = plist.file_name().unwrap().to_str().unwrap().to_owned();
    assert!(file.starts_with("dev.voidwire.server-") && file.ends_with(".plist"));
    let shown = plist.display();
    let expected = format!(
        "wrote {shown} (launchd); it serves every tunnel registered in {}
activate with:
  launchctl bootout gui/$(id -u) {shown} 2>/dev/null || true
  launchctl bootstrap gui/$(id -u) {shown}
",
        home.display()
    );
    assert_eq!(out, expected);
    let text = fs::read_to_string(&plist).unwrap();
    let program = format!(
        "<string>{}</string>\n      <string>serve</string>",
        exe().display()
    );
    assert!(text.contains(&program), "{text}");
    assert!(home.join("logs").is_dir());
    assert!(
        !user.path().join("ran").exists(),
        "an activation command ran"
    );
    assert_eq!(
        fs::read_to_string(home.join("relays")).unwrap(),
        "https://relay.example.com/\n"
    );
}

#[test]
fn without_install_it_prints_the_unit_and_touches_nothing() {
    let user = tempfile::tempdir().unwrap();
    let home = user.path().join(".voidwire");
    let args = ["--systemd", "--port", "3000", "--name", "api"];
    let out = stdout(service(user.path(), &home).args(args));

    let unit = user
        .path()
        .join("config/systemd/user/voidwire-server.service");
    let head = format!(
        "# --install also registers tunnel \"api\" -> 127.0.0.1:3000\n# {}\n[Unit]\n",
        unit.display()
    );
    assert!(out.starts_with(&head), "{out}");
    assert!(out.ends_with("WantedBy=default.target\n"), "{out}");
    let entries: Vec<_> = fs::read_dir(user.path()).unwrap().flatten().collect();
    let names: Vec<_> = entries.iter().map(|e| e.file_name()).collect();
    assert_eq!(names, ["bin"], "only the test's stubs");

    // A trailing slash names the same home, as in the snapshots.
    let out = stdout(service(user.path(), Path::new("/srv/tom & jerry/")).arg("--systemd"));
    assert!(out.contains("/voidwire-server-7f2a0f36.service\n"), "{out}");
    assert!(out.contains(" --home \"/srv/tom & jerry\"\n"), "{out}");
}

#[test]
fn serves_privacy_flags_follow_the_home_in_the_unit_and_plist_only_when_given() {
    let user = tempfile::tempdir().unwrap();
    let home = user.path().join(".voidwire");
    let (exe, shown) = (exe(), home.display());
    let flags = ["--relay-only", "--bind", "all", "--portmap"];
    let out = stdout(service(user.path(), &home).arg("--systemd").args(flags));
    let exec = format!(
        "\nExecStart={} serve --home {shown} --relay-only --bind all --portmap\n",
        exe.display()
    );
    assert!(out.contains(&exec), "{out}");
    let out = stdout(service(user.path(), &home).arg("--systemd"));
    let exec = format!("\nExecStart={} serve --home {shown}\n", exe.display());
    assert!(out.contains(&exec), "{out}");

    let flags = ["--relay-only", "--bind", "primary", "--portmap"];
    let out = stdout(service(user.path(), &home).arg("--launchd").args(flags));
    let program = format!(
        "    <array>
      <string>{}</string>
      <string>serve</string>
      <string>--home</string>
      <string>{shown}</string>
      <string>--relay-only</string>
      <string>--bind</string>
      <string>primary</string>
      <string>--portmap</string>
    </array>
",
        exe.display()
    );
    assert!(out.contains(&program), "{out}");
    let out = stdout(service(user.path(), &home).arg("--launchd"));
    let program =
        format!("      <string>--home</string>\n      <string>{shown}</string>\n    </array>\n");
    assert!(out.contains(&program), "{out}");
}

#[test]
fn install_refuses_a_bad_tunnel_or_relay_before_writing_anything() {
    let user = tempfile::tempdir().unwrap();
    let home = user.path().join(".voidwire");
    let relay = "http://127.0.0.1:3340";
    let refused: [(&[&str], &str); 4] = [
        (&["--name", "Web", "--relay", relay], "invalid tunnel name"),
        (
            &["--host", "8.8.8.8", "--relay", relay],
            "loopback or private",
        ),
        (
            &["--relay", "http://relay.example.com"],
            "http:// only on loopback or private hosts",
        ),
        (&[], "--accept-default-relay"),
    ];
    for (args, why) in refused {
        service(user.path(), &home)
            .args(["--systemd", "--install", "--port", "3000"])
            .args(args)
            .assert()
            .failure()
            .stderr(contains(why));
    }
    assert!(!home.exists());
    assert!(!user.path().join("config").exists());
    service(user.path(), &home)
        .args(["--systemd", "--launchd"])
        .assert()
        .failure()
        .stderr(contains("cannot be used with"));
}

#[test]
fn systemd_refuses_a_home_with_a_newline_before_writing_anything() {
    let user = tempfile::tempdir().unwrap();
    // why: a newline would end the line in the unit and start a setting.
    let home = user.path().join("h\nExecStartPre=/bin/evil");
    let relay = "http://127.0.0.1:3340";
    for install in [&[][..], &["--install", "--relay", relay]] {
        service(user.path(), &home)
            .arg("--systemd")
            .args(install)
            .assert()
            .failure()
            .stdout("")
            .stderr(contains("has a control character"))
            .stderr(contains("h\\nExecStartPre=/bin/evil"));
    }
    assert!(!home.exists());
    assert!(!user.path().join("config").exists());
}

#[test]
fn systemd_unit_refuses_a_binary_or_relay_ca_path_with_a_control_character() {
    let (home, exe) = (Path::new(HOME), Path::new(EXE));
    let bad_exe = Path::new("/opt/voidwire\r/voidwire");
    let err = render_systemd_unit(home, bad_exe, None, &[]).unwrap_err();
    let why = r#"the voidwire binary path "/opt/voidwire\r/voidwire" has a control character"#;
    assert!(err.to_string().starts_with(why), "{err}");
    let bad_ca = Path::new("/etc/ca\u{1b}.pem");
    let err = render_systemd_unit(home, exe, Some(bad_ca), &[]).unwrap_err();
    let why = r#"the VOIDWIRE_RELAY_CA path "/etc/ca\u{1b}.pem" has a control character"#;
    assert!(err.to_string().starts_with(why), "{err}");
}

#[test]
fn service_puts_an_absolute_voidwire_relay_ca_in_the_unit_and_refuses_an_unreadable_one() {
    let user = tempfile::tempdir().unwrap();
    let home = user.path().join(".voidwire");
    let (certs, _) = iroh_relay::server::testing::self_signed_tls_certs_and_config();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(&certs[0])
    );
    fs::write(user.path().join("ca.pem"), pem).unwrap();
    let out = stdout(
        service(user.path(), &home)
            .current_dir(user.path())
            .env("VOIDWIRE_RELAY_CA", "ca.pem")
            .arg("--systemd"),
    );
    // why: the child resolves "ca.pem" against its working directory, which
    // getcwd reports canonicalized (macOS temp dirs sit behind /private).
    let env = format!(
        "\nEnvironment=VOIDWIRE_RELAY_CA={}\n",
        user.path().canonicalize().unwrap().join("ca.pem").display()
    );
    assert!(out.contains(&env), "{out}");

    let out = stdout(service(user.path(), &home).arg("--systemd"));
    assert!(!out.contains("VOIDWIRE_RELAY_CA"), "{out}");
    service(user.path(), &home)
        .env("VOIDWIRE_RELAY_CA", user.path().join("missing.pem"))
        .args(["--systemd", "--install", "--relay", "http://127.0.0.1:3340"])
        .assert()
        .failure()
        .stderr(contains("VOIDWIRE_RELAY_CA: reading"));
    assert!(!home.exists());
}
