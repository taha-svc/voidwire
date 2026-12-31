//! `service`: the systemd user unit (Linux) or launchd LaunchAgent (macOS)
//! that keeps `voidwire serve` running for a home.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::{Args, ValueEnum};
use sha2::{Digest, Sha256};
use voidwire_core::home::default_home;
use voidwire_core::server::store_path;
use voidwire_core::store::{Store, Tunnel};

use crate::relay_ca::{RELAY_CA_ENV, relay_ca_path, relay_ca_tls_config};
use crate::relay_choice::choose_relays;
use crate::server_commands::{Bind, register, registration};

/// `service`'s flags.
#[derive(Args)]
pub struct ServiceArgs {
    /// Port of the app to expose; --install registers or updates the tunnel
    #[arg(long, short)]
    port: Option<u16>,
    /// Tunnel name [default: web]
    #[arg(long, short, requires = "port")]
    name: Option<String>,
    /// Host of the app: loopback or private
    #[arg(long, default_value = "127.0.0.1", requires = "port")]
    host: String,
    /// Cap per direction: 512k, 2m, 8mbit, bytes/s, or 0/off to clear it
    #[arg(long, short, requires = "port")]
    bandwidth: Option<String>,
    /// Relay to serve on, saved by --install; repeat for fallbacks
    /// [default: $VOIDWIRE_RELAY, saved relays, or https://relay.voidwire.dev
    /// with risk acceptance]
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
    /// default-route one [default: primary]
    #[arg(long, value_enum)]
    bind: Option<Bind>,
    /// Ask the router for a port mapping (UPnP, PCP, NAT-PMP)
    #[arg(long)]
    portmap: bool,
    /// A systemd user unit [default on Linux]
    #[arg(long, conflicts_with = "launchd")]
    systemd: bool,
    /// A launchd LaunchAgent [default on macOS]
    #[arg(long)]
    launchd: bool,
    /// Write the file and print the commands that start it, instead of
    /// printing the file
    #[arg(long)]
    install: bool,
}

/// Prints the unit or plist that serves `home`. With `--install`, registers
/// the `--port` tunnel, saves the relays, writes the file and prints the
/// commands that start it; it never runs them.
pub fn service(home: &Path, args: ServiceArgs) -> anyhow::Result<()> {
    // why: collecting the components drops a trailing `/` or `.`, so `h/` and
    // `h` name the same unit, as 0.1's path.resolve made them.
    let home: PathBuf = std::path::absolute(home)?.components().collect();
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
    // why: checked now, so the service doesn't restart forever on a bad file.
    relay_ca_tls_config()?;
    let relay_ca = relay_ca_path().map(std::path::absolute).transpose()?;
    let relay_ca = relay_ca.as_deref();
    let bind = args.bind.and_then(|b| b.to_possible_value());
    let mut serve_flags = vec![];
    if args.relay_only {
        serve_flags.push("--relay-only");
    }
    if let Some(bind) = &bind {
        serve_flags.extend(["--bind", bind.get_name()]);
    }
    if args.portmap {
        serve_flags.push("--portmap");
    }
    let launchd = args.launchd || (!args.systemd && cfg!(target_os = "macos"));
    let exe = std::env::current_exe()?.canonicalize()?;
    let name = service_name(&home);
    let user_home = std::env::home_dir().context("no home directory; set HOME")?;
    let (kind, path, content) = if launchd {
        let agents = user_home.join("Library/LaunchAgents");
        let path = agents.join(format!("dev.voidwire.{name}.plist"));
        let plist = render_launchd_plist(&home, &exe, relay_ca, &serve_flags);
        ("launchd", path, plist)
    } else {
        let config = std::env::var_os("XDG_CONFIG_HOME").filter(|dir| !dir.is_empty());
        let config = config.map_or_else(|| user_home.join(".config"), PathBuf::from);
        let path = config.join(format!("systemd/user/voidwire-{name}.service"));
        let unit = render_systemd_unit(&home, &exe, relay_ca, &serve_flags)?;
        ("systemd", path, unit)
    };
    let target = |t: &Tunnel| format!("\"{}\" -> {}:{}", t.name, t.target_host, t.target_port);
    if !args.install {
        if let Some((tunnel, _)) = &registration {
            println!("# --install also registers tunnel {}", target(tunnel));
        }
        println!("# {}", path.display());
        print!("{content}");
        return Ok(());
    }
    // why: a service runs unattended, so there is no prompt; this also
    // creates the home, which ReadWritePaths= needs to exist.
    let env = std::env::var("VOIDWIRE_RELAY").ok();
    let no_prompt = None::<fn(&str) -> io::Result<String>>;
    choose_relays(
        &args.relay,
        env.as_deref(),
        &home,
        args.accept_default_relay,
        no_prompt,
    )?;
    if let Some((tunnel, cap)) = &registration {
        register(&Store::open(&store_path(&home))?, tunnel, *cap)?;
        println!("registered tunnel {}", target(tunnel));
    }
    if launchd {
        // why: launchd doesn't create the directory of StandardOutPath.
        let logs = home.join("logs");
        DirBuilder::new().recursive(true).mode(0o700).create(logs)?;
    }
    fs::create_dir_all(path.parent().context("service file path has no parent")?)?;
    fs::write(&path, content).with_context(|| format!("writing {}", path.display()))?;
    let shown = path.display();
    println!(
        "wrote {shown} ({kind}); it serves every tunnel registered in {}",
        home.display()
    );
    println!("activate with:");
    if launchd {
        println!("  launchctl bootout gui/$(id -u) {shown} 2>/dev/null || true");
        println!("  launchctl bootstrap gui/$(id -u) {shown}");
    } else {
        println!("  systemctl --user daemon-reload");
        println!("  systemctl --user enable --now voidwire-{name}.service");
        println!(
            "  # optional, to start at boot without an active login session: loginctl enable-linger $USER"
        );
    }
    Ok(())
}

/// The unit name for `home`: `server` for the default home, else
/// `server-<first 8 hex digits of SHA-256(home)>`, as 0.1 named it.
// why: one serve runs per home, so units are per home, not per tunnel, and the
// same name as 0.1's lets an install replace a 0.1 unit for that home.
fn service_name(home: &Path) -> String {
    if std::path::absolute(default_home()).is_ok_and(|default| default == home) {
        return "server".into();
    }
    let digest = Sha256::digest(home.as_os_str().as_encoded_bytes());
    let hex: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    format!("server-{hex}")
}

/// The systemd user unit that runs `<exe> serve --home <home> <serve_flags>`
/// and restarts it, with `VOIDWIRE_RELAY_CA=<relay_ca>` if given. An error if
/// any of the paths has a control character.
pub fn render_systemd_unit(
    home: &Path,
    exe: &Path,
    relay_ca: Option<&Path>,
    serve_flags: &[&str],
) -> anyhow::Result<String> {
    // why: a newline would end the setting's line, so the path could add
    // settings of its own to the unit.
    let paths = [("home", home), ("voidwire binary", exe)].into_iter();
    for (what, path) in paths.chain(relay_ca.map(|ca| (RELAY_CA_ENV, ca))) {
        if path.display().to_string().chars().any(char::is_control) {
            bail!(
                "the {what} path {path:?} has a control character, which a systemd unit can't hold"
            );
        }
    }
    let name = service_name(home);
    let home = home.display().to_string();
    let exe = exe.display().to_string();
    let exec = [exe.as_str(), "serve", "--home", &home].into_iter();
    let exec: Vec<_> = exec
        .chain(serve_flags.iter().copied())
        .map(quote_exec)
        .collect();
    let exec = exec.join(" ");
    let env = quote_word(&format!("VOIDWIRE_HOME={home}"));
    let ca = relay_ca.map(|ca| format!("{RELAY_CA_ENV}={}", ca.display()));
    let ca = ca.map_or_else(String::new, |ca| {
        format!("Environment={}\n", quote_word(&ca))
    });
    let home = quote_word(&home);
    Ok(format!(
        r#"[Unit]
Description=voidwire "{name}" (end-to-end encrypted tunnel server)
Documentation=https://github.com/taha-svc/voidwire
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={exec}
Environment={env}
{ca}Restart=always
RestartSec=3
# Hardening: the daemon only needs its state directory and outbound network.
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths={home}
LimitNOFILE=4096

[Install]
WantedBy=default.target
"#
    ))
}

/// The launchd LaunchAgent that runs `<exe> serve --home <home> <serve_flags>`,
/// keeps it alive and logs to `<home>/logs`, with `VOIDWIRE_RELAY_CA=<relay_ca>`
/// if given.
pub fn render_launchd_plist(
    home: &Path,
    exe: &Path,
    relay_ca: Option<&Path>,
    serve_flags: &[&str],
) -> String {
    let name = service_name(home);
    let logs = home.join("logs");
    let out = xml_escape(&logs.join(format!("{name}.out.log")).display().to_string());
    let err = xml_escape(&logs.join(format!("{name}.err.log")).display().to_string());
    let home = xml_escape(&home.display().to_string());
    let exe = xml_escape(&exe.display().to_string());
    let ca = relay_ca.map(|ca| xml_escape(&ca.display().to_string()));
    let ca = ca.map_or_else(String::new, |ca| {
        format!("      <key>{RELAY_CA_ENV}</key>\n      <string>{ca}</string>\n")
    });
    let flags: String = serve_flags
        .iter()
        .map(|flag| format!("      <string>{}</string>\n", xml_escape(flag)))
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>dev.voidwire.{name}</string>
    <key>ProgramArguments</key>
    <array>
      <string>{exe}</string>
      <string>serve</string>
      <string>--home</string>
      <string>{home}</string>
{flags}    </array>
    <key>EnvironmentVariables</key>
    <dict>
      <key>VOIDWIRE_HOME</key>
      <string>{home}</string>
{ca}    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{out}</string>
    <key>StandardErrorPath</key>
    <string>{err}</string>
</dict>
</plist>
"#
    )
}

/// `text` with XML's five special characters escaped.
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// A word of an `ExecStart=` line: as [`quote_word`], with `$` written `$$`
/// so systemd doesn't expand it as a variable.
fn quote_exec(word: &str) -> String {
    quote_word(&word.replace('$', "$$"))
}

/// A word of an `Environment=` or `ReadWritePaths=` line, or of `ExecStart=`
/// through [`quote_exec`]: `%` written `%%` so systemd doesn't read a
/// specifier, then bare if plain, else double-quoted with `"` and `\` escaped,
/// as 0.1 quoted it.
fn quote_word(word: &str) -> String {
    let word = word.replace('%', "%%");
    let plain = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        return word;
    }
    format!("\"{}\"", word.replace('\\', "\\\\").replace('"', "\\\""))
}
