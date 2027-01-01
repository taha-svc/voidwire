//! Which relays `serve` runs on (design: "Relays").

use std::fs::{self, DirBuilder};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use anyhow::{Context, anyhow, bail};
use voidwire_core::link::RelayEntry;

/// Default public iroh-relay used when no `--relay`, `VOIDWIRE_RELAY`, or
/// saved `<home>/relays` is configured.
pub const DEFAULT_RELAY: &str = "https://relay.voidwire.dev/";

const RELAY_GUIDE_URL: &str = "https://github.com/taha-svc/voidwire/tree/main/deploy/iroh-relay";

/// Shown before falling back to [`DEFAULT_RELAY`] so users know the risks.
pub const DEFAULT_RELAY_NOTICE: &str = "\
No relay is configured, so voidwire would use the default shared relay:
  https://relay.voidwire.dev/

Risks of using the default relay:
  - Metadata: the relay operator sees endpoint IDs (server and client/enrollment
    keys), both IP addresses, connection times, and packet timing/sizes for
    relayed traffic. Tunnel contents stay end-to-end encrypted (QUIC/TLS 1.3).
  - Availability: it is a best-effort shared service with no uptime guarantee
    and may rate-limit, delay, drop connections, or shut down at any time.
  - Alpha status: voidwire 0.2 and the default relay are experimental and have
    not had an independent security review.

To use your own relay instead, run one (see https://github.com/taha-svc/voidwire/tree/main/deploy/iroh-relay)
and pass --relay https://relay.example.com or set VOIDWIRE_RELAY.";

/// The relays `serve` and `service --install` run on: the `--relay` values,
/// else `$VOIDWIRE_RELAY` (comma-separated), else `<home>/relays` (one URL
/// per line), else [`DEFAULT_RELAY`] after risk acceptance (`accept_default`
/// or an affirmative answer to `prompt`). A choice that didn't come from
/// `<home>/relays` is saved there.
pub fn choose_relays(
    flags: &[String],
    env: Option<&str>,
    home: &Path,
    accept_default: bool,
    prompt: Option<impl FnMut(&str) -> io::Result<String>>,
) -> anyhow::Result<Vec<RelayEntry>> {
    let saved = home.join("relays");
    let mut relays = parse_list(flags.iter().map(String::as_str), "--relay")?;
    if relays.is_empty() {
        relays = parse_list(env.unwrap_or_default().split(','), "VOIDWIRE_RELAY")?;
    }
    if relays.is_empty() {
        let saved_relays = load_saved_list(&saved)?;
        if !saved_relays.is_empty() {
            return Ok(saved_relays);
        }
        if !confirm_default_relay(accept_default, prompt)? {
            bail!(
                "{DEFAULT_RELAY_NOTICE}\n\nDefault relay not accepted. Pass --accept-default-relay to accept these risks, or configure your own with --relay URL / VOIDWIRE_RELAY."
            );
        }
        if accept_default {
            eprintln!("using default relay {DEFAULT_RELAY} (--accept-default-relay)");
        }
        relays = parse_list(std::iter::once(DEFAULT_RELAY), "DEFAULT_RELAY")?;
    }
    DirBuilder::new().recursive(true).mode(0o700).create(home)?;
    let lines: String = relays
        .iter()
        .map(|relay| format!("{}\n", relay.url))
        .collect();
    fs::write(&saved, lines).with_context(|| format!("saving {}", saved.display()))?;
    Ok(relays)
}

/// The prompt for [`choose_relays`]: prints to stderr and reads a line from
/// stdin; `None` unless both stdin and stderr are terminals.
pub fn terminal_prompt() -> Option<impl FnMut(&str) -> io::Result<String>> {
    let interactive = io::stdin().is_terminal() && io::stderr().is_terminal();
    interactive.then_some(|text: &str| -> io::Result<String> {
        let mut stderr = io::stderr();
        stderr.write_all(text.as_bytes())?;
        stderr.flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        Ok(answer)
    })
}

fn confirm_default_relay(
    accept_default: bool,
    prompt: Option<impl FnMut(&str) -> io::Result<String>>,
) -> anyhow::Result<bool> {
    if accept_default {
        return Ok(true);
    }
    let Some(mut prompt) = prompt else {
        return Ok(false);
    };
    let text =
        format!("{DEFAULT_RELAY_NOTICE}\n\nUse the default relay and accept these risks? [y/N]: ");
    let answer = prompt(&text)?;
    let normalized = answer.trim().to_ascii_lowercase();
    Ok(matches!(normalized.as_str(), "y" | "yes"))
}

/// Reads the relays previously saved in `<home>/relays`, without falling back
/// to [`DEFAULT_RELAY`] or creating `<home>`.
pub fn read_saved_relays(home: &Path) -> anyhow::Result<Vec<RelayEntry>> {
    let saved = home.join("relays");
    let relays = load_saved_list(&saved)?;
    if relays.is_empty() {
        bail!(
            "no relays saved in {}; run voidwire serve first (see {RELAY_GUIDE_URL})",
            home.display()
        );
    }
    Ok(relays)
}

fn load_saved_list(saved: &Path) -> anyhow::Result<Vec<RelayEntry>> {
    let text = match fs::read_to_string(saved) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        read => read.with_context(|| format!("reading {}", saved.display()))?,
    };
    parse_list(text.lines(), &saved.display().to_string())
}

/// Parses relay addresses, skipping blank ones; errors name `source`.
fn parse_list<'a>(
    inputs: impl Iterator<Item = &'a str>,
    source: &str,
) -> anyhow::Result<Vec<RelayEntry>> {
    inputs
        .map(str::trim)
        .filter(|input| !input.is_empty())
        .map(|input| RelayEntry::parse_address(input).map_err(|e| anyhow!("{source}: {e}")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(relays: &[RelayEntry]) -> Vec<&str> {
        relays.iter().map(|relay| relay.url.as_str()).collect()
    }

    fn no_prompt() -> Option<fn(&str) -> io::Result<String>> {
        None
    }

    #[test]
    fn relay_flags_come_first_and_are_saved() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().join("home");
        let flags = [
            "https://a.example.com".to_owned(),
            "b.example.com:8443".to_owned(),
        ];
        let chosen = choose_relays(
            &flags,
            Some("https://env.example.com"),
            &home,
            false,
            Some(|_: &str| -> io::Result<String> { panic!("asked despite --relay") }),
        )
        .unwrap();
        assert_eq!(
            urls(&chosen),
            ["https://a.example.com/", "https://b.example.com:8443/"]
        );
        assert_eq!(chosen[0].quic_port, 7842);
        let again = choose_relays(&[], None, &home, false, no_prompt()).unwrap();
        assert_eq!(again, chosen);
    }

    #[test]
    fn env_list_comes_next_and_is_saved() {
        let home = tempfile::tempdir().unwrap();
        fs::write(home.path().join("relays"), "https://saved.example.com/\n").unwrap();
        // why: an empty --relay counts as unset, as in 0.1.
        let chosen = choose_relays(
            &[" ".to_owned()],
            Some(" https://a.example.com , ,http://10.0.0.2:3340 "),
            home.path(),
            false,
            no_prompt(),
        )
        .unwrap();
        assert_eq!(
            urls(&chosen),
            ["https://a.example.com/", "http://10.0.0.2:3340/"]
        );
        let again = choose_relays(&[], None, home.path(), false, no_prompt()).unwrap();
        assert_eq!(again, chosen);
    }

    #[test]
    fn saved_relays_come_after_env_and_before_default() {
        let home = tempfile::tempdir().unwrap();
        let saved = "https://a.example.com/\n\nhttp://127.0.0.1:3340/\n";
        fs::write(home.path().join("relays"), saved).unwrap();
        let chosen = choose_relays(
            &[],
            Some(""),
            home.path(),
            false,
            Some(|_: &str| -> io::Result<String> { panic!("asked despite saved relays") }),
        )
        .unwrap();
        assert_eq!(
            urls(&chosen),
            ["https://a.example.com/", "http://127.0.0.1:3340/"]
        );
        assert_eq!(
            fs::read_to_string(home.path().join("relays")).unwrap(),
            saved
        );
    }

    #[test]
    fn default_relay_requires_consent_when_not_accepted() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().join("home");
        let err = choose_relays(&[], Some(" "), &home, false, no_prompt()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("Metadata:"), "{msg}");
        assert!(msg.contains("Availability:"), "{msg}");
        assert!(msg.contains("Alpha status:"), "{msg}");
        assert!(msg.contains("--accept-default-relay"), "{msg}");
        assert!(!home.join("relays").exists());
    }

    #[test]
    fn default_relay_prompt_accepts_yes_and_rejects_no() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().join("home");
        let mut shown = String::new();
        let err = choose_relays(
            &[],
            None,
            &home,
            false,
            Some(|text: &str| {
                shown = text.to_owned();
                Ok("n\n".to_owned())
            }),
        )
        .unwrap_err();
        assert!(
            shown.contains("Risks of using the default relay:"),
            "{shown}"
        );
        assert!(err.to_string().contains("Default relay not accepted"));
        assert!(!home.join("relays").exists());

        let chosen = choose_relays(
            &[],
            None,
            &home,
            false,
            Some(|_: &str| Ok("yes\n".to_owned())),
        )
        .unwrap();
        assert_eq!(urls(&chosen), [DEFAULT_RELAY]);
        assert_eq!(
            fs::read_to_string(home.join("relays")).unwrap(),
            format!("{DEFAULT_RELAY}\n")
        );
    }

    #[test]
    fn accept_default_relay_flag_saves_default_without_prompt() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().join("home");
        assert!(read_saved_relays(&home).is_err());
        let chosen = choose_relays(
            &[],
            None,
            &home,
            true,
            Some(|_: &str| -> io::Result<String> { panic!("asked despite accept_default") }),
        )
        .unwrap();
        assert_eq!(urls(&chosen), [DEFAULT_RELAY]);
        assert_eq!(read_saved_relays(&home).unwrap(), chosen);
    }

    #[test]
    fn http_relay_is_refused_unless_local_wherever_it_comes_from() {
        let home = tempfile::tempdir().unwrap();
        let public = "http://relay.example.com";
        let err =
            choose_relays(&[public.to_owned()], None, home.path(), false, no_prompt()).unwrap_err();
        assert!(err.to_string().starts_with("--relay: "), "{err}");
        assert!(
            err.to_string()
                .contains("http:// only on loopback or private hosts"),
            "{err}"
        );
        let err = choose_relays(&[], Some(public), home.path(), false, no_prompt()).unwrap_err();
        assert!(err.to_string().starts_with("VOIDWIRE_RELAY: "), "{err}");
        fs::write(home.path().join("relays"), public).unwrap();
        let err = choose_relays(&[], None, home.path(), false, no_prompt()).unwrap_err();
        assert!(err.to_string().contains("relays: relay http://"), "{err}");
        let local = ["http://192.168.1.5:3340".to_owned()];
        let chosen = choose_relays(&local, None, home.path(), false, no_prompt()).unwrap();
        assert_eq!(urls(&chosen), ["http://192.168.1.5:3340/"]);
    }
}
