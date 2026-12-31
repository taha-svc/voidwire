//! Which relays `serve` runs on (design: "Relays").

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use anyhow::{Context, anyhow, bail};
use voidwire_core::link::RelayEntry;

/// Default public iroh-relay used when no `--relay`, `VOIDWIRE_RELAY`, or
/// saved `<home>/relays` is configured.
pub const DEFAULT_RELAY: &str = "https://relay.voidwire.dev/";

/// The relays `serve` and `service --install` run on: the `--relay` values,
/// else `$VOIDWIRE_RELAY` (comma-separated), else `<home>/relays` (one URL
/// per line), else [`DEFAULT_RELAY`]. A choice that didn't come from
/// `<home>/relays` is saved there.
pub fn choose_relays(
    flags: &[String],
    env: Option<&str>,
    home: &Path,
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

/// Reads the relays previously saved in `<home>/relays`, without falling back
/// to [`DEFAULT_RELAY`] or creating `<home>`.
pub fn read_saved_relays(home: &Path) -> anyhow::Result<Vec<RelayEntry>> {
    let saved = home.join("relays");
    let relays = load_saved_list(&saved)?;
    if relays.is_empty() {
        bail!(
            "no relays saved in {}; run voidwire serve first",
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

    #[test]
    fn relay_flags_come_first_and_are_saved() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().join("home");
        let flags = [
            "https://a.example.com".to_owned(),
            "b.example.com:8443".to_owned(),
        ];
        let chosen = choose_relays(&flags, Some("https://env.example.com"), &home).unwrap();
        assert_eq!(
            urls(&chosen),
            ["https://a.example.com/", "https://b.example.com:8443/"]
        );
        assert_eq!(chosen[0].quic_port, 7842);
        let again = choose_relays(&[], None, &home).unwrap();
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
        )
        .unwrap();
        assert_eq!(
            urls(&chosen),
            ["https://a.example.com/", "http://10.0.0.2:3340/"]
        );
        let again = choose_relays(&[], None, home.path()).unwrap();
        assert_eq!(again, chosen);
    }

    #[test]
    fn saved_relays_come_after_env_and_before_default() {
        let home = tempfile::tempdir().unwrap();
        let saved = "https://a.example.com/\n\nhttp://127.0.0.1:3340/\n";
        fs::write(home.path().join("relays"), saved).unwrap();
        let chosen = choose_relays(&[], Some(""), home.path()).unwrap();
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
    fn falls_back_to_default_relay_and_saves_it() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().join("home");
        assert!(read_saved_relays(&home).is_err());
        let chosen = choose_relays(&[], Some(" "), &home).unwrap();
        assert_eq!(urls(&chosen), [DEFAULT_RELAY]);
        assert_eq!(
            fs::read_to_string(home.join("relays")).unwrap(),
            format!("{DEFAULT_RELAY}\n")
        );
        assert_eq!(read_saved_relays(&home).unwrap(), chosen);
    }

    #[test]
    fn http_relay_is_refused_unless_local_wherever_it_comes_from() {
        let home = tempfile::tempdir().unwrap();
        let public = "http://relay.example.com";
        let err = choose_relays(&[public.to_owned()], None, home.path()).unwrap_err();
        assert!(err.to_string().starts_with("--relay: "), "{err}");
        assert!(
            err.to_string()
                .contains("http:// only on loopback or private hosts"),
            "{err}"
        );
        let err = choose_relays(&[], Some(public), home.path()).unwrap_err();
        assert!(err.to_string().starts_with("VOIDWIRE_RELAY: "), "{err}");
        fs::write(home.path().join("relays"), public).unwrap();
        let err = choose_relays(&[], None, home.path()).unwrap_err();
        assert!(err.to_string().contains("relays: relay http://"), "{err}");
        let local = ["http://192.168.1.5:3340".to_owned()];
        let chosen = choose_relays(&local, None, home.path()).unwrap();
        assert_eq!(urls(&chosen), ["http://192.168.1.5:3340/"]);
    }
}
