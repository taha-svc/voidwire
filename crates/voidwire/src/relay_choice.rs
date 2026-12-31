//! Which relays `serve` runs on (design: "Relays").

use std::fs::{self, DirBuilder};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use anyhow::{Context, anyhow, bail};
use voidwire_core::link::RelayEntry;

const RELAY_GUIDE_URL: &str = "https://github.com/taha-svc/voidwire/tree/main/deploy/iroh-relay";

/// The relays `serve` runs on: the `--relay` values, else `$VOIDWIRE_RELAY`
/// (comma-separated), else `<home>/relays` (one URL per line), else the answer
/// to `prompt` ([`terminal_prompt`] gives one only in a terminal). A choice
/// that didn't come from `<home>/relays` is saved there.
pub fn choose_relays(
    flags: &[String],
    env: Option<&str>,
    home: &Path,
    prompt: Option<impl FnMut(&str) -> io::Result<String>>,
) -> anyhow::Result<Vec<RelayEntry>> {
    let saved = home.join("relays");
    let mut relays = parse_list(flags.iter().map(String::as_str), "--relay")?;
    if relays.is_empty() {
        relays = parse_list(env.unwrap_or_default().split(','), "VOIDWIRE_RELAY")?;
    }
    if relays.is_empty() {
        let text = match fs::read_to_string(&saved) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            read => read.with_context(|| format!("reading {}", saved.display()))?,
        };
        let saved_relays = parse_list(text.lines(), &saved.display().to_string())?;
        if !saved_relays.is_empty() {
            return Ok(saved_relays);
        }
        if let Some(prompt) = prompt {
            relays = ask(prompt, home)?;
        }
        if relays.is_empty() {
            bail!(
                "No relay configured. Run your own (iroh-relay, see {RELAY_GUIDE_URL}) and pass --relay https://relay.example.com or set VOIDWIRE_RELAY."
            );
        }
    }
    DirBuilder::new().recursive(true).mode(0o700).create(home)?;
    let lines: String = relays
        .iter()
        .map(|relay| format!("{}\n", relay.url))
        .collect();
    fs::write(&saved, lines).with_context(|| format!("saving {}", saved.display()))?;
    Ok(relays)
}

/// The prompt for [`choose_relays`]: shows the text on stdout and reads a line
/// from stdin; `None` unless both are terminals.
pub fn terminal_prompt() -> Option<impl FnMut(&str) -> io::Result<String>> {
    let interactive = io::stdin().is_terminal() && io::stdout().is_terminal();
    interactive.then_some(|text: &str| -> io::Result<String> {
        let mut stdout = io::stdout();
        stdout.write_all(text.as_bytes())?;
        stdout.flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        Ok(answer)
    })
}

/// Asks up to 3 times; an empty answer gives up.
fn ask(
    mut prompt: impl FnMut(&str) -> io::Result<String>,
    home: &Path,
) -> anyhow::Result<Vec<RelayEntry>> {
    let mut text = format!(
        "No relay is set for {}.\nvoidwire needs a relay you run: iroh-relay works, see {RELAY_GUIDE_URL}\n",
        home.display()
    );
    for _ in 0..3 {
        text.push_str("Relay address (https://relay.example.com or host:port): ");
        let answer = prompt(&text)?;
        if answer.trim().is_empty() {
            break;
        }
        match RelayEntry::parse_address(&answer) {
            Ok(relay) => return Ok(vec![relay]),
            Err(e) => text = format!("{e}\n"),
        }
    }
    Ok(Vec::new())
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
            Some(|_: &str| -> io::Result<String> { panic!("asked despite --relay") }),
        )
        .unwrap();
        assert_eq!(
            urls(&chosen),
            ["https://a.example.com/", "https://b.example.com:8443/"]
        );
        assert_eq!(chosen[0].quic_port, 7842);
        let again = choose_relays(&[], None, &home, no_prompt()).unwrap();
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
            no_prompt(),
        )
        .unwrap();
        assert_eq!(
            urls(&chosen),
            ["https://a.example.com/", "http://10.0.0.2:3340/"]
        );
        let again = choose_relays(&[], None, home.path(), no_prompt()).unwrap();
        assert_eq!(again, chosen);
    }

    #[test]
    fn saved_relays_come_after_env_and_before_the_prompt() {
        let home = tempfile::tempdir().unwrap();
        let saved = "https://a.example.com/\n\nhttp://127.0.0.1:3340/\n";
        fs::write(home.path().join("relays"), saved).unwrap();
        let chosen = choose_relays(
            &[],
            Some(""),
            home.path(),
            Some(|_: &str| -> io::Result<String> { panic!("asked despite a saved relay") }),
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
    fn prompt_comes_last_retries_bad_answers_and_is_saved() {
        let home = tempfile::tempdir().unwrap();
        let mut shown = Vec::new();
        let mut answers = ["http://relay.example.com", "relay.example.com:8443\n"].into_iter();
        let chosen = choose_relays(
            &[],
            None,
            home.path(),
            Some(|text: &str| {
                shown.push(text.to_owned());
                Ok(answers.next().unwrap().to_owned())
            }),
        )
        .unwrap();
        assert_eq!(urls(&chosen), ["https://relay.example.com:8443/"]);
        assert!(
            shown[0].contains("deploy/iroh-relay") && shown[0].ends_with("or host:port): "),
            "{}",
            shown[0]
        );
        assert!(
            shown[1].contains("http:// only on loopback or private hosts"),
            "{}",
            shown[1]
        );
        let again = choose_relays(&[], None, home.path(), no_prompt()).unwrap();
        assert_eq!(again, chosen);
    }

    // 0.1's NO_RELAY_MESSAGE with the Paseo parts replaced by iroh-relay.
    const NO_RELAY: &str = "No relay configured. Run your own (iroh-relay, see https://github.com/taha-svc/voidwire/tree/main/deploy/iroh-relay) and pass --relay https://relay.example.com or set VOIDWIRE_RELAY.";

    #[test]
    fn no_terminal_and_no_relay_explains_how_to_get_one() {
        let home = tempfile::tempdir().unwrap();
        let err = choose_relays(&[], Some(" "), home.path(), no_prompt()).unwrap_err();
        assert_eq!(err.to_string(), NO_RELAY);
    }

    #[test]
    fn prompt_gives_up_on_an_empty_answer_or_after_three_bad_ones() {
        let home = tempfile::tempdir().unwrap();
        for (answer, asked) in [("\n", 1), ("ftp://relay.example.com", 3)] {
            let mut count = 0;
            let prompt = |_: &str| {
                count += 1;
                Ok(answer.to_owned())
            };
            let err = choose_relays(&[], None, home.path(), Some(prompt)).unwrap_err();
            assert_eq!(err.to_string(), NO_RELAY);
            assert_eq!(count, asked, "{answer:?}");
        }
        assert!(!home.path().join("relays").exists());
    }

    #[test]
    fn http_relay_is_refused_unless_local_wherever_it_comes_from() {
        let home = tempfile::tempdir().unwrap();
        let public = "http://relay.example.com";
        let err = choose_relays(&[public.to_owned()], None, home.path(), no_prompt()).unwrap_err();
        assert!(err.to_string().starts_with("--relay: "), "{err}");
        assert!(
            err.to_string()
                .contains("http:// only on loopback or private hosts"),
            "{err}"
        );
        let err = choose_relays(&[], Some(public), home.path(), no_prompt()).unwrap_err();
        assert!(err.to_string().starts_with("VOIDWIRE_RELAY: "), "{err}");
        fs::write(home.path().join("relays"), public).unwrap();
        let err = choose_relays(&[], None, home.path(), no_prompt()).unwrap_err();
        assert!(err.to_string().contains("relays: relay http://"), "{err}");
        let local = ["http://192.168.1.5:3340".to_owned()];
        let chosen = choose_relays(&local, None, home.path(), no_prompt()).unwrap();
        assert_eq!(urls(&chosen), ["http://192.168.1.5:3340/"]);
    }
}
