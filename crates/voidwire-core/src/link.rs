//! Pairing links: `voidwire://v2#<base64url(JSON)>` (design: "Pairing link").

use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{EndpointId, RelayConfig, RelayMap, RelayUrl};
use iroh_relay::RelayQuicConfig;
use serde::{Deserialize, Serialize};

const SCHEME: &str = "voidwire://";
// why: part of the link format, so it stays put even if iroh-relay's default moves.
const DEFAULT_QUIC_PORT: u16 = 7842;

/// A `voidwire://v2#` pairing link.
#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    /// The server's endpoint id.
    pub server: EndpointId,
    /// Relays the server uses; at least one.
    pub relays: Vec<RelayEntry>,
    /// Tunnel name on the server.
    pub tunnel: String,
    /// Single-use enrollment secret.
    pub code: [u8; 32],
    /// Optional device label.
    pub label: Option<String>,
}

/// A relay listed in a pairing link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayEntry {
    /// The relay's URL.
    pub url: RelayUrl,
    /// UDP port of the relay's QUIC address discovery.
    pub quic_port: u16,
}

/// Why a pairing link was rejected.
#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    /// A 0.1 link; v2 can't use them.
    #[error(
        "this is a voidwire 0.1 link: 0.1 links don't work with voidwire 0.2, ask the server for a new link"
    )]
    V1,
    /// A link version this build doesn't read.
    #[error("unsupported pairing link version: this voidwire reads voidwire://v2# links")]
    Version,
    /// Doesn't look like a voidwire link at all.
    #[error("not a voidwire pairing link: expected voidwire://v2#<payload>")]
    NotALink,
    /// The payload after `#` isn't base64url JSON.
    #[error("pairing link payload is not base64url JSON")]
    Payload,
    /// A field is missing or invalid.
    #[error("invalid pairing link: {0}")]
    Invalid(String),
}

/// The JSON inside a link.
#[derive(Serialize, Deserialize)]
struct Wire {
    v: u8,
    server: String,
    relays: Vec<wire_relays::WireRelay>,
    tunnel: String,
    code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

/// Wire representation of a non-empty relay list shared by pairing links and
/// `ControlMessage::Moved`: a plain URL string for the default QUIC port, or
/// `{"url": ..., "quic": ...}` otherwise.
pub(crate) mod wire_relays {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

    use super::{DEFAULT_QUIC_PORT, RelayEntry, relay_url};

    #[derive(Serialize, Deserialize)]
    #[serde(untagged)]
    pub(super) enum WireRelay {
        Url(String),
        WithQuic { url: String, quic: u16 },
    }

    impl WireRelay {
        pub(super) fn from_entry(relay: &RelayEntry) -> Self {
            match relay.quic_port {
                DEFAULT_QUIC_PORT => Self::Url(relay.url.to_string()),
                quic => Self::WithQuic {
                    url: relay.url.to_string(),
                    quic,
                },
            }
        }

        pub(super) fn into_entry(self) -> Result<RelayEntry, String> {
            let (url, quic_port) = match self {
                Self::Url(url) => (url, DEFAULT_QUIC_PORT),
                Self::WithQuic { url, quic } => (url, quic),
            };
            Ok(RelayEntry {
                url: relay_url(&url)?,
                quic_port,
            })
        }
    }

    pub fn serialize<S: Serializer>(relays: &[RelayEntry], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(relays.iter().map(WireRelay::from_entry))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<RelayEntry>, D::Error> {
        let relays = Vec::<WireRelay>::deserialize(d)?;
        if relays.is_empty() {
            return Err(de::Error::custom(
                "a relay list must contain at least one relay",
            ));
        }
        relays
            .into_iter()
            .map(WireRelay::into_entry)
            .collect::<Result<_, _>>()
            .map_err(de::Error::custom)
    }
}

impl Link {
    /// Parses a `voidwire://v2#...` link.
    pub fn parse(input: &str) -> Result<Link, LinkError> {
        let (head, payload) = input.trim().split_once('#').ok_or(LinkError::NotALink)?;
        match head.strip_prefix(SCHEME) {
            Some("v2") => {}
            Some("v1") => return Err(LinkError::V1),
            Some(_) => return Err(LinkError::Version),
            None => return Err(LinkError::NotALink),
        }
        let json: serde_json::Value = URL_SAFE_NO_PAD
            .decode(payload)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or(LinkError::Payload)?;
        // why: check `v` first, so another version's fields read as a version error.
        if json["v"] != 2 {
            return Err(LinkError::Version);
        }
        let wire: Wire =
            serde_json::from_value(json).map_err(|e| LinkError::Invalid(e.to_string()))?;
        let invalid = |msg: &str| LinkError::Invalid(msg.to_owned());
        // why: one spelling per server id; iroh's parser also takes base32.
        let server = wire
            .server
            .parse::<EndpointId>()
            .ok()
            .filter(|id| id.to_string() == wire.server)
            .ok_or_else(|| {
                invalid("server must be an endpoint id in 64 lowercase hex characters")
            })?;
        if wire.relays.is_empty() {
            return Err(invalid("a link must list at least one relay"));
        }
        let relays = wire
            .relays
            .into_iter()
            .map(|relay| wire_relays::WireRelay::into_entry(relay).map_err(LinkError::Invalid))
            .collect::<Result<_, LinkError>>()?;
        if !is_valid_tunnel_name(&wire.tunnel) {
            return Err(invalid("tunnel name must match [a-z0-9][a-z0-9_-]{0,62}"));
        }
        let code = URL_SAFE_NO_PAD
            .decode(&wire.code)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| invalid("code must be 32 bytes of base64url"))?;
        Ok(Link {
            server,
            relays,
            tunnel: wire.tunnel,
            code,
            label: wire.label,
        })
    }
}

impl RelayEntry {
    /// Parses a relay address a user typed: `https://host[:port]`, or `host[:port]` for
    /// https; `http://` only on loopback or private hosts.
    pub fn parse_address(input: &str) -> Result<RelayEntry, String> {
        let input = input.trim();
        let url = if input.contains("://") {
            relay_url(input)?
        } else {
            relay_url(&format!("https://{input}"))?
        };
        // why: the relay answers at the root of its host, and a path, query or
        // credentials would end up in every pairing link.
        if &url[url::Position::BeforePath..] != "/"
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(format!(
                "relay {input} must be just a host and port, like https://relay.example.com:443"
            ));
        }
        Ok(RelayEntry {
            url,
            quic_port: DEFAULT_QUIC_PORT,
        })
    }
}

/// The iroh relay map for `entries`, each with its QUIC address discovery port.
pub fn relay_map(entries: &[RelayEntry]) -> RelayMap {
    entries
        .iter()
        .map(|e| RelayConfig::new(e.url.clone(), Some(RelayQuicConfig::new(e.quic_port))))
        .collect()
}

/// The relay entries for every relay in `map`.
pub fn relay_entries(map: &RelayMap) -> Vec<RelayEntry> {
    map.relays::<Vec<_>>()
        .into_iter()
        .map(|c| RelayEntry {
            url: c.url.clone(),
            quic_port: c.quic.as_ref().map_or(DEFAULT_QUIC_PORT, |q| q.port),
        })
        .collect()
}

/// Parses a relay URL that is https, or http on a loopback or private host.
fn relay_url(url: &str) -> Result<RelayUrl, String> {
    let parsed: RelayUrl = url
        .parse()
        .map_err(|_| format!("relay {url} is not a URL"))?;
    let allowed = match parsed.scheme() {
        "https" => true,
        "http" => parsed.host().is_some_and(is_local_host),
        _ => false,
    };
    if !allowed {
        return Err(format!(
            "relay {url} must be https:// (http:// only on loopback or private hosts)"
        ));
    }
    Ok(parsed)
}

/// Whether `name` matches `^[a-z0-9][a-z0-9_-]{0,62}$`, the tunnel-name rule from 0.1.
pub fn is_valid_tunnel_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let allowed = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=63).contains(&bytes.len())
        && allowed(bytes[0])
        && bytes.iter().all(|&c| allowed(c) || c == b'_' || c == b'-')
}

/// Loopback or private host: the only hosts an `http://` relay may use.
fn is_local_host(host: url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(name) => name == "localhost",
        url::Host::Ipv4(ip) => {
            let [a, b, ..] = ip.octets();
            // 100.64/10 is carrier-grade NAT, which Tailscale also uses.
            ip.is_loopback() || ip.is_private() || (a == 100 && (64..128).contains(&b))
        }
        url::Host::Ipv6(ip) => ip.is_loopback() || ip.is_unique_local(),
    }
}

// why: the code is a secret until it's used, so keep it out of logs.
impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link")
            .field("server", &self.server)
            .field("relays", &self.relays)
            .field("tunnel", &self.tunnel)
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

/// Formats the canonical link.
impl fmt::Display for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let relays = self
            .relays
            .iter()
            .map(wire_relays::WireRelay::from_entry)
            .collect();
        let wire = Wire {
            v: 2,
            server: self.server.to_string(),
            relays,
            tunnel: self.tunnel.clone(),
            code: URL_SAFE_NO_PAD.encode(self.code),
            label: self.label.clone(),
        };
        let json = serde_json::to_vec(&wire).map_err(|_| fmt::Error)?;
        write!(f, "{SCHEME}v2#{}", URL_SAFE_NO_PAD.encode(json))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8032 test vector 1 public key, so the server id is a real Ed25519 key.
    const SERVER: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    // base64url of 32 bytes of 7, encoded outside this crate (python).
    const CODE: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    // The JSON shown in parses_canonical_link_and_formats_it_back, encoded outside this crate (python).
    const CANONICAL: &str = "voidwire://v2#eyJ2IjoyLCJzZXJ2ZXIiOiJkNzVhOTgwMTgyYjEwYWI3ZDU0YmZlZDNjOTY0MDczYTBlZTE3MmYzZGFhNjIzMjVhZjAyMWE2OGY3MDc1MTFhIiwicmVsYXlzIjpbImh0dHBzOi8vcmVsYXkuZXhhbXBsZS5jb20vIix7InVybCI6Imh0dHA6Ly8xOTIuMTY4LjEuNTozMzQwLyIsInF1aWMiOjkwMDB9XSwidHVubmVsIjoid2ViIiwiY29kZSI6IkJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2MiLCJsYWJlbCI6ImxhcHRvcCJ9";

    /// A valid link payload without a label, to edit per test.
    fn payload() -> serde_json::Value {
        serde_json::json!({
            "v": 2,
            "server": SERVER,
            "relays": ["https://relay.example.com/"],
            "tunnel": "web",
            "code": CODE,
        })
    }

    fn parse_payload(payload: &serde_json::Value) -> Result<Link, LinkError> {
        Link::parse(&format!(
            "voidwire://v2#{}",
            URL_SAFE_NO_PAD.encode(payload.to_string())
        ))
    }

    #[test]
    fn parses_canonical_link_and_formats_it_back() {
        // {"v":2,"server":SERVER,"relays":["https://relay.example.com/",
        //  {"url":"http://192.168.1.5:3340/","quic":9000}],"tunnel":"web","code":CODE,"label":"laptop"}
        let link = Link::parse(CANONICAL).unwrap();
        assert_eq!(link.server.to_string(), SERVER);
        assert_eq!(link.relays.len(), 2);
        assert_eq!(link.relays[0].url.as_str(), "https://relay.example.com/");
        assert_eq!(link.relays[0].quic_port, 7842);
        assert_eq!(link.relays[1].url.as_str(), "http://192.168.1.5:3340/");
        assert_eq!(link.relays[1].quic_port, 9000);
        assert_eq!(link.tunnel, "web");
        assert_eq!(link.code, [7u8; 32]);
        assert_eq!(link.label.as_deref(), Some("laptop"));
        assert_eq!(link.to_string(), CANONICAL);
    }

    #[test]
    fn formatted_link_parses_back_to_the_same_link() {
        let link = Link {
            server: SERVER.parse().unwrap(),
            relays: vec![
                RelayEntry {
                    url: "https://relay.example.com".parse().unwrap(),
                    quic_port: 7842,
                },
                RelayEntry {
                    url: "http://[::1]:3340".parse().unwrap(),
                    quic_port: 9000,
                },
            ],
            tunnel: "my-app_2".to_owned(),
            code: [9; 32],
            label: None,
        };
        assert_eq!(Link::parse(&link.to_string()).unwrap(), link);
    }

    #[test]
    fn default_quic_port_formats_as_a_plain_url_and_no_label_is_left_out() {
        // payload() with the relay as a plain string, encoded outside this crate (python).
        let canonical = "voidwire://v2#eyJ2IjoyLCJzZXJ2ZXIiOiJkNzVhOTgwMTgyYjEwYWI3ZDU0YmZlZDNjOTY0MDczYTBlZTE3MmYzZGFhNjIzMjVhZjAyMWE2OGY3MDc1MTFhIiwicmVsYXlzIjpbImh0dHBzOi8vcmVsYXkuZXhhbXBsZS5jb20vIl0sInR1bm5lbCI6IndlYiIsImNvZGUiOiJCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjIn0";
        let mut json = payload();
        json["relays"] = serde_json::json!([{ "url": "https://relay.example.com/", "quic": 7842 }]);
        let link = parse_payload(&json).unwrap();
        assert_eq!(link.relays[0].quic_port, 7842);
        assert_eq!(link.label, None);
        assert_eq!(link.to_string(), canonical);
    }

    #[test]
    fn debug_output_leaves_out_the_code() {
        let link = Link::parse(CANONICAL).unwrap();
        let debug = format!("{link:?}");
        assert!(debug.contains("web"), "{debug}");
        assert!(
            !debug.contains("code") && !debug.contains("7, 7"),
            "{debug}"
        );
    }

    #[test]
    fn relay_map_keeps_each_relays_quic_port() {
        let entries = [
            RelayEntry {
                url: "https://relay.example.com".parse().unwrap(),
                quic_port: 7842,
            },
            RelayEntry {
                url: "http://192.168.1.5:3340".parse().unwrap(),
                quic_port: 9000,
            },
        ];
        let map = relay_map(&entries);
        assert_eq!(map.len(), 2);
        for (entry, port) in entries.iter().zip([7842, 9000]) {
            let config = map.get(&entry.url).unwrap();
            assert_eq!(config.quic.as_ref().map(|q| q.port), Some(port));
        }
    }

    #[test]
    fn unknown_versions_are_rejected() {
        let err = Link::parse("voidwire://v3#eyJ2IjozfQ").unwrap_err();
        assert!(matches!(err, LinkError::Version), "{err}");
        let mut v3 = payload();
        v3["v"] = 3.into();
        let err = parse_payload(&v3).unwrap_err();
        assert!(matches!(err, LinkError::Version), "{err}");
    }

    #[test]
    fn http_relay_only_for_loopback_and_private_hosts() {
        let local = [
            "http://localhost:3340/",
            "http://127.0.0.1/",
            "http://127.5.5.5/",
            "http://[::1]:3340/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://172.31.255.255/",
            "http://192.168.1.5/",
            "http://100.64.0.1/",
            "http://100.127.255.255/",
            "http://[fc00::1]/",
            "http://[fd12::1]/",
            "https://relay.example.com/",
            "https://8.8.8.8/",
        ];
        for url in local {
            let mut json = payload();
            json["relays"] = serde_json::json!([url]);
            let link = parse_payload(&json).unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(link.relays[0].url.as_str(), url);
        }
        let public = [
            "http://relay.example.com/",
            "http://localhost.example.com/",
            "http://8.8.8.8/",
            "http://172.15.0.1/",
            "http://172.32.0.1/",
            "http://192.169.0.1/",
            "http://100.63.0.1/",
            "http://100.128.0.1/",
            "http://[2001:db8::1]/",
            "http://[fe80::1]/",
            "ws://127.0.0.1/",
            "ftp://relay.example.com/",
        ];
        for url in public {
            let mut json = payload();
            json["relays"] = serde_json::json!([{ "url": url, "quic": 9000 }]);
            let err = parse_payload(&json).unwrap_err();
            assert!(err.to_string().contains(url), "{url}: {err}");
        }
    }

    #[test]
    fn typed_relay_address_is_https_unless_local_http() {
        let good = [
            ("relay.example.com", "https://relay.example.com/"),
            (
                " relay.example.com:8443 ",
                "https://relay.example.com:8443/",
            ),
            (
                "https://relay.example.com:443/",
                "https://relay.example.com/",
            ),
            ("[::1]:3340", "https://[::1]:3340/"),
            ("http://192.168.1.5:3340", "http://192.168.1.5:3340/"),
            ("http://localhost:3340", "http://localhost:3340/"),
        ];
        for (input, url) in good {
            let relay = RelayEntry::parse_address(input).unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(relay.url.as_str(), url);
            assert_eq!(relay.quic_port, 7842);
        }
        let bad = [
            (
                "http://relay.example.com",
                "http:// only on loopback or private hosts",
            ),
            ("wss://relay.example.com", "must be https://"),
            ("https://relay.example.com/relay", "just a host and port"),
            ("relay.example.com/relay", "just a host and port"),
            (
                "https://relay.example.com/?quic=9000",
                "just a host and port",
            ),
            ("https://relay.example.com/#x", "just a host and port"),
            ("https://user@relay.example.com", "just a host and port"),
            ("relay.example.com:99999", "not a URL"),
        ];
        for (input, why) in bad {
            let err = RelayEntry::parse_address(input).unwrap_err();
            assert!(err.contains(why), "{input}: {err}");
        }
    }

    #[test]
    fn tunnel_names_follow_the_0_1_rule() {
        let longest = format!("a{}", "-".repeat(62));
        for name in ["a", "0", "web", "my-app_2", longest.as_str()] {
            assert!(is_valid_tunnel_name(name), "{name}");
        }
        let too_long = format!("a{}", "b".repeat(63));
        let bad = [
            "", "-web", "_web", "Web", "web.app", "web app", "wéb", &too_long,
        ];
        for name in bad {
            assert!(!is_valid_tunnel_name(name), "{name}");
        }
        let mut json = payload();
        json["tunnel"] = "Web".into();
        let err = parse_payload(&json).unwrap_err();
        assert!(err.to_string().contains("tunnel"), "{err}");
    }

    #[test]
    fn server_must_be_64_lowercase_hex() {
        // The same key in uppercase hex and in iroh's base32 form.
        let others = [
            SERVER.to_uppercase(),
            "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkena".to_owned(),
        ];
        for server in others {
            let mut json = payload();
            json["server"] = server.clone().into();
            let err = parse_payload(&json).unwrap_err();
            assert!(err.to_string().contains("server"), "{server}: {err}");
        }
    }

    #[test]
    fn link_needs_at_least_one_relay() {
        let mut json = payload();
        json["relays"] = serde_json::json!([]);
        let err = parse_payload(&json).unwrap_err();
        assert!(err.to_string().contains("relay"), "{err}");
    }

    #[test]
    fn bad_base64_is_rejected() {
        let err = Link::parse("voidwire://v2#not*base64").unwrap_err();
        assert!(matches!(err, LinkError::Payload), "{err}");
    }

    #[test]
    fn missing_field_is_rejected() {
        for field in ["server", "relays", "tunnel", "code"] {
            let mut json = payload();
            json.as_object_mut().unwrap().remove(field);
            let err = parse_payload(&json).unwrap_err();
            assert!(err.to_string().contains(field), "{field}: {err}");
        }
    }

    #[test]
    fn code_that_isnt_32_bytes_is_rejected() {
        // 31 and 33 bytes of 7, and a code that isn't base64url.
        let codes = [
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw",
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH",
            "not base64",
        ];
        for code in codes {
            let mut json = payload();
            json["code"] = code.into();
            let err = parse_payload(&json).unwrap_err();
            assert!(err.to_string().contains("code"), "{code}: {err}");
        }
    }

    #[test]
    fn v1_link_says_it_needs_a_new_link() {
        // A real 0.1 link prefix; its payload doesn't matter.
        let err = Link::parse("voidwire://v1#eyJ2IjoxfQ").unwrap_err();
        assert!(matches!(err, LinkError::V1));
        let message = err.to_string();
        assert!(
            message.contains("0.1 links don't work with voidwire 0.2"),
            "{message}"
        );
        assert!(message.contains("new link"), "{message}");
    }
}
