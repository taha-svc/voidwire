//! Control stream framing and messages (T9). Design: `docs/protocol-v2.md`,
//! "Connection setup" and "Data streams".

use iroh::endpoint::VarInt;
use iroh::{EndpointId, PublicKey, Signature};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Protocol version carried in `v`.
pub const PROTOCOL_VERSION: u32 = 2;
/// Largest control frame payload, in bytes.
pub const MAX_FRAME: usize = 16 * 1024;
/// Time a connection has to send `hello` or `enroll` after the handshake.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Most connections the server keeps before their `hello` or `enroll`; it
/// closes the oldest first.
pub const MAX_PENDING: usize = 64;
/// First byte of a data stream carrying one TCP connection.
pub const STREAM_KIND_TCP: u8 = 0x01;

/// Connection close code: done.
pub const CLOSE_DONE: VarInt = VarInt::from_u32(0);
/// Connection close code: authentication failed.
pub const CLOSE_AUTH_FAILED: VarInt = VarInt::from_u32(1);
/// Connection close code: the device was revoked.
pub const CLOSE_REVOKED: VarInt = VarInt::from_u32(2);
/// Connection close code: protocol error.
pub const CLOSE_PROTOCOL_ERROR: VarInt = VarInt::from_u32(3);
/// Connection close code: the server is shutting down.
pub const CLOSE_SHUTTING_DOWN: VarInt = VarInt::from_u32(4);
/// Connection close code: the server key moved, after a `moved` message.
pub const CLOSE_MOVED: VarInt = VarInt::from_u32(5);

/// Stream reset code: the target is unreachable.
pub const RESET_TARGET_UNREACHABLE: VarInt = VarInt::from_u32(1);
/// Stream reset code: the other side reset its TCP connection.
pub const RESET_BY_PEER: VarInt = VarInt::from_u32(2);
/// Stream reset code: the tunnel is closing.
pub const RESET_TUNNEL_CLOSING: VarInt = VarInt::from_u32(3);
/// Stream reset code: unknown stream kind byte.
pub const RESET_UNKNOWN_STREAM_KIND: VarInt = VarInt::from_u32(4);

/// The `error` code for every authentication failure.
pub const ERROR_AUTH_FAILED: &str = "auth_failed";

/// A control stream message, tagged by `type` on the wire.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    /// Client to server, from a pinned key: open `tunnel`.
    Hello {
        /// Protocol version.
        v: u32,
        /// Tunnel name.
        tunnel: String,
    },
    /// Server to client: the tunnel is open and data streams may follow.
    Ready {
        /// Protocol version.
        v: u32,
        /// Tunnel name.
        tunnel: String,
        /// Cap in bytes per second per direction, `null` for none.
        bandwidth: Option<u64>,
        /// Most data streams open at once.
        max_streams: u32,
    },
    /// Client to server, from an enrollment key: pin `key` for `tunnel`.
    Enroll {
        /// Protocol version.
        v: u32,
        /// Tunnel name.
        tunnel: String,
        /// The pairing key to pin, as 64 lowercase hex.
        key: PublicKey,
        /// The pairing key's signature over the enroll message, as lowercase hex.
        #[serde(with = "sig_hex")]
        sig: Signature,
        /// Device label shown by `voidwire devices`.
        label: Option<String>,
    },
    /// Server to client: the pairing key is pinned; reconnect with it.
    Enrolled,
    /// Server to client, then close: `code` is [`ERROR_AUTH_FAILED`].
    Error {
        /// Error code.
        code: String,
    },
    /// Server to client, from a rotated-out key: reconnect to `server`.
    Moved {
        /// The new server endpoint id, as 64 lowercase hex.
        server: EndpointId,
        /// The new server's relays.
        #[serde(with = "crate::link::wire_relays")]
        relays: Vec<crate::link::RelayEntry>,
    },
}

/// `sig` as 128 lowercase hex chars. why: iroh's `Signature` serde writes an
/// array of 64 numbers.
mod sig_hex {
    use iroh::Signature;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(sig: &Signature, s: S) -> Result<S::Ok, S::Error> {
        let hex: String = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        s.serialize_str(&hex)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Signature, D::Error> {
        let hex = String::deserialize(d)?;
        // why: from_str_radix alone would also take uppercase and a leading '+'.
        let lower = hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
        if !lower || hex.len() != 2 * Signature::LENGTH {
            return Err(D::Error::custom("sig must be 128 lowercase hex chars"));
        }
        let mut bytes = [0; Signature::LENGTH];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(D::Error::custom)?;
        }
        Ok(Signature::from_bytes(&bytes))
    }
}

/// A malformed control frame or a failed read or write. Every one closes the
/// connection with [`CLOSE_PROTOCOL_ERROR`].
#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    /// Reading or writing the stream failed, including a truncated frame.
    #[error("control stream i/o: {0}")]
    Io(#[from] std::io::Error),
    /// The payload is not a valid control message.
    #[error("bad control message: {0}")]
    Json(#[from] serde_json::Error),
    /// The frame is longer than [`MAX_FRAME`].
    #[error("control frame of {0} bytes exceeds {MAX_FRAME}")]
    TooLarge(usize),
}

impl ControlError {
    /// The connection close code for this error.
    pub fn close_code(&self) -> VarInt {
        CLOSE_PROTOCOL_ERROR
    }
}

/// Writes `msg` as one frame: its JSON length as a big-endian u32, then the JSON.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &ControlMessage,
) -> Result<(), ControlError> {
    let json = serde_json::to_vec(msg)?;
    // why: never send a frame the peer must reject.
    if json.len() > MAX_FRAME {
        return Err(ControlError::TooLarge(json.len()));
    }
    let mut frame = (json.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&json);
    w.write_all(&frame).await?;
    Ok(())
}

/// Reads one frame written by [`write_frame`].
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<ControlMessage, ControlError> {
    let len = r.read_u32().await? as usize;
    // why: check before allocating, so a bad header can't make us buffer 4 GiB.
    if len > MAX_FRAME {
        return Err(ControlError::TooLarge(len));
    }
    let mut json = vec![0; len];
    r.read_exact(&mut json).await?;
    Ok(serde_json::from_slice(&json)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;
    use serde_json::{Value, json};

    /// Writes `msg` as a frame, checks the wire bytes against `wire` from the
    /// design, and reads the frame back.
    async fn round_trip(msg: ControlMessage, wire: Value) {
        let mut frame = Vec::new();
        write_frame(&mut frame, &msg).await.unwrap();
        let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(len, frame.len() - 4);
        assert_eq!(serde_json::from_slice::<Value>(&frame[4..]).unwrap(), wire);
        assert_eq!(read_frame(&mut &frame[..]).await.unwrap(), msg);
    }

    #[tokio::test]
    async fn hello_round_trips() {
        round_trip(
            ControlMessage::Hello {
                v: PROTOCOL_VERSION,
                tunnel: "web".into(),
            },
            json!({"type": "hello", "v": 2, "tunnel": "web"}),
        )
        .await;
    }

    #[tokio::test]
    async fn ready_round_trips_with_and_without_a_cap() {
        round_trip(
            ControlMessage::Ready {
                v: PROTOCOL_VERSION,
                tunnel: "web".into(),
                bandwidth: Some(2_097_152),
                max_streams: 1024,
            },
            json!({"type": "ready", "v": 2, "tunnel": "web", "bandwidth": 2097152, "max_streams": 1024}),
        )
        .await;
        round_trip(
            ControlMessage::Ready {
                v: PROTOCOL_VERSION,
                tunnel: "web".into(),
                bandwidth: None,
                max_streams: 1024,
            },
            json!({"type": "ready", "v": 2, "tunnel": "web", "bandwidth": null, "max_streams": 1024}),
        )
        .await;
    }

    #[tokio::test]
    async fn enroll_round_trips_with_and_without_a_label() {
        let pairing = SecretKey::from_bytes(&[7; 32]);
        let sig = pairing.sign(b"voidwire/enroll/2");
        // why: iroh's Display (64 lowercase hex) and ed25519's Display (uppercase
        // hex) give expected values independent of this module's encoding.
        let key_hex = pairing.public().to_string();
        let sig_hex = sig.to_string().to_lowercase();
        for label in [Some("laptop"), None] {
            round_trip(
                ControlMessage::Enroll {
                    v: PROTOCOL_VERSION,
                    tunnel: "web".into(),
                    key: pairing.public(),
                    sig,
                    label: label.map(Into::into),
                },
                json!({"type": "enroll", "v": 2, "tunnel": "web", "key": key_hex, "sig": sig_hex, "label": label}),
            )
            .await;
        }
    }

    #[tokio::test]
    async fn enrolled_round_trips() {
        round_trip(ControlMessage::Enrolled, json!({"type": "enrolled"})).await;
    }

    #[tokio::test]
    async fn error_round_trips() {
        round_trip(
            ControlMessage::Error {
                code: ERROR_AUTH_FAILED.into(),
            },
            json!({"type": "error", "code": "auth_failed"}),
        )
        .await;
    }

    #[tokio::test]
    async fn moved_round_trips_with_both_relay_shapes() {
        let server = SecretKey::from_bytes(&[9; 32]).public();
        let relays = vec![
            crate::link::RelayEntry {
                url: "https://relay.example.com".parse().unwrap(),
                quic_port: 7842,
            },
            crate::link::RelayEntry {
                url: "https://relay2.example.com".parse().unwrap(),
                quic_port: 7843,
            },
        ];
        round_trip(
            ControlMessage::Moved { server, relays },
            json!({
                "type": "moved",
                "server": server.to_string(),
                "relays": [
                    "https://relay.example.com/",
                    {"url": "https://relay2.example.com/", "quic": 7843},
                ],
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn moved_rejects_empty_and_public_http_relays() {
        let server = SecretKey::from_bytes(&[9; 32]).public().to_string();
        for relays in [json!([]), json!(["http://relay.example.com/"])] {
            let msg = json!({"type": "moved", "server": server, "relays": relays});
            let frame = raw_frame(msg.to_string().as_bytes());
            let err = read_frame(&mut &frame[..]).await.unwrap_err();
            assert!(matches!(err, ControlError::Json(_)), "{relays}: {err:?}");
            assert_eq!(err.close_code(), VarInt::from_u32(3));
        }
    }

    /// A frame around `json`, bypassing [`write_frame`]'s checks.
    fn raw_frame(json: &[u8]) -> Vec<u8> {
        let mut frame = (json.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(json);
        frame
    }

    /// A `hello` whose JSON is exactly `len` bytes.
    fn hello_of_len(len: usize) -> ControlMessage {
        let hello = |tunnel: String| ControlMessage::Hello {
            v: PROTOCOL_VERSION,
            tunnel,
        };
        let base = serde_json::to_vec(&hello(String::new())).unwrap().len();
        hello("a".repeat(len - base))
    }

    #[tokio::test]
    async fn oversized_frame_is_a_protocol_error() {
        let at_limit = hello_of_len(16 * 1024);
        let mut frame = Vec::new();
        write_frame(&mut frame, &at_limit).await.unwrap();
        assert_eq!(read_frame(&mut &frame[..]).await.unwrap(), at_limit);

        let over = hello_of_len(16 * 1024 + 1);
        let frame = raw_frame(&serde_json::to_vec(&over).unwrap());
        let err = read_frame(&mut &frame[..]).await.unwrap_err();
        assert!(matches!(err, ControlError::TooLarge(16385)), "{err:?}");
        assert_eq!(err.close_code(), VarInt::from_u32(3));

        let err = write_frame(&mut Vec::new(), &over).await.unwrap_err();
        assert!(matches!(err, ControlError::TooLarge(16385)), "{err:?}");
    }

    #[tokio::test]
    async fn truncated_frame_is_a_protocol_error() {
        let mut frame = Vec::new();
        write_frame(&mut frame, &hello_of_len(40)).await.unwrap();
        // Cut inside the length prefix, then inside the JSON.
        for cut in [2, 4 + 39] {
            let err = read_frame(&mut &frame[..cut]).await.unwrap_err();
            assert!(
                matches!(&err, ControlError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                "{err:?}"
            );
            assert_eq!(err.close_code(), VarInt::from_u32(3));
        }
    }

    #[tokio::test]
    async fn unknown_type_or_bad_field_is_a_protocol_error() {
        let key = SecretKey::from_bytes(&[7; 32]).public().to_string();
        let sig = "ab".repeat(64);
        let enroll = |key: &str, sig: &str| json!({"type": "enroll", "v": 2, "tunnel": "web", "key": key, "sig": sig, "label": null});
        // The well-formed enroll parses, so each case below fails for its own reason.
        let frame = raw_frame(enroll(&key, &sig).to_string().as_bytes());
        read_frame(&mut &frame[..]).await.unwrap();

        for bad in [
            json!({"type": "stream", "v": 2}),
            json!({"v": 2, "tunnel": "web"}),
            json!({"type": "hello", "v": 2}),
            enroll(&key, &"AB".repeat(64)),
            enroll(&key, &"ab".repeat(63)),
            enroll(&key, &format!("+a{}", "ab".repeat(63))),
            enroll("not-a-key", &sig),
        ] {
            let frame = raw_frame(bad.to_string().as_bytes());
            let err = read_frame(&mut &frame[..]).await.unwrap_err();
            assert!(matches!(err, ControlError::Json(_)), "{bad}: {err:?}");
            assert_eq!(err.close_code(), VarInt::from_u32(3));
        }
        let frame = raw_frame(b"not json");
        let err = read_frame(&mut &frame[..]).await.unwrap_err();
        assert!(matches!(err, ControlError::Json(_)), "{err:?}");
    }

    #[test]
    fn wire_constants_match_the_design() {
        let close = [
            CLOSE_DONE,
            CLOSE_AUTH_FAILED,
            CLOSE_REVOKED,
            CLOSE_PROTOCOL_ERROR,
            CLOSE_SHUTTING_DOWN,
            CLOSE_MOVED,
        ];
        assert_eq!(close.map(u64::from), [0, 1, 2, 3, 4, 5]);
        let reset = [
            RESET_TARGET_UNREACHABLE,
            RESET_BY_PEER,
            RESET_TUNNEL_CLOSING,
            RESET_UNKNOWN_STREAM_KIND,
        ];
        assert_eq!(reset.map(u64::from), [1, 2, 3, 4]);
        assert_eq!(STREAM_KIND_TCP, 0x01);
        assert_eq!(MAX_FRAME, 16384);
        assert_eq!(HELLO_TIMEOUT, Duration::from_secs(10));
        assert_eq!(MAX_PENDING, 64);
        assert_eq!(PROTOCOL_VERSION, 2);
    }
}
