# Plan: Browser WASM Client Proof of Concept

> **Status: Proof of concept (needs cleanup).** This document captures an initial working browser WASM prototype for voidwire v2. The embedded code is rough and **must be cleaned up** (error handling, key storage, Service Worker routing, tests, and workspace integration) before being merged into the main repository.

## Summary

A pure browser client can pair with a `voidwire serve` instance and reach a tunneled HTTP service using a normal clickable `https://` URL — with **no CLI installed** and **no backend proxy**:

```text
https://viewer.example.com/#<base64url(v, server, relays, tunnel, code)>
```

1. **The `#` fragment stays private.** Browsers never send anything after `#` to the static web server hosting the viewer.
2. **Wait for an explicit click before redeeming.** Chat apps and link-preview prefetchers can open URLs automatically and burn a single-use pairing code. Showing a **Connect** button before calling `enroll_and_fetch` prevents accidental consumption.
3. **Relay-only over WebSocket.** Browsers cannot open raw UDP sockets (no direct hole punching) or bind local TCP ports. `iroh 1.7` compiled with `default-features = false, features = ["tls-ring"]` uses WebSocket relay transport automatically in `wasm32-unknown-unknown`.
4. **End-to-end encryption is preserved.** The static viewer host only serves HTML/JS/WASM. The relay only sees encrypted QUIC frames.
5. **Pairing reuse.** The generated pairing key is persisted locally (currently `localStorage` for the POC; should move to IndexedDB / Web Crypto).

## Known Gaps / Cleanup Required

- **Move pairing storage out of `localStorage`.** Use IndexedDB (or non-extractable Web Crypto wrapping where applicable) and serve the viewer on its own isolated origin.
- **Add a Service Worker** to intercept `fetch()` requests under a virtual prefix (e.g. `/tunnel/...`) so full multi-asset web apps work inside an `<iframe>` instead of only rendering `GET /` via `srcdoc`.
- **Reuse `voidwire-core` where possible** rather than duplicating `enroll_message`, `parse_link`, and control-frame framing.
- **Support full HTTP handling** (methods, headers, bodies, streaming responses, content types, redirects, and relative links).
- **Add strict validation & timeouts** matching `voidwire-core` (`link.rs` URL rules, canonical lowercase hex server ID, `MAX_FRAME` bounds, error codes).
- **Check bundle size** (`--release` + `wasm-opt`) and add CI coverage for `wasm32-unknown-unknown`.

## Prototype Code

### Build Commands

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-pack
wasm-pack build --target web --dev
python3 -m http.server 18095 --bind 127.0.0.1
```

### `Cargo.toml`

```toml
[package]
name = "voidwire-wasm"
version = "0.1.0"
edition = "2024"
license = "Apache-2.0"

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
base64 = "0.23"
hkdf = "0.13"
iroh = { version = "1.7", default-features = false, features = ["tls-ring"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
sha2 = "0.11"
wasm-bindgen = "0.2"
wasm-bindgen-futures = "0.4"
```

### `src/lib.rs`

```rust
//! Browser WASM client for voidwire v2: parses `voidwire://v2#...` links,
//! derives the one-time enrollment key via HKDF-SHA256, enrolls over the relay
//! WebSocket using iroh 1.7, and fetches an HTTP response over a `0x01` data stream.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use iroh::endpoint::{RecvStream, SendStream};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, PublicKey, RelayMap, RelayMode, RelayUrl, SecretKey,
    TransportAddr,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;

const ALPN: &[u8] = b"voidwire/2";
const STREAM_KIND_TCP: u8 = 0x01;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedLink {
    pub v: u8,
    pub server: String,
    pub relays: Vec<serde_json::Value>,
    pub tunnel: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SavedPairing {
    pub server: String,
    pub relay: String,
    pub tunnel: String,
    pub secret_hex: String,
    pub device_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FetchResult {
    pub pairing: SavedPairing,
    pub raw_http: String,
}

fn js_err(msg: impl ToString) -> JsValue {
    JsValue::from_str(&msg.to_string())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex_32(s: &str) -> Result<[u8; 32], JsValue> {
    if s.len() != 64 {
        return Err(js_err("expected 64 hex characters"));
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(js_err)?;
    }
    Ok(out)
}

fn parse_link_inner(input: &str) -> Result<ParsedLink, JsValue> {
    let payload = input
        .trim()
        .strip_prefix("voidwire://v2#")
        .unwrap_or_else(|| input.trim().trim_start_matches('#'));
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|e| js_err(format!("invalid base64url: {e}")))?;
    let link: ParsedLink = serde_json::from_slice(&bytes)
        .map_err(|e| js_err(format!("invalid link JSON: {e}")))?;
    if link.v != 2 {
        return Err(js_err("unsupported link version (expected v=2)"));
    }
    Ok(link)
}

fn derive_enrollment_secret(code_b64url: &str, server: &EndpointId) -> Result<SecretKey, JsValue> {
    let code_bytes = URL_SAFE_NO_PAD
        .decode(code_b64url)
        .map_err(|e| js_err(format!("invalid code base64url: {e}")))?;
    let code: [u8; 32] = code_bytes
        .try_into()
        .map_err(|_| js_err("code must be exactly 32 bytes"))?;
    let mut secret = [0u8; 32];
    Hkdf::<Sha256>::new(Some(server.as_bytes()), &code)
        .expand(b"voidwire/enroll-key/2", &mut secret)
        .map_err(|e| js_err(format!("hkdf expand failed: {e}")))?;
    Ok(SecretKey::from_bytes(&secret))
}

fn enroll_message(server: &EndpointId, tunnel: &str, enrollment: &PublicKey) -> Vec<u8> {
    [
        b"voidwire/enroll/2".as_slice(),
        &[0],
        server.as_bytes(),
        &[0],
        tunnel.as_bytes(),
        &[0],
        enrollment.as_bytes(),
    ]
    .concat()
}

fn relay_url_from_link(link: &ParsedLink) -> Result<RelayUrl, JsValue> {
    let first = link
        .relays
        .first()
        .ok_or_else(|| js_err("link has no relays"))?;
    let url_str = first
        .as_str()
        .or_else(|| first.get("url").and_then(|v| v.as_str()))
        .ok_or_else(|| js_err("invalid relay entry"))?;
    url_str.parse::<RelayUrl>().map_err(js_err)
}

async fn write_frame(send: &mut SendStream, value: &serde_json::Value) -> Result<(), JsValue> {
    let body = serde_json::to_vec(value).map_err(js_err)?;
    let len = (body.len() as u32).to_be_bytes();
    send.write_all(&len).await.map_err(js_err)?;
    send.write_all(&body).await.map_err(js_err)?;
    Ok(())
}

async fn read_frame(recv: &mut RecvStream) -> Result<serde_json::Value, JsValue> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await.map_err(js_err)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 16 * 1024 {
        return Err(js_err("control frame too large"));
    }
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body).await.map_err(js_err)?;
    serde_json::from_slice(&body).map_err(js_err)
}

async fn bind_relay_only(secret_key: SecretKey, relay: RelayUrl) -> Result<Endpoint, JsValue> {
    let relay_map = RelayMap::from(relay);
    Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(secret_key)
        .relay_mode(RelayMode::Custom(relay_map))
        .bind()
        .await
        .map_err(js_err)
}

async fn connect_and_fetch(
    pairing_key: SecretKey,
    server: EndpointId,
    relay: RelayUrl,
    tunnel: &str,
) -> Result<String, JsValue> {
    let ep = bind_relay_only(pairing_key, relay.clone()).await?;
    let addr = EndpointAddr::from_parts(server, [TransportAddr::Relay(relay)]);
    let conn = ep.connect(addr, ALPN).await.map_err(js_err)?;

    let (mut c_send, mut c_recv) = conn.open_bi().await.map_err(js_err)?;
    write_frame(
        &mut c_send,
        &serde_json::json!({ "type": "hello", "v": 2, "tunnel": tunnel }),
    )
    .await?;
    let reply = read_frame(&mut c_recv).await?;
    if reply.get("type").and_then(|v| v.as_str()) != Some("ready") {
        ep.close().await;
        return Err(js_err(format!("server rejected hello: {reply}")));
    }

    let (mut d_send, mut d_recv) = conn.open_bi().await.map_err(js_err)?;
    d_send.write_all(&[STREAM_KIND_TCP]).await.map_err(js_err)?;
    d_send
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .map_err(js_err)?;
    d_send.finish().map_err(js_err)?;

    let bytes = d_recv.read_to_end(1024 * 1024).await.map_err(js_err)?;
    ep.close().await;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[wasm_bindgen]
pub fn parse_link(input: &str) -> Result<String, JsValue> {
    serde_json::to_string(&parse_link_inner(input)?).map_err(js_err)
}

#[wasm_bindgen]
pub fn derive_enrollment_public_key(code_b64url: &str, server_hex: &str) -> Result<String, JsValue> {
    let server: EndpointId = server_hex.parse().map_err(js_err)?;
    Ok(derive_enrollment_secret(code_b64url, &server)?.public().to_string())
}

#[wasm_bindgen]
pub fn device_id_from_pubkey(pubkey_hex: &str) -> Result<String, JsValue> {
    let key: EndpointId = pubkey_hex.parse().map_err(js_err)?;
    let digest = Sha256::digest(key.as_bytes());
    Ok(to_hex(&digest[..16]))
}

#[wasm_bindgen]
pub async fn enroll_and_fetch(input: String) -> Result<String, JsValue> {
    let link = parse_link_inner(&input)?;
    let server: EndpointId = link.server.parse().map_err(js_err)?;
    let relay = relay_url_from_link(&link)?;
    let enroll_sk = derive_enrollment_secret(&link.code, &server)?;
    let enroll_pk = enroll_sk.public();

    let pairing_sk = SecretKey::generate();
    let pairing_pk = pairing_sk.public();
    let sig = pairing_sk.sign(&enroll_message(&server, &link.tunnel, &enroll_pk));
    let sig_hex = to_hex(&sig.to_bytes());

    let enroll_ep = bind_relay_only(enroll_sk, relay.clone()).await?;
    let addr = EndpointAddr::from_parts(server, [TransportAddr::Relay(relay.clone())]);
    let conn = enroll_ep.connect(addr, ALPN).await.map_err(js_err)?;
    let (mut c_send, mut c_recv) = conn.open_bi().await.map_err(js_err)?;
    write_frame(
        &mut c_send,
        &serde_json::json!({
            "type": "enroll",
            "v": 2,
            "tunnel": link.tunnel,
            "key": pairing_pk.to_string(),
            "sig": sig_hex,
            "label": link.label.unwrap_or_else(|| "browser-wasm".into()),
        }),
    )
    .await?;
    let reply = read_frame(&mut c_recv).await?;
    enroll_ep.close().await;
    if reply.get("type").and_then(|v| v.as_str()) != Some("enrolled") {
        return Err(js_err(format!("enrollment refused: {reply}")));
    }

    let raw_http = connect_and_fetch(pairing_sk.clone(), server, relay.clone(), &link.tunnel).await?;
    let digest = Sha256::digest(pairing_pk.as_bytes());
    let result = FetchResult {
        pairing: SavedPairing {
            server: server.to_string(),
            relay: relay.to_string(),
            tunnel: link.tunnel,
            secret_hex: to_hex(&pairing_sk.to_bytes()),
            device_id: to_hex(&digest[..16]),
        },
        raw_http,
    };
    serde_json::to_string(&result).map_err(js_err)
}

#[wasm_bindgen]
pub async fn fetch_with_pairing(pairing_json: String) -> Result<String, JsValue> {
    let saved: SavedPairing = serde_json::from_str(&pairing_json).map_err(js_err)?;
    let server: EndpointId = saved.server.parse().map_err(js_err)?;
    let relay: RelayUrl = saved.relay.parse().map_err(js_err)?;
    let secret = SecretKey::from_bytes(&from_hex_32(&saved.secret_hex)?);
    connect_and_fetch(secret, server, relay, &saved.tunnel).await
}
```
