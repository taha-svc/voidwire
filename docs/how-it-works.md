# How voidwire works

- **Relay protocol v2**: control socket (`role=server&v=2`) receives
  `sync` / `connected` / `disconnected`; each client gets its own data socket.
  Socket liveness follows Paseo's daemon: the control socket reconnects after
  8 s without a relay message, after 30 s without a pong, or after any non-101
  upgrade reply; a data socket that doesn't open in 15 s is dropped so the next
  `sync` retries it; a peer that doesn't finish the Noise handshake in 15 s is
  cut off, and at most 64 unauthenticated connections are kept (oldest dropped).
- **Self-proving `rt-*` routes**: the server proves ownership of the route with
  `Authorization: Bearer preimage.v1.<32-byte secret>`; the relay stores
  nothing. `voidwire rotate-route` mints a new secret/route and a running server
  picks it up and reconnects.
- **Protected channel**: `Noise_NK_25519_ChaChaPoly_SHA256` (revision 34),
  prologue `paseo-relay-e2ee/1`, fresh ephemeral per connection, per-direction
  ChaCha20-Poly1305 states with strictly increasing 64-bit counters, chunked
  records up to 65,513 bytes, fail-closed on bad tag/replay/reorder, legacy
  mode refused (`minimumMode: "protected"`). Implemented by
  `@getpaseo/relay/e2ee`. The server's persistent X25519 static key lives in
  `$VOIDWIRE_HOME/daemon-keypair.json` (0600) in Paseo's
  `{v: 2, publicKeyB64, secretKeyB64}` format. It is created once, even when
  `serve` and `link` race on a fresh home, and older `{publicKey, secretKey}`
  files still load. The printed fingerprint is the SHA-256 of the raw key.
- **Single-use enrollment codes**: `voidwire link` mints a 32-byte
  single-use code with a TTL (default 600 s). Only its SHA-256 (domain
  separated) is stored. The pairing link carries the code in the URL fragment,
  which browsers never send to servers. First successful connection consumes
  the code and pins the client's Ed25519 device key. Later connections (and
  reused links for that device) use a per-connection nonce challenge-response;
  no static bearer grant is ever stored.
- **Device revocation**: removing a device closes its live channels within ~2 s
  and refuses new handshakes.
- **Fixed targets**: the server ignores the host/port in client `Open` frames
  and always dials the registered target, which must be loopback or private
  (127/8, 10/8, 172.16/12, 192.168/16, 100.64/10, `::1`, `fc00::/7`).
  Link-local and cloud metadata addresses (169.254.169.254, 100.100.100.200,
  `fd00:ec2::254`) are rejected at registration.
- **Paseo's TCP mux**: binary frames over the encrypted channel with 512 KiB
  per-stream and 4 MiB per-connection windows, 64 KiB max data frames, 256
  concurrent streams, half-close, ping/pong and 45 s idle timeout.
- **Send-buffer backpressure (`bufferedAmount`)**: both ends watch the
  WebSocket send buffer (works for browser `WebSocket` and the `ws` package).
  Above a high-water mark (default 4 MiB) producers stop reading from the local
  TCP socket; traffic resumes once the buffer drains below the low-water mark
  (default 1 MiB). Client-side `sendBinary` also awaits drain before encrypting
  the next frame.
- **Multiple data channels per tunnel**: `--channels N` (1-8) opens N separate
  relay connections for the same tunnel, each with its own Noise NK and Ed25519
  handshake. The first local connection opens one channel and warms the rest in
  the background; streams are placed on the least-loaded channel.
- **Per-tunnel bandwidth caps**: `--bandwidth 2m` (or `512k`, `8mbit`, bytes/s)
  shapes both directions with byte token buckets. The budget belongs to the
  tunnel: every relay channel and every device of it draws from the same one.
  Target -> client frames are paced before encryption; client -> target frames
  are paced before being written and credited, so the existing
  stream/connection windows carry the backpressure to the client.
- **SQLite persistence**: relay/route, tunnels, pinned devices, single-use
  enrollment codes and an audit log live in `$VOIDWIRE_HOME/voidwire.sqlite`
  (sql.js WASM SQLite, no native build). Writes are transactional, atomic
  (temp file + rename) and read-modify-write under a lock file, so the CLI and a
  running server can both write without undoing each other (a consumed code
  stays consumed, a revoked device stays revoked). An existing `config.json` is
  migrated once and renamed to `config.json.migrated`.
- **One server per home**: a home is one `rt-*` route and the relay allows one
  server per route, so `serve` holds `$VOIDWIRE_HOME/server.lock` and serves
  every registered tunnel. Running `serve --port N --name T` while a server is
  up registers T with it and exits.
- **OS service packaging**: `voidwire service` renders (or with `--install`
  writes) one hardened systemd user unit or launchd LaunchAgent per home that
  runs `voidwire serve` for all of its tunnels with `Restart=always` /
  `KeepAlive`, and prints the activation commands. A `Dockerfile` is included
  for container deployments.

## Pairing link

`voidwire://v1#<base64url(JSON)>`:

```json
{
  "v": 1,
  "relay": { "endpoint": "relay.example.com:443", "useTls": true },
  "serverId": "rt-<52 lowercase base32>",
  "serverPublicKeyB64": "<32-byte X25519 static public key, base64>",
  "tunnel": "web",
  "code": "<single-use enrollment code>",
  "label": "optional"
}
```

Treat the link like a password until its code is consumed; after that the
server requires a signature from the device key it pinned.

## Application handshake (inside the Noise channel)

1. Client → `voidwire_hello {v:1, tunnel, deviceId, publicKeyB64, enrollmentCode?}`;
   `deviceId` must be `hex(SHA-256(deviceKey)[0..16])`, the server rejects any other
2. Server → `voidwire_challenge {v:1, nonce}` (fresh 32-byte nonce per connection)
3. Client → `voidwire_auth {v:1, nonce, signature}` where the Ed25519 signature
   covers `"voidwire/auth/1" || 0 || serverStaticKey || 0 || tunnel || 0 || nonce || 0 || deviceKey`
4. Server → `voidwire_ready {v:1, tunnel, maxFramePayloadBytes, initialStreamWindowBytes, initialConnectionWindowBytes}`
   then binary Paseo network-tunnel frames.

Failures return a generic `voidwire_error {code: "auth_failed", message: "authentication failed"}`.
Codes are only accepted for their tunnel, before expiry, and once.

Relay choice is covered in [Relays](relays.md), and what the relay can see in
[Security model](security-model.md).
