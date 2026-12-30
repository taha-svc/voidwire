# voidwire

[![CI](https://github.com/taha-svc/voidwire/actions/workflows/ci.yml/badge.svg)](https://github.com/taha-svc/voidwire/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/voidwire)](https://www.npmjs.com/package/voidwire)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

> **Status: experimental (0.x).** The wire protocol and CLI may still change
> between minor versions, and it has not had an independent security review.
> See [SECURITY.md](SECURITY.md) to report a vulnerability.

End-to-end encrypted access to any TCP port behind NAT. One command, `voidwire`
(short alias `vw`), runs both ends: `voidwire serve` on the machine with the app,
`voidwire connect <link>` wherever you want to reach it. Traffic goes through a
relay you run, typically [Paseo's open-source relay](deploy/relay/), which is an
untrusted, zero-knowledge forwarder: it only ever sees ciphertext. No open ports
on the app's machine and no public DNS for it: the client pins the server's
static key and the server only dials the fixed target registered for each
tunnel name.

```
[local app] -> TCP -> [voidwire listener 127.0.0.1:<port>]
                           |  Noise NK over WSS (relay protocol v2)
                           v
                [your relay: forwards ciphertext]
                           ^
                           |  Noise NK over WSS
                           |
                   [voidwire server] -> TCP -> 127.0.0.1:<target port>
```

## What is implemented

- **You choose the relay**: voidwire never picks one. `serve` takes `--relay`,
  then `$VOIDWIRE_RELAY`, then the relay saved in the home, then asks in a
  terminal; otherwise it stops and explains. `deploy/relay/` runs Paseo's
  open-source relay behind Caddy with TLS. Paseo's public relay is only an
  explicit `--relay paseo` for short tests (see below).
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
  prologue `paseo-relay-e2ee/1`, persistent X25519 static key in
  `$VOIDWIRE_HOME/daemon-keypair.json` (0600, Paseo's
  `{v: 2, publicKeyB64, secretKeyB64}` format, created once even when
  `serve` and `link` race on a fresh home; older `{publicKey, secretKey}`
  files still load; the printed fingerprint is SHA-256 of the raw key), fresh
  ephemeral per connection, per-direction ChaCha20-Poly1305 states with
  strictly increasing 64-bit counters, chunked records up to 65,513 bytes,
  fail-closed on bad tag/replay/reorder, legacy mode refused
  (`minimumMode: "protected"`). Implemented by `@getpaseo/relay/e2ee`.
- **Rotating one-time enrollment codes**: `voidwire link` mints a 32-byte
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
  tunnel: every relay channel and every device of it draws from the same one. Target -> client frames are
  paced before encryption; client -> target frames are paced before being
  written and credited, so the existing stream/connection windows carry the
  backpressure to the client.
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
  `KeepAlive`, and prints the activation commands. A `Dockerfile` is included for container deployments.

## Install

```sh
npm install -g voidwire        # or: pnpm add -g voidwire
voidwire --help                # the same CLI is also installed as `vw`
```

Requires Node.js >= 20. A Docker image builds from the `Dockerfile` (see
[Packaging](#packaging)).

From source:

```sh
git clone https://github.com/taha-svc/voidwire && cd voidwire
pnpm install
pnpm build
pnpm voidwire --help           # or: pnpm vw --help
```

## Quick start

First, a relay both ends can reach. Run Paseo's open-source relay with TLS
(details in [`deploy/relay/`](deploy/relay/README.md)):

```sh
cd deploy/relay && cp .env.example .env   # set RELAY_DOMAIN=relay.example.com
docker compose up -d
```

On the machine that hosts the app (target stays on loopback):

```sh
# Expose 127.0.0.1:3000 as tunnel "web" and print a single-use pairing link.
# The relay is saved in the home, so later starts need no --relay.
voidwire serve --port 3000 --name web --relay wss://relay.example.com --link
# voidwire://v1#eyJ2IjoxLC...

# With a 2 MiB/s per-direction cap
voidwire serve --port 3000 --name web --bandwidth 2m --link
```

On the client machine:

```sh
voidwire connect 'voidwire://v1#...' --port 8080
# listening on 127.0.0.1:8080 -> tunnel "web"

# Spread concurrent streams across two relay channels
voidwire connect 'voidwire://v1#...' --port 8080 --channels 2

curl http://127.0.0.1:8080/
```

The first connect generates `~/.voidwire-client/device.json` (Ed25519, 0600),
consumes the single-use code and pins the device. Later connects with the same
saved link reuse that device key. Mint extra links for other devices:

```sh
voidwire link --name web --ttl 300 --label "laptop"
voidwire devices --name web
voidwire revoke --name web --device <deviceId>
voidwire rotate-route
voidwire status
voidwire audit --limit 20
```

Options: `--home DIR` (server state, default `~/.voidwire`),
`--client-home DIR` (default `~/.voidwire-client`), `--relay ADDRESS`
(no default; `wss://host[:port]`, `host[:port]` for TLS, `ws://` only for
loopback or private addresses, or `paseo` for a short test; also
`$VOIDWIRE_RELAY`),
`--host` (target host, default `127.0.0.1`), `--bandwidth RATE`
(`512k`, `2m`, `8mbit`, bytes/s, `0`/`off` to clear; per direction),
`--channels N` (client, 1-8 relay channels).

## Commands

Every command is `voidwire <command>` (or `vw <command>`).

### On the server

| Command | Purpose |
| --- | --- |
| `serve [--port N [--name web] [--host 127.0.0.1]] [--relay ADDRESS] [--link]` | Register a target (with `--port`) and serve every tunnel in the home; if a server already runs, just register (a new `--relay` moves it) |
| `link --name T [--ttl S] [--label TEXT]` | Mint a single-use enrollment code and pairing link |
| `devices --name T` | List pinned devices and pending codes |
| `revoke --name T --device ID` | Remove a device (closes live channels) |
| `rotate-route` | New X25519-independent route secret + `rt-*` id; old links stop working |
| `status` | Show relay, route, key fingerprint, tunnels and caps |
| `audit [--limit N]` | Recent enroll/revoke/rotation/bandwidth events from the SQLite audit log |
| `service [--name T --port N [--bandwidth R]] [--systemd\|--launchd] [--install]` | Print (or write) the home's systemd user unit / launchd LaunchAgent for `voidwire serve`; `--install` also registers T |

### On the client

| Command | Purpose |
| --- | --- |
| `connect <link> [--port N] [--host 127.0.0.1] [--channels 1-8]` | Loopback listener to the tunnel; `--channels` spreads streams across relay channels |
| `probe <link>` | Handshake only; prints negotiated limits |
| `whoami` | Print this client's device id and public key |

## Library use

```ts
// Node
import { listen, loadOrCreateDevice } from "voidwire/client/node";
import { parseTunnelLink } from "voidwire";
import { WebSocket } from "ws";

const listener = await listen(parseTunnelLink(link), {
  device: loadOrCreateDevice(),
  localPort: 8080,
  channels: 2,                         // optional: 2 relay channels for parallel streams
  sendHighWaterBytes: 4 * 1024 * 1024, // optional backpressure threshold
  createSocket: (url) => new WebSocket(url) as any,
});

// Portable (browser or Node): one authenticated binary tunnel, bring your own mux
import { openTunnelWire } from "voidwire/client";
const wire = await openTunnelWire(offer, { device, createSocket });
await wire.sendBinary(frameBytes);
wire.onBinary((bytes) => { /* ... */ });
```

`openTunnelWire` and `parseTunnelLink` use only WebCrypto/global APIs and the
`@noble` packages, so they run in a browser given a WebSocket factory. Only
`listen`, `TunnelMuxClient` and the CLIs need Node's `net`.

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

## Trying it on Paseo's public relay

For a quick test without running a relay, `--relay paseo` uses
`relay.paseo.sh`. That relay is Paseo's free service, run for Paseo clients:
its [terms](https://paseo.sh/terms) call it "an optional service that connects
Paseo clients to your daemon", subject to "reasonable and fair use". voidwire is
not affiliated with Paseo, so it keeps this to short, attended tests:

- `serve` uses it only from a terminal, and prints a notice every time. It is
  refused under systemd, launchd, Docker in the background or `nohup`, even if
  an earlier session saved it.
- `voidwire service` never installs a server on it.
- `connect` uses one relay channel on it, whatever `--channels` says.
- voidwire's own tests never use it unless asked (`pnpm test:e2e:paseo`).

## Security notes

- The relay sees route ids, IPs, timing and ciphertext sizes, never plaintext.
  Use TLS to the relay (default) to protect metadata on that hop.
- Noise NK authenticates the **server**; the Ed25519 challenge authenticates
  the **client**. Neither side accepts legacy (unprotected) mode.
- Live TCP sessions do not survive a relay drop; the local listener stays bound
  and the next local connection performs a fresh handshake.
- The local listener is a trust boundary: anything on the client machine that
  can reach `127.0.0.1:<port>` can use the tunnel while it is open.
- The tunnel is raw TCP. Keep the target's own authentication and TLS.
- Limits to know about: bandwidth caps are set per tunnel on the server and
  apply when a tunnel session is established (new relay connections); an
  existing live session keeps the cap it started with.
- Backpressure uses `bufferedAmount` polling (5 ms) while congested, since
  browser WebSocket has no drain event. Pauses are per channel.
- Multi-channel placement is per TCP connection (least-loaded channel); a
  single stream is never split across channels.
- SQLite state is a single small database rewritten as a snapshot under a lock
  file — plenty for device lists and codes, not a high-write-rate database.
- Service files are generated per user (`systemctl --user` / `launchctl`);
  activation commands are printed, never run automatically.
- Streams still do not survive a relay drop (the listener reconnects on the
  next local connection).

## Tests

```sh
pnpm test              # unit and local tests (no outside network)
pnpm test:e2e          # RUN_RELAY_E2E=1: through the pinned Paseo relay image (Docker)
VOIDWIRE_E2E_RELAY=wss://relay.example.com pnpm test:e2e   # through your relay
pnpm test:e2e:paseo    # through Paseo's public relay; a manual check, use sparingly
```

The e2e suite starts the relay image pinned in `deploy/relay/docker-compose.yml`
when Docker is available (otherwise the in-process test relay), so it checks
compatibility with Paseo's real relay software without using Paseo's service.

Unit tests cover link/crypto/auth, the SQLite store (round-trip, revision
bump, legacy migration, audit log), token-bucket rate parsing, the congestion
monitor, service file rendering, and `TunnelSession` bandwidth shaping and
send-buffer pause/resume over a fake channel.

The server and client tests run the full stack against
`test/support/local-relay.ts`, a local relay with the v2 behaviour of Paseo's
Cloudflare relay: admission and device ids, the one-server-per-home lock,
concurrent store writes, relay socket liveness and reconnects, shared
bandwidth budgets, and client timeouts and shutdown.

The e2e suite covers: enrollment + plain HTTP, four concurrent POST streams,
a 6.29 MB transfer with matching SHA-256, wrong-key pin rejection, wrong and
expired code rejection, single-use code reuse rejection, target-ignore
(a second "secret" listener receives zero connections), multi-channel stream
spreading, a 1 MiB/s per-tunnel cap (transfer stays intact and is paced),
revocation, and live route rotation.

## Packaging

```sh
pnpm build
voidwire service --name web --port 3000 --print      # inspect the home's unit/plist
voidwire service --name web --port 3000 --install    # register "web", write the unit, print activation commands
voidwire service --name api --port 4000 --install    # same unit; it now serves "api" too
docker build -t voidwire .                    # daemon image (no exposed ports)
```

Service files run the built `dist/cli/voidwire.js`; from a source checkout,
run `pnpm build` first (`voidwire service` refuses otherwise).

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Changes are listed in [CHANGELOG.md](CHANGELOG.md). Please report security
issues privately, as described in [SECURITY.md](SECURITY.md).

## Credits

Built on Paseo's relay crypto and mux (Apache-2.0); see `NOTICE`. voidwire is
an independent project, not affiliated with or endorsed by Paseo; the name
"Paseo" appears only to credit that work and to describe relay compatibility.

## License

Copyright 2026 Taha Khan. Apache License 2.0; see `LICENSE` and `NOTICE`.
