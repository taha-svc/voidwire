# Protocol v2 (draft)

Status: design draft. Nothing here ships yet, and voidwire 0.1 stays the
current release. The numbers come from the iroh spike in
[`spikes/iroh-tcp/RESULTS.md`](../spikes/iroh-tcp/RESULTS.md).

v2 moves voidwire from Paseo's relay protocol to [iroh](https://iroh.computer):
QUIC with hole punching, written in Rust. Peers start on a relay and switch to
a direct UDP path when their NATs allow it. The relay carries only connection
setup and the traffic of peers that cannot go direct.

## Why

- **Relay cost.** In 0.1 every byte goes through the relay, so a public
  relay's bandwidth bill grows with every user. In the spike, moving 128 MiB
  over a direct path cost the relay 6 KiB. The same transfer relayed cost
  272 MiB.
- **Speed.** Two peers on one LAN reached 854 to 933 Mbit/s direct. Forced
  through a relay in the US, they got 47 to 51 Mbit/s at 166 ms round trip.
- **No Paseo dependency.** 0.1 needs Paseo's relay image and its `relay` and
  `protocol` packages. v2 uses iroh-relay, which is open source (MIT or
  Apache-2.0) and built for this.
- **One core for the CLI and iOS.** A Rust core can back the CLI now and an
  iOS app later through UniFFI.
- **Less code.** QUIC streams replace Paseo's TCP mux, its flow-control
  windows, the `bufferedAmount` backpressure and `--channels`.

## Goals

- Same features as 0.1: pairing links with single-use codes, pinned devices,
  revocation, fixed targets, per-tunnel bandwidth caps, services, audit log.
- Direct connections whenever the NATs allow it, with automatic fallback to
  the relay and back.
- A public relay that anyone can use and that stays cheap to run.
- No default relay and no third-party infrastructure. n0's discovery and
  relays are off.
- An opt-out of direct paths for users who don't want peers to learn their IP.

## Non-goals

- A client that runs inside a web page. iroh in the browser is relay-only, and
  opening a tunneled app in a normal browser already works through `connect`.
- Public share links for people without voidwire. Those need a decrypting
  gateway, whatever the transport.
- Compatibility with 0.1 links, homes or relays (see
  [Compatibility](#compatibility-and-migration)).
- A Node library. The 0.1 TypeScript API is not carried over.

## Overview

```mermaid
flowchart LR
  App[Browser or app] -->|TCP 127.0.0.1| C[voidwire connect]
  C <-->|QUIC, direct UDP path when NATs allow| S[voidwire serve]
  C <-.->|setup and fallback| R[iroh-relay]
  S <-.->|setup and fallback| R
  S -->|TCP| T[Target app]
```

1. `voidwire serve` runs one iroh endpoint per home. It stays connected to its
   relay and accepts connections with ALPN `voidwire/2`.
2. `voidwire connect <link>` dials the server's endpoint id through the relay
   named in the link. The QUIC handshake runs over the relay, so data can
   flow after one relayed round trip.
3. While data flows, both endpoints swap address candidates inside the QUIC
   connection and punch through their NATs. When a direct path works, iroh
   moves the connection to it. No stream is interrupted.
4. When the direct path dies, the connection falls back to the relay and
   later tries direct again.

## Spike results

| Case | Result |
|---|---|
| Two port-preserving NATs (lab) | direct 5/5, 291 ms after connect |
| One or both NATs symmetric, or UDP blocked (lab) | relay 15/15 |
| Home PC behind two NATs to a VPS client, public or behind a port-preserving NAT | direct 10/10, 331 to 355 ms |
| Same, client behind a symmetric NAT | relay 5/5 |
| Relay per-connection limit set to 1.25 MB/s | 10.1 Mbit/s down, 9.9 up |
| UDP cut mid-download, idle 5 s and keepalive 2 s (internet) | relay after 5.2 s, about 6 s stall, download finished |
| Client's public IP changes mid-download (lab) | relay after 3.3 s, direct on the new address after 17.4 s |
| 100 parallel TCP connections over one QUIC connection (lab) | all completed, fair share |
| Relay memory and CPU during the field test | 16 MB, about 1% of one CPU |

The lab ran in Docker with simulated NATs. The field test used a relay on an
OVH VPS and a home PC behind two NAT routers. The real-world direct rate across
many networks is still unknown.

## Identities and keys

iroh authenticates both ends of every QUIC connection with TLS 1.3 and raw
public keys (RFC 7250). An endpoint's id is its Ed25519 public key, and the
handshake fails unless the peer holds the matching secret key. This replaces
both of 0.1's mechanisms: Noise NK for the server and the Ed25519 challenge for
the client.

- **Server key.** One per home, in `$VOIDWIRE_HOME/server.key` (32 bytes,
  mode 0600). It is created once, under the home lock. Its endpoint id goes in
  every pairing link and plays the role of 0.1's `rt-*` route id.
- **Client keys.** One per pairing, meaning one per server and tunnel. They
  live in `$VOIDWIRE_CLIENT_HOME`, mode 0600. The relay sees client endpoint
  ids, so a single key shared across servers would let a relay link one device
  across all of them. Per-pairing keys prevent that and match 0.1's per-tunnel
  pinning.
- **Device id.** `hex(SHA-256(client public key)[0..16])`, as in 0.1, so
  `devices` and `revoke` keep the same format.

## Pairing link

```text
voidwire://v2#<base64url(JSON)>
```

```json
{
  "v": 2,
  "server": "<server endpoint id, 64 lowercase hex chars>",
  "relays": ["https://relay.example.com"],
  "tunnel": "web",
  "code": "<32-byte single-use enrollment code, base64url>",
  "label": "laptop"
}
```

- `relays` lists one or more relays the server uses. An entry is an `https://`
  URL, or `{"url": "...", "quic": 7842}` when the relay's QUIC address
  discovery port is not 7842. `http://` is allowed only for loopback and
  private addresses, like `ws://` in 0.1.
- The link carries no IP addresses. Endpoints exchange those through the relay
  each time they connect.
- Everything sits after `#`, which browsers never send to a server.
- Treat the link like a password until its code is used. After that, the
  server accepts only the client key it pinned.

## Connection setup

The client opens one QUIC connection per pairing, with ALPN `voidwire/2`. The
first bidirectional stream it opens is the control stream. Control messages are
JSON, each prefixed with its length as a 32-bit big-endian integer, and at most
16 KiB.

```mermaid
sequenceDiagram
  participant C as Client
  participant R as Relay
  participant S as Server
  C->>R: QUIC Initial for server id
  R->>S: forwarded
  S-->>C: TLS 1.3, both endpoint ids proven
  Note over C,S: connection is up, still over the relay
  C->>S: hello {tunnel, code?, label?} on the control stream
  S->>S: pinned key? or valid code, consume it, pin key
  S-->>C: ready {tunnel, bandwidth, max_streams}
  Note over C,S: hole punching runs alongside, and the path may switch to direct
  C->>S: one bidirectional stream per TCP connection
```

Messages:

| Direction | Message | Meaning |
|---|---|---|
| client to server | `{"type": "hello", "v": 2, "tunnel": "web", "code": "...", "label": "laptop"}` | `code` and `label` only on first use |
| server to client | `{"type": "ready", "v": 2, "tunnel": "web", "bandwidth": 2097152, "max_streams": 1024}` | `bandwidth` is bytes per second per direction, or `null` |
| server to client | `{"type": "error", "code": "auth_failed"}` | any authentication failure, then close |
| server to client | `{"type": "moved", "server": "...", "relays": [...]}` | the server key was rotated (see [Key rotation](#key-rotation)) |

Rules:

- The server checks the hello against the connection's authenticated client
  id, `Connection::remote_id`. Nothing in the hello identifies the client.
- One generic `auth_failed` covers an unknown key, a wrong tunnel, and a used,
  expired or unknown code, as in 0.1.
- The hello must arrive within 10 s of the handshake. The server keeps at most
  64 connections that have not sent a hello and closes the oldest first, as in
  0.1.
- The client opens data streams only after `ready`. The server resets any
  stream that arrives earlier.

Connection close codes: `0` done, `1` auth failed, `2` revoked, `3` protocol
error, `4` server shutting down, `5` moved.

## Data streams

Each local TCP connection becomes one bidirectional QUIC stream, opened by the
client. The stream's first byte is its kind. `0x01` means TCP, and other values
are reserved, so later versions can add stream kinds without a new ALPN.

- The server dials the tunnel's registered target. The protocol has no way to
  name a target, so a client cannot pick one. Targets must be loopback or
  private, and cloud metadata addresses are rejected at registration, as in
  0.1.
- A TCP half-close maps to QUIC `finish` and back.
- A TCP error or reset maps to `reset_stream` and `stop_sending`. Codes: `1`
  target unreachable, `2` reset by the other side, `3` tunnel closing, `4`
  unknown stream kind.
- QUIC flow control carries backpressure end to end. When the local socket
  stops reading, the stream window stops the sender.

## Enrollment, devices and revocation

- `voidwire link` mints a 32-byte random code with a TTL (default 600 s) for
  one tunnel. The store keeps only
  `SHA-256("voidwire/enroll-code/2" || 0x00 || code)`.
- A hello with a valid code consumes it and pins the connection's client key
  for that tunnel in one transaction. A code works once, for its own tunnel,
  before it expires.
- `voidwire revoke` deletes the pin. The server watches the store (SQLite
  `PRAGMA data_version`, checked every second), closes that device's
  connections with code `2` within about 2 s, and refuses new ones.

## Key rotation

0.1's `rotate-route` minted a new route and invalidated every link. In v2 the
route is the server key, so `voidwire rotate-key` replaces it. The proposal:

1. Write the new key and keep the old one as `server.key.old` for a grace
   period (default 7 days). Device pins stay. Unused codes are cancelled,
   because their links name the old id.
2. During the grace period, `serve` runs a second endpoint with the old key.
   It accepts pinned devices only, sends `moved` with the new id and relays,
   and closes with code `5`. The client updates its pairing and reconnects.
3. After the grace period the old endpoint stops. Devices that never
   connected in that window need a new link.

## Paths and privacy

- **Direct is the default.** It is what keeps the relay cheap.
- **`serve --relay-only`** turns off the server's IP transports
  (`Builder::clear_ip_transports`). It advertises only the relay, so no client
  learns its IP. The spike confirmed it works. It applies to the whole home,
  since a home runs one endpoint.
- **`connect --relay-only`** does the same for a client that doesn't want the
  server to learn its IP.
- **No address lookup.** n0's DNS and pkarr discovery are off. Peers find each
  other only through the relay in the link.
- **No port mapping by default.** iroh can ask the router for a port mapping
  (UPnP, PCP, NAT-PMP). 0.1 never touched the router, and the field test went
  direct through two NATs without it, so v2 leaves it off. `--portmap` turns
  it on.

### Who learns what

| Party | 0.1 | v2, direct allowed | v2, `--relay-only` |
|---|---|---|---|
| Relay | route id, both IPs, timing, ciphertext sizes | server and client ids, both IPs, timing, and sizes for relayed traffic only | as 0.1, plus the client id |
| Client | nothing about the server's network | the server's public IP and local addresses | nothing |
| Server | nothing about the client's network | the client's public IP and local addresses | nothing |
| Anyone holding the server id, for example from an old link | can start a handshake | can learn the server's addresses by finishing a TLS handshake | can start a handshake |

The last row needs care. In iroh 1.7 a new connection is registered, and hole
punching starts, before any hook can reject it
(`iroh/src/endpoint/connection.rs`, `register_connection` runs before
`after_handshake`). Address candidates can therefore reach a peer that never
enrolled. Treat the server id like the 0.1 route id. If a link leaks, run
`rotate-key`, or use `--relay-only` if the server's IP must stay private.

iroh also offers every local address as a candidate, including VPN, Docker
and other bridge interfaces. The spike's server offered `172.17.0.1` and
others. `Builder::addr_filter` only filters what is published to address
lookup, so it doesn't help here (see open questions).

## Transport settings

| Setting | v2 | iroh default | Why |
|---|---|---|---|
| Path idle timeout | 5 s | 15 s | with 15 s, a dead direct path stalled transfers for about 16 s; tuned, about 4 to 6 s |
| Path keepalive | 2 s | 5 s | must be well under the idle timeout |
| Concurrent bidirectional streams | 1024 | 100 | browsers open many connections at once; the spike hit 100 |
| Unidirectional streams | 0 | 100 | unused |

Going back to direct after an outage took 21 to 45 s in the spike. That
follows iroh's internal timers, a 5 s hole-punch interval and a 60 s upgrade
interval, which are not configurable. The tunnel stays up on the relay in the
meantime.

Mobile clients may keep the defaults to save battery. That decision belongs to
the iOS work.

## Bandwidth caps

`--bandwidth` works as in 0.1: a per-tunnel, per-direction token bucket that
every device and connection of the tunnel shares. The server applies it in its
stream copy loops, and QUIC flow control pushes the backpressure to the
client. 0.1 applied a new cap only to new sessions. v2 can update the shared
bucket in place, so a changed cap applies at once.

## Relays

v2 uses iroh-relay, matching the iroh crate version.

- **Ports.** 443/tcp for the relay over HTTPS and 7842/udp for QUIC address
  discovery. iroh-relay can get its own Let's Encrypt certificate
  (`cert_mode = "LetsEncrypt"`), so `deploy/relay/` may not need Caddy. The
  metrics listener binds port 9090 on all interfaces by default. Set
  `metrics_bind_addr` to localhost, which also avoids 0.1's public
  `/metrics`.
- **Limits.** `limits.client.rx.bytes_per_second` and `max_burst_bytes` cap
  each client connection. The spike set 1.25 MB/s and measured exactly
  10 Mbit/s. A public relay pairs this with per-IP connection limits and a
  monthly traffic guard (see the public relay plan).
- **Access.** A public relay allows everyone. iroh-relay can also restrict
  access with an allowlist or denylist of endpoint ids, a shared bearer token,
  or an HTTP callback. Private relays can use those.
- **Choice.** No default, as in 0.1. `serve` takes `--relay`, then
  `$VOIDWIRE_RELAY`, then the relay saved in the home, then asks in a
  terminal. Several `--relay` flags give the server, and so the link, a
  fallback list.
- **Sizing.** A direct connection costs the relay almost nothing. A relayed
  one costs a little over twice its payload, since bytes go in and out. An
  idle relayed connection costs about 2.6 KB/s with a 1 s keepalive. Capacity
  goes to the share of users behind symmetric NATs or blocked UDP.

## What v2 removes

- Paseo's relay protocol, `rt-*` routes and `rotate-route` (replaced by
  `rotate-key`).
- Noise NK and the `voidwire_hello` / `voidwire_challenge` / `voidwire_auth`
  exchange (replaced by TLS with endpoint keys and the control stream).
- Paseo's TCP mux, its windows, `bufferedAmount` polling and `--channels`.
- `--relay paseo`. The Paseo attribution in NOTICE stays for as long as 0.1
  code ships.
- The TypeScript client library and `openTunnelWire`.

## Compatibility and migration

- A v2 CLI refuses `voidwire://v1` links and says why. 0.1 already rejects
  v2 links, because they don't start with `voidwire://v1#`.
- Server homes can be imported: `voidwire migrate` reads the 0.1
  `voidwire.sqlite` and copies tunnels, targets and caps. Pinned devices and
  codes don't carry over, because the server's identity changes. Every device
  pairs again with a new link.
- npm: the `voidwire` package becomes a small installer for the Rust binary,
  and 0.1 is deprecated with a message pointing to v2.

## Implementation plan

1. **`crates/voidwire-core`**: link parsing, the store (rusqlite with bundled
   SQLite in WAL mode, so the CLI and the server write without the 0.1
   snapshot lock), enrollment, the control protocol, serve and connect,
   bandwidth buckets.
2. **`crates/voidwire`**: the CLI, with the same commands as 0.1 except
   `rotate-route` (now `rotate-key`) and `--channels` (gone), plus `migrate`.
   The `vw` alias stays.
3. **Tests**: unit tests for links, the store and enrollment. Integration
   tests that run an in-process relay (iroh's `test-utils`). The Docker NAT
   lab from the spike as an opt-in CI job, since it needs `NET_ADMIN`.
4. **Relay**: replace `deploy/relay/` with iroh-relay, then rework the public
   relay limits around mostly-direct traffic.
5. **Distribution**: static binaries for Linux and macOS, a Homebrew tap, a
   Docker image and the npm installer.
6. **Later**: the iOS app on `voidwire-core` through UniFFI.

## Open questions

1. **Address leak before enrollment.** Confirm that a connection rejected in
   `after_handshake` has already received the server's candidates. If it has,
   ask iroh upstream for a way to delay hole punching until the application
   accepts the peer.
2. **Candidate filtering.** Find a way to keep Docker, VPN and other bridge
   addresses out of hole-punch candidates, by binding to chosen interfaces or
   through an upstream option.
3. **Real-world direct rate.** Measure across real networks (phone hotspots,
   other homes, offices) to size the public relay.
4. **IPv6.** Untested. With IPv6 on both ends no NAT is involved, which should
   raise the direct rate.
5. **Relay tokens.** Check how an iroh endpoint passes a bearer token to a
   relay that uses `shared_token` access, and whether the link should carry
   one.
6. **n0's relays.** Decide whether to allow them as an explicit test option,
   like `--relay paseo` in 0.1, or leave them out.
7. **Key rotation.** Confirm the grace-period design, or keep it simple:
   rotation invalidates every link, as `rotate-route` did.
