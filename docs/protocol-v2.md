# Protocol v2

Status: implemented; key rotation is in [key-rotation.md](key-rotation.md). The
numbers come from the iroh spike in
[`spikes/iroh-tcp/RESULTS.md`](../spikes/iroh-tcp/RESULTS.md) and from the
NAT lab in [`lab/`](../lab/lab.sh). For how to use it, see
[How voidwire works](how-it-works.md) and the [CLI reference](cli.md).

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
  mode 0600). It is created once: written to a temporary file and hard-linked
  into place, so two processes racing end with one key. (`server.lock` can't
  guard it, because `serve` holds that lock while `link` needs the key.) Its endpoint id goes in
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
  "code": "<32-byte single-use enrollment secret, base64url>",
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
- The code never goes over the wire. The client derives a one-time
  enrollment key from it (see [Enrollment](#enrollment-devices-and-revocation)).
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
  S->>S: after_handshake: client id pinned or a live enrollment key? if not, reject
  Note over C,S: connection is up, still over the relay
  C->>S: hello {tunnel} on the control stream
  S-->>C: ready {tunnel, bandwidth, max_streams}
  Note over C,S: hole punching runs alongside, and the path may switch to direct
  C->>S: one bidirectional stream per TCP connection
```

Messages:

| Direction | Message | Meaning |
|---|---|---|
| client to server | `{"type": "hello", "v": 2, "tunnel": "web"}` | from a pinned key |
| server to client | `{"type": "ready", "v": 2, "tunnel": "web", "bandwidth": 2097152, "max_streams": 1024}` | `bandwidth` is bytes per second per direction, or `null` |
| client to server | `{"type": "enroll", "v": 2, "tunnel": "web", "key": "...", "sig": "...", "label": "laptop"}` | from an enrollment key: the pairing key to pin |
| server to client | `{"type": "enrolled"}` | the pairing key is pinned; reconnect with it |
| server to client | `{"type": "error", "code": "auth_failed"}` | any authentication failure, then close |
| server to client | `{"type": "moved", "server": "...", "relays": [...]}` | the server key was rotated (see [Key rotation](#key-rotation)) |

Rules:

- Admission happens in iroh's `after_handshake` hook, by the authenticated
  client id alone. The hook accepts a pinned device key or a live enrollment
  key and rejects everything else with code `1`. It decides from an in-memory
  set, refreshed when the store changes, and never waits on I/O. A slow check
  leaks the server's addresses (see [Who learns what](#who-learns-what)).
- The control stream then checks that the key matches the tunnel it names.
  Nothing in a message identifies the client; the connection's
  `Connection::remote_id` does.
- One generic `auth_failed` covers an unknown key, a wrong tunnel, and a used
  or expired enrollment key, as in 0.1.
- The `hello` or `enroll` must arrive within 10 s of the handshake. The
  server keeps at most 64 connections that have not sent one and closes the
  oldest first, as in 0.1.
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

The server has to recognize a new device by its key alone, in
`after_handshake`, before the device has said anything. So the code in the link
is never sent. Both sides turn it into a one-time enrollment key instead:

```text
enrollment secret = HKDF-SHA256(ikm = code,
                                salt = the server id's 32 raw public-key bytes,
                                info = "voidwire/enroll-key/2"), 32 bytes
enrollment key    = the Ed25519 key with that secret
```

```mermaid
sequenceDiagram
  participant C as Client
  participant S as Server
  Note over S: link: store the enrollment public key, tunnel, expiry
  C->>S: connect with the enrollment key
  S->>S: after_handshake: a live enrollment key, so accept
  C->>S: enroll {tunnel, key, sig, label}
  S->>S: one transaction: retire the enrollment key, pin the pairing key
  S-->>C: enrolled, then close
  C->>S: connect with the pairing key, hello, ready
```

- `voidwire link` mints a 32-byte random code with a TTL (default 600 s) for
  one tunnel. The store keeps only the enrollment public key, which reveals
  nothing about the code, as 0.1's hash did.
- The client connects with the enrollment key and sends `enroll` with a fresh
  pairing key. `sig` is the pairing key's Ed25519 signature over
  `"voidwire/enroll/2" || 0x00 || server id || 0x00 || tunnel || 0x00 ||
  enrollment public key`, so nobody can pin a key they don't hold.
- The server checks that the enrollment key is live and belongs to that
  tunnel. In one transaction it retires the key and pins the pairing key with
  its label. The client then reconnects with the pairing key. An enrollment
  key works once, for its own tunnel, before it expires.
- The enrollment key never becomes the device key. Anyone who later finds the
  link could derive it, so it dies on first use.
- `voidwire revoke` deletes the pin. The server watches the store (SQLite
  `PRAGMA data_version`, checked every second), closes that device's
  connections with code `2` within about 2 s, and refuses new ones.

## Key rotation

Implemented by `voidwire rotate-key` (see [key-rotation.md](key-rotation.md)).
It replaces `server.key` (serialized with `link` via `key.lock`), cancels
unused pairing links, and records the rotation in schema v2's `key_rotation`
table and `audit` log.

- By default (`--grace 7d`), the old key stays in `server.key.old` while
  `serve` runs a second, relay-only grace endpoint guarded by
  `DevicesOnlyAdmission`. Pinned devices sending `hello` for their tunnel get
  `moved` with the new server id and relays, followed by close code `5`.
- A running `serve` picks up rotations via `data_version`, brings the new
  primary online first, closes old connections with `CLOSE_MOVED`, and swaps in
  the grace endpoint. Clients follow `moved`, persist `pairings.json` (and
  sibling tunnels on the same old server) only after `ready`, and idle
  `connect` sessions reconnect proactively on `CLOSE_MOVED`.
- `--grace 0`/`off`/`none` cuts over immediately without a grace endpoint;
  `--revoke-devices` (requiring immediate cutover) unpins every device across
  all tunnels; `--end-grace` stops an active grace period early.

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
| Client | nothing about the server's network | the server's public IP and LAN address (see below) | nothing |
| Server | nothing about the client's network | the client's public IP and local addresses | nothing |
| Holder of a live link (unused code) | can enroll | can enroll, and learns the server's addresses while it does | can enroll |
| Anyone else holding the server id, for example from an old link | can start a handshake | nothing in 10 of 10 lab trials, but iroh doesn't guarantee it (below) | can start a handshake |

The last row needs care. In iroh 1.7 a new connection is registered, and the
server's address candidates are queued for the peer, before any hook can
reject it (`iroh/src/endpoint/connection.rs`: `register_connection` runs
before `after_handshake`). iroh's own docs for the hook say a rejected peer
"may already have received this endpoint's direct addresses".

A spike test measured how much leaks, in the Docker lab with a 100 ms relay
round trip. A stranger who knew only the server id and the relay connected
once per trial:

| Server rejects | Trials | Stranger learned the server's address | Hole-punch packets from the server's NAT |
|---|---|---|---|
| before the handshake (`Incoming::refuse`) | 2 | no | 0 |
| in `after_handshake`, at once | 10 | no | 0 |
| in `after_handshake`, after 50 ms | 2 | yes | 2 |
| after reading a hello, 200 ms | 2 | yes | 17 |
| never (accepts) | 2 | yes | 31 |
| never, server `--relay-only` | 2 | no | 0 |

So what matters is how quickly the server rejects, not where. A rejection in
the hook that doesn't wait leaked nothing. Waiting 50 ms was enough for the
server to send probes from its public address and for the stranger to learn
it. This is why admission is decided in the hook from memory, and why
enrollment uses a key the hook can recognize instead of a code sent later.

The fast rejection still wins a race that iroh doesn't promise. Until iroh can
hold hole punching until the application accepts a peer (open question 1),
treat the server id like the 0.1 route id: if a link leaks, run `rotate-key`.
`--relay-only` is the only setting that guarantees the server's IP stays
private.

### Which local addresses become candidates

With its default sockets on `0.0.0.0` and `[::]`, iroh offers every address of
every interface that is up as a hole-punch candidate: Docker bridges, VPN
tunnels, VM networks. `Builder::addr_filter` doesn't help, because it only
filters what is published to address lookup. In the spike, a home server with
many Docker Compose projects offered 28 IPv4 candidates. 26 were Docker bridges,
one of them `192.168.0.1`, the same address as the ISP router upstream.

Too many candidates also break direct connections. iroh accepts at most 32 per
endpoint and adds them in address order, so on a host with more, the
candidates past the cap are dropped whatever their value. In the lab, a server
with 40 extra addresses that sorted before its real ones did not go direct
within 15 s.

The fix is a supported iroh option: bind IPv4 only to the interface that holds
the default route (`Builder::clear_ip_transports`, then
`bind_addr_with_opts` with that address, its prefix length and
`BindOpts::set_is_default_route`). IPv6 stays on `[::]`; netwatch already drops
link-local and unique local addresses there, which is where Docker and most
VPNs put theirs.

| Test | Every interface (`all`) | Default-route interface only (`primary`) |
|---|---|---|
| Home server with 26 Docker bridges: IPv4 candidates | 28 | 2 (LAN address and public address) |
| Same LAN, 5 trials | direct 5/5, 339 to 368 ms, 930 Mbit/s | direct 5/5, 352 to 386 ms, 898 Mbit/s |
| Across the internet to a VPS, through two home NATs | direct | direct 3/3, 354 to 376 ms |
| Lab server with 40 extra addresses sorted first | relay only | direct, 291 ms |
| Lab client's LAN address renumbered mid-download | direct again 0.9 s later | relay only for the next 60 s, until the endpoint is rebuilt |

The last row is the cost. iroh rebinds a socket on a network change, but a
socket bound to an address that no longer exists cannot come back. The
connection survives on the relay and does not return to direct.

v2 therefore picks by role, with `--bind all|primary` to override:

- **`serve` defaults to `primary`.** Servers rarely change address, and the
  server's candidates go to every enrolled device. When the default-route
  interface or its IPv4 address changes, the server rebuilds its endpoint.
  Live tunnels drop and clients reconnect.
- **`connect` defaults to `all`.** Clients roam between networks, where
  `all` returns to direct in about a second. The client's candidates go only to
  the server it paired with. `connect --bind primary` keeps them private too.

Upstream, a filter on local candidates would let both roles keep `[::]` and
`0.0.0.0` and still choose what to offer, and the 32-candidate cap should
prefer public and LAN addresses over the rest (open question 2).

## Transport settings

| Setting | v2 | iroh default | Why |
|---|---|---|---|
| Path idle timeout | 5 s | 15 s | with 15 s, a dead direct path stalled transfers for about 16 s; tuned, about 4 to 6 s |
| Path keepalive | 2 s | 5 s | must be well under the idle timeout |
| Connection idle timeout | 15 s | 30 s | after a hard kill the relay path is the last open path, so only this closes the connection; at 30 s a client couldn't reconnect for half a minute (found by the e2e test). 15 s still rides out a relay reconnect |
| Concurrent bidirectional streams | 1024 | 100 | browsers open many connections at once; the spike hit 100 |
| Unidirectional streams | 0 | 100 | unused |
| Connection receive window | 16 MiB | unlimited | caps what one peer can make the other buffer; at 1.25 MB per stream, 1024 streams could hold over 1 GB |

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
  (`cert_mode = "LetsEncrypt"`), so `deploy/iroh-relay/` needs no Caddy. The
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

Done in 0.2.0, apart from item 6 and key rotation.

1. **`crates/voidwire-core`**: link parsing, the store (rusqlite with bundled
   SQLite in WAL mode, so the CLI and the server write without the 0.1
   snapshot lock), enrollment, the control protocol, serve and connect,
   bandwidth buckets.
2. **`crates/voidwire`**: the CLI, with the same commands as 0.1 except
   `rotate-route` and `--channels` (gone), plus `migrate`, `probe` and
   `service` flags for the network options. The `vw` alias stays.
3. **Tests**: unit tests for links, the store and enrollment. Integration
   tests that run an in-process relay (iroh's `test-utils`), and a
   process-level end-to-end test. The Docker NAT lab (`lab/`) as an opt-in
   workflow, since it needs `NET_ADMIN`.
4. **Relay**: `deploy/iroh-relay/` replaces 0.1's `deploy/relay/`; then rework the public
   relay limits around mostly-direct traffic.
5. **Distribution**: static binaries for Linux and macOS, a Homebrew tap, a
   Docker image and the npm installer.
6. **Later**: the iOS app on `voidwire-core` through UniFFI.

## Open questions

1. **Hold hole punching until accepted.** Tested: a rejection in
   `after_handshake` without waiting leaked nothing in 10 of 10 trials, and a
   50 ms delay leaked the address. iroh tracks the guarantee in
   [n0-computer/iroh#3535](https://github.com/n0-computer/iroh/issues/3535):
   running the hooks before `register_connection`, or a per-connection
   relay-only accept.
2. **Candidate filtering upstream.** Tested: binding to the default-route
   interface keeps Docker and VPN addresses out and fixes the 32-candidate
   cap, but loses direct after the bound address changes (0.2.0 rebuilds the
   server endpoint then). A filter on local candidates is
   [n0-computer/iroh#4399](https://github.com/n0-computer/iroh/issues/4399),
   with PR #4397. The cap dropping public addresses past 32 candidates has no
   upstream issue yet.
3. **Real-world direct rate.** Measure across real networks (phone hotspots,
   other homes, offices) to size the public relay.
4. **IPv6.** Untested. With IPv6 on both ends no NAT is involved, which should
   raise the direct rate.
5. **Relay tokens.** Check how an iroh endpoint passes a bearer token to a
   relay that uses `shared_token` access, and whether the link should carry
   one.
6. **n0's relays.** Decide whether to allow them as an explicit test option,
   like `--relay paseo` in 0.1, or leave them out.
7. **Key rotation.** Resolved — implemented with the relay-only grace-period
   design in [`key-rotation.md`](key-rotation.md).
