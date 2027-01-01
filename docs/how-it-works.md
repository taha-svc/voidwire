# How voidwire works

This page is the user-level summary of the [protocol v2 design](protocol-v2.md).
The design has the exact message formats, the reasons behind each choice and
the spike measurements.

## Endpoints and keys

voidwire 0.2 runs on [iroh](https://iroh.computer). Every iroh endpoint has an
Ed25519 key, and its public key is its id. QUIC connections use TLS 1.3 with
raw public keys, so the handshake fails unless each side holds the secret key
for the id it claims. That is how both ends authenticate; there is no
password or bearer token on the wire.

- **Server.** `voidwire serve` runs one endpoint per home, with the key in
  `server.key`. Its id, 64 hex characters, is the server id in every pairing
  link. It accepts connections with ALPN `voidwire/2`.
- **Client.** The client makes a new key for each pairing, meaning each server
  and tunnel. A relay sees client ids, so one key shared across servers would
  let a relay link a device across them.
- **Device id.** The first 16 bytes of SHA-256 of a pairing's public key, in
  hex. `devices`, `revoke` and `whoami` use it.

## Pairing links

```text
voidwire://v2#<base64url(JSON)>
```

```json
{
  "v": 2,
  "server": "<server id, 64 lowercase hex characters>",
  "relays": ["https://relay.example.com"],
  "tunnel": "web",
  "code": "<32-byte single-use code, base64url>",
  "label": "laptop"
}
```

- `relays` lists the relays the server uses. An entry can also be
  `{"url": "...", "quic": 9000}` when the relay's QUIC address discovery port
  isn't 7842. The CLI always writes plain URLs.
- The link has no IP addresses. Endpoints swap those through the relay each
  time they connect.
- Everything is after `#`, which browsers never send to a server.
- The code never goes over the wire. Both sides turn it into an enrollment key
  instead.

## Enrollment

The server has to recognize a new device by its key alone, before the device
has sent anything. So `voidwire link` mints a random 32-byte code, and both
sides derive a one-time Ed25519 enrollment key from it with HKDF-SHA256, salted
with the server id. The store keeps only the enrollment public key, its tunnel
and its expiry. That reveals nothing about the code.

```mermaid
sequenceDiagram
  participant C as Client
  participant S as Server
  Note over S: link: store the enrollment public key, tunnel, expiry
  C->>S: connect with the enrollment key
  S->>S: admission: a live enrollment key, so accept
  C->>S: enroll {tunnel, new pairing key, signature, label}
  S->>S: one transaction: retire the enrollment key, pin the pairing key
  S-->>C: enrolled, then close
  C->>S: connect with the pairing key, hello
  S-->>C: ready
```

The `enroll` message carries a fresh pairing key and its signature over the
server id, the tunnel and the enrollment public key, so nobody can pin a key
they don't hold. The enrollment key works once, for its own tunnel, before it
expires. It never becomes the device key: anyone who finds the link later can
derive it.

## Admission

Admission happens in iroh's `after_handshake` hook, by the client's key alone.
The hook lets in a pinned device key or a live enrollment key, and closes every
other connection with code 1. It decides from a copy of the allowed keys in
memory and never waits on disk or network. The server reloads that copy when
the store changes, which it checks twice a second, and right after its own
writes.

The speed matters. A server that rejects late may already have sent a stranger
its addresses. See [Who learns what](security-model.md#who-learns-what).

## Control stream

The client's first bidirectional stream is the control stream. Each message is
JSON with a 32-bit big-endian length in front, at most 16 KiB.

```mermaid
sequenceDiagram
  participant C as Client
  participant R as Relay
  participant S as Server
  C->>R: QUIC handshake for the server id
  R->>S: forwarded
  S-->>C: TLS 1.3, both ids proven
  S->>S: admission in after_handshake
  C->>S: hello {tunnel}
  S-->>C: ready {tunnel, bandwidth, max_streams}
  Note over C,S: hole punching runs alongside, and the path may switch to direct
  C->>S: one stream per local TCP connection
```

- A pinned device sends `hello` with its tunnel, and the server answers `ready`
  with the tunnel's cap (bytes per second per direction, or `null`) and the
  stream limit, 1024.
- An enrollment key sends `enroll`, and the server answers `enrolled`.
- Any authentication failure gets one generic `{"type": "error", "code":
  "auth_failed"}` and a close: an unknown key, a wrong tunnel, a used or expired
  link.
- `hello` or `enroll` must arrive within 10 s of the handshake. The server keeps
  at most 64 connections that haven't sent one, and closes the oldest first.
- The client opens data streams only after `ready`. The server resets any that
  come sooner.

Connection close codes: `0` done, `1` auth failed, `2` revoked, `3` protocol
error, `4` server shutting down, `5` moved (used by `voidwire rotate-key`).

## Data streams

Each local TCP connection becomes one bidirectional QUIC stream, opened by the
client. The stream's first byte is its kind; `0x01` is TCP, and other values
are reserved.

- The server dials the tunnel's registered target. Nothing in the protocol
  names a target, so a client can't pick one.
- A TCP half-close maps to QUIC `finish`, and back.
- A TCP error or reset maps to a stream reset. Codes: `1` target unreachable,
  `2` reset by the other side, `3` tunnel closing, `4` unknown stream kind.
- QUIC flow control carries backpressure end to end. When a socket stops
  reading, the stream's window stops the sender.

If the connection to the server closes, its streams close with it. The
client's listener stays bound, and the next local connection reconnects.

## Direct paths and fallback

A connection starts on the relay named in the link, so data can flow after one
relayed round trip. While it runs, both endpoints swap address candidates
inside the QUIC connection and try to punch through their NATs. When a direct
UDP path works, iroh moves the connection to it without interrupting any
stream. The relay's QUIC address discovery (UDP 7842) tells each endpoint its
public address, which helps.

When the direct path dies, the connection falls back to the relay after about
5 s and tries direct again later. Going back to direct took 21 to 45 s in the
spike; that follows iroh timers that can't be set. The tunnel stays up on the
relay in the meantime.

In the spike, peers behind port-preserving NATs went direct in every trial.
With a symmetric NAT on either side, or UDP blocked, traffic stayed on the
relay. How often real networks go direct is still unknown.

voidwire turns off n0's address lookup (DNS and pkarr) and n0's relays, so
peers find each other only through the relays in the link. Router port mapping
(UPnP, PCP, NAT-PMP) is off unless `serve --portmap` turns it on.
`--relay-only` turns off direct paths for one side; see the
[security model](security-model.md#relay-only-and---bind).

## Transport settings

| Setting | voidwire | iroh default | Why |
| --- | --- | --- | --- |
| Path idle timeout | 5 s | 15 s | A dead direct path stalls transfers for about this long |
| Path keepalive | 2 s | 5 s | Must be well under the idle timeout |
| Concurrent bidirectional streams | 1024 | 100 | Browsers open many connections at once |
| Unidirectional streams | 0 | 100 | Unused |

## Bind modes

By default iroh binds `0.0.0.0` and `[::]` and offers every address of every
interface as a candidate: Docker bridges, VPN tunnels, VM networks. iroh takes
at most 32 candidates per endpoint, in address order, so on a busy host the
real addresses can be dropped. In the spike, a server with 40 extra addresses
that sorted first didn't go direct.

`--bind primary` binds IPv4 only on the interface with the default route, and
IPv6 on `[::]`, where link-local and unique local addresses are already left
out. The cost: a socket bound to an address that goes away can't come back, so
the connection stays on the relay.

- **`serve` defaults to `primary`.** Servers rarely change address, and the
  server's candidates go to every enrolled device. The server checks the
  default route every 2 s and rebuilds its endpoint, with the same id, when the
  interface or its IPv4 address changes. Live tunnels drop and clients
  reconnect.
- **`connect` defaults to `all`.** Clients move between networks, where `all`
  gets back to direct in about a second. The client's candidates go only to the
  server it paired with. `connect --bind primary` keeps them to the one
  interface too, and stays on the relay after an address change until it
  reconnects.

## Bandwidth caps

`--bandwidth` sets a token bucket per tunnel and per direction. Every device
and connection of the tunnel shares it. The server applies it as it copies
stream data, and QUIC flow control pushes the backpressure to the client.

The server reads the cap from the store each time a device sends `hello`. When
`serve --port ... --bandwidth` changes it, the new rate applies from the
tunnel's next connection, and from then on to the tunnel's open connections
too, since they share the bucket.

## Revocation

`voidwire revoke` deletes the pin from the store. Within about 2 s, a running
server closes that device's connections with code 2. From then on the hook
rejects its key.

## Key rotation

`voidwire rotate-key` replaces `server.key` and cancels unused pairing links.
A running `serve` picks up the change within a couple of seconds without a
restart. During the grace period (default `7d`), the old key stays in
`server.key.old` and serves a relay-only endpoint that accepts pinned devices
only, sends `moved` with the new server id and relays, and closes with code
`5` so clients migrate automatically. Pass `--grace 0 --revoke-devices` if
`server.key` itself was compromised, or `--end-grace` to stop the grace
endpoint early. See [Server key rotation](key-rotation.md).

## What's stored where

The server home (`--home`, `$VOIDWIRE_HOME` or `~/.voidwire`) is created with
mode 0700.

| File | Contents |
| --- | --- |
| `server.key` | The server's 32-byte secret key, mode 0600. Created once: written to a temporary file and hard-linked into place, so two processes racing end with one key |
| `server.key.old` | The previous 32-byte secret key, mode 0600. Kept only during an active grace period after `rotate-key` |
| `key.lock` | Advisory lock serializing `rotate-key` and expired-key cleanup against `link`, mode 0600 |
| `server.lock` | Held by the running `serve`, so one runs per home. The OS releases it if the process dies |
| `store.sqlite` | Tunnels and targets, caps, pinned device keys with labels, enrollment public keys with expiry, and the audit log. SQLite in WAL mode, so the CLI and a running server can write at once |
| `relays` | The relays `serve` saved, one URL per line |
| `serve-options` | The last `serve`'s `--bind`, `--relay-only` and `--portmap`, for `status` |
| `logs/` | Service logs, with a launchd LaunchAgent only |

A home that 0.1 used also holds `voidwire.sqlite` and `daemon-keypair.json`.
voidwire 0.2 reads `voidwire.sqlite` only in `voidwire migrate`, and never
changes either file.

The client home (`--client-home`, `$VOIDWIRE_CLIENT_HOME` or
`~/.voidwire-client`) is also mode 0700.

| File | Contents |
| --- | --- |
| `pairings.json` | One entry per pairing: server id, relays, tunnel, label, the pairing's secret key and when it enrolled. Mode 0600 |
| `pairings.lock` | Held while a pairing is saved, so two `connect` processes don't lose each other's pairing |
