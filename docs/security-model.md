# Security model

voidwire 0.2 has not had an independent security review. To report a
vulnerability, see [SECURITY.md](../SECURITY.md). The full reasoning is in the
[protocol v2 design](protocol-v2.md#paths-and-privacy).

## What protects a tunnel

- **Both ends prove their keys.** Connections use TLS 1.3 with raw public keys.
  The client dials the server id from the link, and the handshake fails unless
  the other end holds that key. The server lets in only device keys it pinned
  and live enrollment keys.
- **The relay can't read or change traffic.** QUIC encrypts everything between
  the two endpoints, on the relay and on a direct path alike.
- **Fixed targets.** The server dials only the loopback or private target
  registered for a tunnel. The protocol has no way for a client to name one.
- **Single-use links.** A link's code expires (600 s by default, 1 day at most)
  and works once, for one tunnel. It never goes over the wire, and the store
  keeps only a public key derived from it.
- **One answer for every failure.** An unknown key, a wrong tunnel and a used
  or expired link all get the same `auth_failed`.
- **Limits on one device.** The server keeps at most 4 open connections per
  device key and closes the oldest past that. A tunnel has at most 256 target
  connections open at once, shared by all its devices, and the server resets
  streams past that, so one device can fill its tunnel but not the server.

## Who learns what

| Party | 0.1 | 0.2, direct allowed | 0.2, `--relay-only` |
| --- | --- | --- | --- |
| Relay | route id, both IPs, timing, ciphertext sizes | server and client ids, both IPs, timing, and sizes for relayed traffic only | as 0.1, plus the client id |
| Client | nothing about the server's network | the server's public IP and LAN address (see [`--bind`](#relay-only-and---bind)) | nothing |
| Server | nothing about the client's network | the client's public IP and local addresses | nothing |
| Holder of a live link (unused code) | can enroll | can enroll, and learns the server's addresses while it does | can enroll |
| Anyone else holding the server id, for example from an old link | can start a handshake | nothing in 10 of 10 lab trials, but iroh doesn't guarantee it (below) | can start a handshake |

In the last column, the side whose network is in question used
`--relay-only`: `serve --relay-only` hides the server's addresses, and
`connect --relay-only` hides the client's.

## Admission and the address leak

In iroh 1.7, a new connection is registered, and the server's address
candidates are queued for the peer, before any hook can reject it. iroh's docs
for the hook say a rejected peer "may already have received this endpoint's
direct addresses".

A spike test measured how much leaks. A stranger who knew only the server id
and the relay connected once per trial, in a lab with a 100 ms relay round
trip:

| Server rejects | Trials | Stranger learned the server's address | Hole-punch packets from the server's NAT |
| --- | --- | --- | --- |
| before the handshake (`Incoming::refuse`) | 2 | no | 0 |
| in `after_handshake`, at once | 10 | no | 0 |
| in `after_handshake`, after 50 ms | 2 | yes | 2 |
| after reading a hello, 200 ms | 2 | yes | 17 |
| never (accepts) | 2 | yes | 31 |
| never, server `--relay-only` | 2 | no | 0 |

What matters is how quickly the server rejects. So voidwire decides admission
in the `after_handshake` hook, from keys held in memory, without waiting on
disk or network. That is also why a new device enrolls with a key the hook can
recognize, instead of sending its code after the handshake.

The fast rejection still wins a race that iroh doesn't promise. Treat the
server id as private: a stranger who has it can try. If an id leaks, run
`voidwire rotate-key` to replace it (with a relay-only grace endpoint so
pinned devices migrate; see [key-rotation.md](key-rotation.md)). If
`server.key` itself was compromised, run `voidwire rotate-key --grace 0
--revoke-devices`. `serve --relay-only` is the only setting that guarantees
the server's IP stays private.

## What the relay sees

- The ids of the server and of each client key: a pairing key, or an
  enrollment key while a device pairs. Each pairing has its own key, so the
  relay can't use the id to link one device across servers.
- Both ends' IP addresses, and when they connect.
- The timing and size of relayed packets. Traffic on a direct path doesn't
  cross the relay.

It can't read or change tunnel data. It can drop or delay traffic, or refuse
service. Use `https://` for a relay you reach over networks you don't control.
voidwire accepts `http://` only for loopback and private hosts.

## Relay-only and `--bind`

- **`serve --relay-only`** turns off the server's direct paths. It applies to
  the whole home, since a home runs one endpoint. No device learns the
  server's IP.
- **`connect --relay-only`** does the same for one client, so the server never
  learns its IP.
- Relay-only traffic goes through the relay and its rate limits. See
  [Relays](relays.md#limits).
- **`--bind primary`**, the `serve` default, offers devices the LAN IPv4
  address of the default-route interface, the public address the NAT gives it,
  and IPv6 addresses. **`--bind all`** offers every interface: Docker bridges,
  VPN tunnels, VM networks. On a server, those go to every enrolled device.
- **Port mapping** is off. `serve --portmap` asks the router to open a port.
- **`voidwire service`** writes a unit that runs plain `serve`, so it uses
  `--bind primary` with direct paths allowed.

## The local listener is a trust boundary

While `connect` runs, anything on the client machine that can reach its
listener can use the tunnel. The default is `127.0.0.1`. A `--host` that other
machines can reach opens the tunnel to them too.

## The tunnel is raw TCP

voidwire encrypts between `connect` and `serve`. The hop from the app to
`connect` and the hop from `serve` to the target are plain TCP on those
machines. Keep the target's own authentication and TLS.

## Keys on disk

- `server.key` (mode 0600): anyone who reads it can act as the server.
- `server.key.old` (mode 0600): previous server key, kept only during an
  active grace period after `rotate-key`.
- `key.lock` (mode 0600): advisory lock serializing `rotate-key` and grace
  cleanup against `link`.
- `pairings.json` (mode 0600): anyone who reads it can connect as those
  devices until they are revoked.
- `store.sqlite` (including `key_rotation`) holds public keys only, no secrets.
- A link is a secret until it is used or expires.

## Known limits

- If `server.key` itself is compromised, rotate with `--grace 0
  --revoke-devices`; an attacker holding the old key could spoof `moved`
  during a grace period.
- Live TCP connections drop when the QUIC connection closes: a server restart,
  a `--bind primary` endpoint rebuild, or a revoke. Moving between the relay
  and a direct path doesn't drop them.
- Bandwidth caps apply per tunnel, on the server. They don't protect a relay.
- The address-leak protection depends on iroh timing, as described above.
