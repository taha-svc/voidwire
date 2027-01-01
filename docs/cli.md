# CLI reference

Every command is `voidwire <command>`, or `vw <command>`. `voidwire --help`
and `voidwire <command> --help` list the same flags as this page.

Server commands run on the machine with the app and use the server home.
Client commands run where you want to reach the app and use the client home.
One machine can be both.

| Side | Commands |
| --- | --- |
| Server | [`serve`](#serve), [`link`](#link), [`devices`](#devices), [`revoke`](#revoke), [`rotate-key`](#rotate-key), [`status`](#status), [`audit`](#audit), [`service`](#service), [`migrate`](#migrate) |
| Client | [`connect`](#connect), [`probe`](#probe), [`whoami`](#whoami) |

## Global options

All commands take these, and each reads only the home it needs.

| Option | Meaning |
| --- | --- |
| `--home DIR` | Server home. Default `$VOIDWIRE_HOME`, else `~/.voidwire` |
| `--client-home DIR` | Client home. Default `$VOIDWIRE_CLIENT_HOME`, else `~/.voidwire-client` |
| `-h`, `--help` | Print help; `--help` gives the long form |
| `-V`, `--version` | Print the version |

## Server commands

### serve

```text
voidwire serve [--port N] [--name T] [--host H] [--bandwidth RATE]
               [--relay URL]... [--relay-only] [--bind all|primary] [--portmap]
               [--link [--ttl S] [--label TEXT]]
```

With `--port`, `serve` registers a tunnel, or updates the tunnel of that name.
Then it serves every tunnel in the home until ctrl-c or SIGTERM. It prints each
tunnel, the server id, the relays and the home, then `online` once it reaches
a relay.

One `serve` runs per home, holding `server.lock`. If one is already running,
`serve --port` writes the tunnel to the store and exits, and the running server
uses it from the next connection on. `--link` then prints a link with the
relays saved in the home. `--relay`, `--relay-only`, `--bind` and `--portmap`
only apply when this `serve` starts the server.

| Flag | Meaning |
| --- | --- |
| `-p`, `--port N` | Port of the app. Registers the tunnel, or updates its target if it exists |
| `-n`, `--name T` | Tunnel name, default `web`: up to 63 lowercase letters, digits, `_` and `-`, starting with a letter or digit. Without `--port`, it picks the tunnel `--link` is for |
| `--host H` | Host of the app, default `127.0.0.1`. See [Targets](#targets). Needs `--port` |
| `-b`, `--bandwidth RATE` | Cap per direction for the whole tunnel. See [Rates](#rates). Needs `--port`. Without it, an existing tunnel keeps its cap |
| `--relay URL` | Relay to serve on. Repeat it for a fallback list. See [Choosing the relay](#choosing-the-relay) |
| `--relay-only` | No direct paths: the server reaches devices only through the relay, so no device learns its IP |
| `--bind all\|primary` | Local addresses offered to devices for direct paths. Default `primary`: IPv4 only on the interface with the default route, and IPv6. `all` offers every interface, Docker bridges and VPNs included |
| `--portmap` | Ask the router for a port mapping (UPnP, PCP, NAT-PMP). Off by default |
| `--link` | Also print a pairing link, for `--name` or the only tunnel |
| `--ttl S` | Seconds the link stays usable, 30 to 86400, default 600. Needs `--link` |
| `--label TEXT` | Label for the device that uses the link. Needs `--link` |

With `--bind primary`, the server checks the default route every 2 s. When the
interface or its IPv4 address changes, it rebuilds its endpoint with the same
id. Live tunnels drop and clients reconnect.

#### Targets

The server dials only the host and port registered for a tunnel. `--host` must
be `localhost` or an IP address that is loopback or private: `127.0.0.0/8`,
`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `::1` or
`fc00::/7`. Link-local addresses and the cloud metadata addresses
`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `fd20:ce::254` and
`fd00:c1::a9fe:a9fe` are refused. Host names other than `localhost` are
refused. The server dials `localhost` as `127.0.0.1`, then `::1`, without
looking it up.

#### Rates

`--bandwidth` takes `512k` (KiB/s), `2m` (MiB/s), `1g` (GiB/s), `8mbit` or
`256kbit` (bits per second), or a plain number of bytes per second. Units are
binary, so `8mbit` is 1 MiB/s. `0`, `off`, `none` and `unlimited` clear the cap.

### link

```text
voidwire link --name T [--ttl S] [--label TEXT]
```

Mints a single-use pairing link for tunnel `T`, with the relays saved in the
home. This works while `serve` runs; the running server picks the link up
within about half a second. The home needs a tunnel and a saved relay, which
the first `serve` provides.

| Flag | Meaning |
| --- | --- |
| `-n`, `--name T` | Tunnel the link enrolls a device for |
| `--ttl S` | Seconds the link stays usable, 30 to 86400, default 600 |
| `--label TEXT` | Label for the device that uses the link |

The store keeps only the link's enrollment public key, so a link can't be shown
again later. Treat it like a password until a device has used it.

### devices

```text
voidwire devices --name T
```

Lists the devices pinned to tunnel `T`, each with its device id, when it
enrolled and its label. Then it lists the links that are still usable, with
their expiry and label.

| Flag | Meaning |
| --- | --- |
| `-n`, `--name T` | Tunnel name |

### revoke

```text
voidwire revoke --name T --device ID
```

Unpins a device. A running server closes that device's connections within
about 2 s and refuses it from then on.

| Flag | Meaning |
| --- | --- |
| `-n`, `--name T` | Tunnel name |
| `--device ID` | Device id, as `devices` and the client's `whoami` list it |

The revoked client keeps its saved pairing until it pairs again: given a new
link, `connect` finds the saved pairing refused, enrolls with the link and
replaces the pairing in the same client home.

### rotate-key

```text
voidwire rotate-key [--grace DURATION] [--end-grace] [--revoke-devices]
```

Replaces the server's Ed25519 key in `server.key` and cancels all unused
pairing links. Works whether `serve` is running or stopped; a running `serve`
picks up the new key within a couple of seconds without a restart.

By default, the old key stays in `server.key.old` for a grace period (`7d`).
During grace, `serve` keeps a relay-only endpoint on the old key that accepts
only pinned devices, sends them `moved` with the new server id and relays, and
closes with code `5` so clients migrate automatically. Unused links are
cancelled immediately, and strangers, revoked devices and wrong tunnels are
refused without learning the new id. See [Server key rotation](key-rotation.md).

| Flag | Meaning |
| --- | --- |
| `--grace DURATION` | Keep the old key serving `moved` redirects for this long, default `7d`. Takes `<N>s`, `<N>m`, `<N>h`, `<N>d`, plain seconds, or `0`/`off`/`none` for immediate cutover. Non-zero range: `1s` to `90d`. Conflicts with `--end-grace` |
| `--end-grace` | End an active grace period early and remove `server.key.old` without minting a new key |
| `--revoke-devices` | Unpin every device across every tunnel. Requires `--grace 0`, `off` or `none`. Conflicts with `--end-grace` |

```sh
voidwire rotate-key                                # 7d grace period
voidwire rotate-key --grace 24h                    # shorter grace window
voidwire rotate-key --end-grace                    # stop grace early
voidwire rotate-key --grace 0 --revoke-devices     # compromised server.key
```

### status

```text
voidwire status
```

Shows the home, the server id (and `grace key` with its expiry while a grace
period is active), the saved relays, whether a `serve` is running, the network
options of the last `serve` (`--bind`, `--relay-only`, `--portmap`), and each
tunnel with its target, cap and number of devices.

### audit

```text
voidwire audit [--limit N]
```

Shows the newest entries of the audit log in the store, newest first. Events
are `tunnel_added`, `tunnel_updated`, `enrollment_added` (a link was minted),
`device_enrolled`, `device_revoked`, `key_rotated` and `grace_ended`.

| Flag | Meaning |
| --- | --- |
| `--limit N` | Most entries to show, 1 to 1000, default 20 |

### service

```text
voidwire service [--port N [--name T] [--host H] [--bandwidth RATE]]
                 [--relay URL]... [--relay-only] [--bind all|primary] [--portmap]
                 [--systemd | --launchd] [--install]
```

Prints the systemd user unit (Linux) or launchd LaunchAgent (macOS) that keeps
`voidwire serve` running for the home. Without `--install` it changes nothing.

With `--install` it saves the relays, registers the `--port` tunnel, writes the
file and prints the commands that start it. It never runs them. The relays come
from `--relay`, then `$VOIDWIRE_RELAY`, then the ones already saved; there is no
prompt, so it fails if none is set.

| Flag | Meaning |
| --- | --- |
| `-p`, `--port N` | Port of the app. `--install` registers or updates the tunnel |
| `-n`, `--name T` | Tunnel name, default `web`. Needs `--port` |
| `--host H` | Host of the app, default `127.0.0.1`. Needs `--port` |
| `-b`, `--bandwidth RATE` | Cap per direction. Needs `--port` |
| `--relay URL` | Relay to serve on, saved by `--install`. Repeat it for a fallback list |
| `--relay-only`, `--bind all\|primary`, `--portmap` | Passed to the unit's `serve`. See [serve](#serve) |
| `--systemd` | A systemd user unit. The default on Linux |
| `--launchd` | A launchd LaunchAgent. The default on macOS |
| `--install` | Write the file and print the commands that start it, instead of printing the file |

There is one unit per home, and it serves every tunnel registered there. The
default home's unit is `voidwire-server.service` in
`$XDG_CONFIG_HOME/systemd/user/` (else `~/.config/systemd/user/`), or
`dev.voidwire.server.plist` in `~/Library/LaunchAgents/`. Another home gets
`server-` and 8 hex digits of a hash of its path instead of `server`. The
LaunchAgent logs to `<home>/logs/`.

The unit runs `voidwire serve --home <home>` from the binary's full path,
followed by whichever of `--relay-only`, `--bind` and `--portmap` you gave.
Without them the service uses serve's defaults: `--bind primary`, direct paths
allowed, no port mapping. If `VOIDWIRE_RELAY_CA` is set, the unit sets it too.
In a systemd unit, `%` and `$` in these paths are escaped, and a home, binary
or `VOIDWIRE_RELAY_CA` path with a control character, such as a newline, is
refused.

### migrate

```text
voidwire migrate [--from DIR]
```

Copies the tunnels, targets and caps of a voidwire 0.1 home into the 0.2 store
in `--home`. 0.1's `voidwire.sqlite` is opened read-only and left as it was.
Tunnels with an invalid name or target are skipped. A tunnel already in the 0.2
store under the same name stays as it is. Running it twice adds nothing.

| Flag | Meaning |
| --- | --- |
| `--from DIR` | 0.1 home holding `voidwire.sqlite`. Default: the home itself, since 0.1 and 0.2 both default to `~/.voidwire` |

Devices and unused codes don't carry over, because the server's key changes.
Each device pairs again with a link from `voidwire link`. Relays don't carry
over either, so the first `serve` needs `--relay`.

## Client commands

### connect

```text
voidwire connect <LINK|-|TUNNEL> [--port N] [--host IP] [--relay-only] [--bind all|primary]
```

Opens a local listener for a tunnel, then runs until ctrl-c or SIGTERM. It
prints the address it listens on. Each local TCP connection becomes its own
QUIC stream. If the connection to the server drops, the listener stays bound
and the next local connection reconnects.

The argument is a pairing link, `-`, or the tunnel name of a saved pairing:

- **A link.** If the client home already has a pairing for that server and
  tunnel, `connect` uses it through the link's relays, leaving the link
  unused, and saves those relays in it once the server answers through them.
  If there is none, or the server refuses it, `connect` enrolls: it makes a
  new key for this pairing, has the server pin it, and saves the pairing in
  `pairings.json`. A link minted moments ago can be refused while the server
  loads it, so `connect` retries for 2 s.
- **`-`.** `connect` reads the link from the first line of stdin, as in
  `voidwire connect - < link.txt`. Other users on the machine can read a
  command's arguments (in `ps` or `/proc/<pid>/cmdline`) but not its stdin,
  so use `-` on a shared machine.
- **A tunnel name.** `connect` uses the saved pairing for that tunnel. If
  several servers have a tunnel of that name, pass the link instead.

| Flag | Meaning |
| --- | --- |
| `-p`, `--port N` | Local port to listen on. Default 0 picks a free one |
| `--host IP` | Local address to listen on, default `127.0.0.1`. Anything that can reach it can use the tunnel |
| `--relay-only` | Reach the server only through the relay, so it never learns this host's IP |
| `--bind all\|primary` | Local addresses offered to the server for direct paths. Default `all`. `primary` offers IPv4 only on the default-route interface, and IPv6 |

`--bind all` gets back to a direct path about a second after the client moves
to another network. With `--bind primary`, the client doesn't rebuild its
endpoint when its IPv4 address changes. The connection stays on the relay
until it reconnects.

### probe

```text
voidwire probe <LINK|-|TUNNEL>
```

Connects once and prints what the server granted, then the path and its round
trip. The path is `direct` if one is picked within 3 s, else `relay`. A link
enrolls first, as with `connect`, so `probe` uses it up. `-` reads the link
from stdin, as with `connect`. `probe` has no flags of its own; it uses
`connect`'s defaults.

```text
ready: tunnel web (server 1a2b3c4d5e), bandwidth none, max streams 1024
path: direct (rtt 12 ms)
```

### whoami

```text
voidwire whoami
```

Lists the client's pairings: device id, tunnel, server id, relays and label.
The device id is what `devices` shows on the server and what `revoke --device`
takes.

## Choosing the relay

`serve` and `service --install` take the first of these that gives a relay:

1. `--relay` flags, in order.
2. `$VOIDWIRE_RELAY`, a comma-separated list.
3. The relays saved in `<home>/relays`, one URL per line.
4. The default shared relay, `https://relay.voidwire.dev/`, after accepting its
   risks (either by answering `y` in an interactive terminal on `serve`, or by
   passing `--accept-default-relay`).

Before falling back to step 4, voidwire lists the risks:

- **Metadata:** the relay operator sees endpoint IDs (server and
  client/enrollment keys), both IP addresses, connection times, and packet
  timing/sizes for relayed traffic. Tunnel contents stay end-to-end encrypted.
- **Availability:** the default relay is a best-effort shared service with no
  uptime guarantee and may rate-limit, delay, drop connections, or shut down.
- **Alpha status:** voidwire 0.2 and the default relay are experimental and have
  not had an independent security review.

A choice from steps 1, 2 or 4 replaces `<home>/relays`, so later starts don't
prompt again. `link`, and `serve` while another one runs, use only the saved
relays. Every link lists the relays, and a client uses the ones from the link
it paired with.

A relay address is `https://host[:port]`, or `host[:port]` for the same. Plain
`http://` works only for loopback and private hosts. The address must be just a
host and port, with no path. See [Relays](relays.md) for running one.

## Environment variables

| Variable | Meaning |
| --- | --- |
| `VOIDWIRE_HOME` | Server home when there is no `--home`. Empty counts as unset |
| `VOIDWIRE_CLIENT_HOME` | Client home when there is no `--client-home`. Empty counts as unset |
| `VOIDWIRE_RELAY` | Relays for `serve` and `service --install` when there is no `--relay`, separated by commas |
| `VOIDWIRE_RELAY_CA` | Path to a PEM file of extra CA roots for the relay's TLS certificate, for a relay with a private CA. An unreadable or empty file is an error |
| `RUST_LOG` | Log filter for stderr, default `warn`. For example `RUST_LOG=info`, or `RUST_LOG=voidwire_core=debug` |

On error, voidwire prints `error: ...` to stderr and exits with status 1. A
usage error exits with status 2.

## Examples

```sh
# A 2 MiB/s cap per direction, shared by every device of the tunnel
voidwire serve --port 3000 --name web --bandwidth 2m --link

# A second tunnel on the running server, and a link for it
voidwire serve --port 5432 --name db --link --label "laptop"

# Keep this host's IP from devices
voidwire serve --relay-only

# Devices, links and state
voidwire link --name web --ttl 300 --label "phone"
voidwire devices --name web
voidwire revoke --name web --device <device-id>
voidwire rotate-key --grace 7d
voidwire status
voidwire audit --limit 50

# Client: reconnect with the saved pairing, relay only, on a fixed port
voidwire connect web --port 8080 --relay-only
voidwire probe web
voidwire whoami

# Import a 0.1 home
voidwire migrate --from /path/to/old/home
```

Services:

```sh
voidwire service --name web --port 3000              # print the unit, change nothing
voidwire service --name web --port 3000 --relay https://relay.example.com --install
voidwire service --name api --port 4000 --install    # same unit; it now serves "api" too
```
