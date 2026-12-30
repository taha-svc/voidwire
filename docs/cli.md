# CLI reference

Every command is `voidwire <command>` (or `vw <command>`).

## On the server

| Command | Purpose |
| --- | --- |
| `serve [--port N [--name web] [--host 127.0.0.1]] [--relay ADDRESS] [--link]` | Register a target (with `--port`) and serve every tunnel in the home; if a server already runs, just register (a new `--relay` moves it) |
| `link --name T [--ttl S] [--label TEXT]` | Mint a single-use enrollment code and pairing link |
| `devices --name T` | List pinned devices and pending codes |
| `revoke --name T --device ID` | Remove a device (closes live channels) |
| `rotate-route` | New route secret and `rt-*` id (the server key stays the same); old links stop working |
| `status` | Show relay, route, key fingerprint, tunnels and caps |
| `audit [--limit N]` | Recent enroll/revoke/rotation/bandwidth events from the SQLite audit log |
| `service [--name T --port N [--bandwidth R]] [--systemd\|--launchd] [--install]` | Print (or write) the home's systemd user unit / launchd LaunchAgent for `voidwire serve`; `--install` also registers T |

## On the client

| Command | Purpose |
| --- | --- |
| `connect <link> [--port N] [--host 127.0.0.1] [--channels 1-8]` | Loopback listener to the tunnel; `--channels` spreads streams across relay channels |
| `probe <link>` | Handshake only; prints negotiated limits |
| `whoami` | Print this client's device id and public key |

## Options

- `--home DIR`: server state, default `~/.voidwire` (also `$VOIDWIRE_HOME`)
- `--client-home DIR`: client state, default `~/.voidwire-client` (also
  `$VOIDWIRE_CLIENT_HOME`)
- `--relay ADDRESS`: no default; `wss://host[:port]`, `host[:port]` for TLS,
  `ws://` only for loopback or private addresses, or `paseo` for a short test;
  also `$VOIDWIRE_RELAY`. See [Relays](relays.md).
- `--port N`: on `serve` and `service`, the app's port; on `connect`, the local
  port to listen on
- `--host`: target host, default `127.0.0.1`
- `--bandwidth RATE`: `512k`, `2m`, `8mbit`, bytes/s, `0`/`off` to clear; per
  direction
- `--channels N`: client, 1-8 relay channels

## Examples

```sh
# With a 2 MiB/s per-direction cap
voidwire serve --port 3000 --name web --bandwidth 2m --link

# Spread concurrent streams across two relay channels
voidwire connect 'voidwire://v1#...' --port 8080 --channels 2

# Devices, links and state
voidwire link --name web --ttl 300 --label "laptop"
voidwire devices --name web
voidwire revoke --name web --device <deviceId>
voidwire rotate-route
voidwire status
voidwire audit --limit 20
```

## Services and Docker

```sh
pnpm build
voidwire service --name web --port 3000 --print      # inspect the home's unit/plist
voidwire service --name web --port 3000 --install    # register "web", write the unit, print activation commands
voidwire service --name api --port 4000 --install    # same unit; it now serves "api" too
docker build -t voidwire .                    # daemon image (no exposed ports)
docker run -d --network host -v voidwire:/data -e VOIDWIRE_RELAY=wss://relay.example.com \
  voidwire serve --port 3000 --name web --link
```

Service files run the built `dist/cli/voidwire.js`; from a source checkout,
run `pnpm build` first (`voidwire service` refuses otherwise).
