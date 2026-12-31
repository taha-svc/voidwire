# voidwire

[![CI](https://github.com/taha-svc/voidwire/actions/workflows/ci.yml/badge.svg)](https://github.com/taha-svc/voidwire/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

> **Status: experimental.** voidwire 0.2 is a rewrite in Rust with a new
> protocol. It has not had an independent security review. See
> [SECURITY.md](SECURITY.md) to report a vulnerability.

End-to-end encrypted access to any TCP port behind NAT. One command, `voidwire`
(short alias `vw`), runs both ends: `voidwire serve` on the machine with the app,
`voidwire connect <link>` wherever you want to reach it. The app's machine needs
no open ports and no public DNS.

voidwire 0.2 runs on [iroh](https://iroh.computer), which is QUIC with hole
punching. Both ends meet on a relay you run. When their NATs allow it, the
connection moves to a direct UDP path and the tunnel's traffic stops crossing
the relay. When they don't, it stays on the relay. The relay only ever sees
encrypted QUIC packets. Each end proves its key in the TLS 1.3 handshake: the
client checks the server id from the link, and the server only lets in device
keys it has pinned. The server only dials the fixed target registered for each
tunnel.

```mermaid
flowchart LR
  app["Browser or app"] -->|"TCP 127.0.0.1:8080"| client["voidwire connect"]
  client <-->|"QUIC, direct UDP path when NATs allow"| server["voidwire serve"]
  client <-.->|"setup and fallback"| relay["Your iroh-relay"]
  relay <-.->|"setup and fallback"| server
  server -->|TCP| target["Target app<br/>127.0.0.1:3000"]
```

## Install

```sh
brew install taha-svc/voidwire/voidwire        # macOS and Linux
npm install -g voidwire                        # fetches the release binary on first run
docker run --rm ghcr.io/taha-svc/voidwire --help
```

Or download a static Linux or macOS binary from
[Releases](https://github.com/taha-svc/voidwire/releases) (check it against
`SHA256SUMS`), or build from source with a stable Rust toolchain:
`cargo install --locked --git https://github.com/taha-svc/voidwire voidwire`.
Each installs both `voidwire` and `vw`.

## Quick start

Both ends need a relay they can reach. [`deploy/iroh-relay/`](deploy/iroh-relay/README.md)
runs iroh-relay with Docker Compose and a Let's Encrypt certificate. It needs a
DNS name and ports 80/tcp, 443/tcp and 7842/udp.

```sh
cd deploy/iroh-relay && cp .env.example .env   # set RELAY_HOSTNAME and RELAY_CONTACT
docker compose up -d
```

On the machine that hosts the app (the target stays on loopback):

```sh
# Expose 127.0.0.1:3000 as tunnel "web" and print a single-use pairing link.
# The relay is saved in the home, so later starts need no --relay.
voidwire serve --port 3000 --name web --relay https://relay.example.com --link
# voidwire://v2#eyJ2IjoyLCJzZXJ2ZXIi...
```

On the client machine:

```sh
voidwire connect 'voidwire://v2#...' --port 8080
# listening on 127.0.0.1:8080 for tunnel web (server 1a2b3c4d5e)

curl http://127.0.0.1:8080/
```

The first connect uses up the link. It makes a key for this pairing, has the
server pin it, and saves it in `~/.voidwire-client/pairings.json`.
`voidwire connect web --port 8080` reconnects with the saved pairing. Mint a
link for each other device with `voidwire link --name web --label laptop`.

## Coming from 0.1

0.1 links and homes don't work with voidwire 0.2, and neither does the 0.1 relay.
`voidwire connect` refuses `voidwire://v1` links. `voidwire migrate` copies a
0.1 home's tunnels, targets and bandwidth caps into the 0.2 store. Devices don't
carry over: each one pairs again with a new link. See the
[CLI reference](docs/cli.md#migrate).

## Documentation

- [How it works](docs/how-it-works.md): links, enrollment, the control and
  data streams, direct paths, and what's stored where
- [CLI reference](docs/cli.md): every command, flag and environment variable
- [Relays](docs/relays.md): choosing a relay, running your own, limits and
  private relays
- [Security model](docs/security-model.md): who learns what, and known limits
- [Protocol v2](docs/protocol-v2.md): the full design, with the spike results
- [Self-hosted relay](deploy/iroh-relay/README.md): iroh-relay with Docker
  Compose

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Changes are listed in [CHANGELOG.md](CHANGELOG.md). Please report security
issues privately, as described in [SECURITY.md](SECURITY.md).

## Credits

voidwire 0.2 is built on [iroh](https://github.com/n0-computer/iroh) and
iroh-relay by n0 (MIT or Apache-2.0). voidwire 0.1 was built on Paseo's relay
crypto and mux (Apache-2.0); see `NOTICE`. voidwire 0.2 no longer uses Paseo code
or Paseo's relay. voidwire is an independent project, not affiliated with or
endorsed by Paseo.

## License

Copyright 2026 Taha Khan. Apache License 2.0; see `LICENSE` and `NOTICE`.
