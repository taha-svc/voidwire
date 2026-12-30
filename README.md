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
relay you run, typically [Paseo's open-source relay](deploy/relay/). The relay
is untrusted and only ever sees ciphertext. The app's machine needs no open
ports and no public DNS. The client pins the server's static key, and the server
only dials the fixed target registered for each tunnel name.

```mermaid
flowchart LR
    app["Local app"] -->|TCP| listener["voidwire connect<br/>127.0.0.1:port"]
    listener <-->|"Noise NK over WSS"| relay["Your relay<br/>forwards ciphertext"]
    relay <-->|"Noise NK over WSS"| server["voidwire serve"]
    server -->|TCP| target["Target app<br/>127.0.0.1:target port"]
```

## Install

```sh
npm install -g voidwire        # or: pnpm add -g voidwire
voidwire --help                # the same CLI is also installed as `vw`
```

Requires Node.js >= 20. To build from source or run the tests, see
[CONTRIBUTING.md](CONTRIBUTING.md); for services and Docker, see the
[CLI reference](docs/cli.md#services-and-docker).

## Quick start

First, a relay both ends can reach. Run Paseo's open-source relay with TLS
(details in [`deploy/relay/`](deploy/relay/README.md)). For a short test
without one, see [Relays](docs/relays.md).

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
```

On the client machine:

```sh
voidwire connect 'voidwire://v1#...' --port 8080
# listening on 127.0.0.1:8080 -> tunnel "web"

curl http://127.0.0.1:8080/
```

The first connect generates `~/.voidwire-client/device.json` (Ed25519, 0600),
consumes the single-use code and pins the device. Later connects with the same
saved link reuse that device key. Mint extra links for other devices with
`voidwire link --name web --label "laptop"`.

## Documentation

- [How it works](docs/how-it-works.md): relay protocol, encryption, pairing
  links, the handshake, the mux and local state
- [Relays](docs/relays.md): choosing a relay, running your own, and Paseo's
  public relay
- [CLI reference](docs/cli.md): every command and option, services and Docker
- [Security model](docs/security-model.md): what the relay sees, and known limits
- [Library use](docs/library.md): voidwire from Node or a browser
- [Self-hosted relay](deploy/relay/README.md): Paseo's relay behind Caddy with TLS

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
