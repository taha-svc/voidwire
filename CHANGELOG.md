# Changelog

All notable changes to voidwire are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (0.x: minor versions may break
things).

## [0.2.4] - 2026-12-31

### Added

- `voidwire rotate-key` to replace the server's Ed25519 key while `serve` is
  running (picked up within a couple of seconds) or stopped, cancelling unused
  pairing links and keeping a relay-only grace endpoint on `server.key.old`
  that redirects pinned devices with `moved` / close code `5`.
- `--grace DURATION` (default `7d`; `0`/`off`/`none` for immediate cutover),
  `--end-grace` (stop grace early without minting a new key), and
  `--revoke-devices` (unpin all devices across all tunnels; requires immediate
  cutover).
- `grace key` line in `voidwire status` while a grace period is active, and
  `key_rotated` / `grace_ended` events in `voidwire audit`.
- Automatic client migration on `moved` / `CLOSE_MOVED`: updates
  `pairings.json` (including sibling tunnels sharing the old server) only
  after the new server answers `ready`, and reconnects idle `connect` sessions
  proactively when closed with `CLOSE_MOVED`.

## [0.2.3] - 2026-12-31

### Added

- Default relay fallback (`https://relay.voidwire.dev/`) when no `--relay`,
  `VOIDWIRE_RELAY`, or saved `<home>/relays` is configured.
- Risk notice and explicit consent before using the default shared relay
  (metadata visibility, best-effort availability, and alpha/unreviewed status):
  interactive `serve` prompts `[y/N]`, and non-interactive `serve` and
  `service --install` require `--accept-default-relay`.

## [0.2.2] - 2026-12-31

Security fixes from a review of 0.2.1. None lets a stranger in: strangers are
still refused at the handshake. They harden the server against a hostile
paired device, the client and service files against local tricks, and the
release pipeline.

### Security

- A paired device could exhaust the server's memory or file descriptors and
  take down every tunnel. The connection receive window is now capped at
  16 MiB (it was unlimited), a key keeps at most 4 ready connections (a fifth
  closes the oldest), and a tunnel has at most 256 target connections at once.
- A data stream that never sends its first byte, or a target that never
  answers the dial, no longer holds a stream: both time out after 10 s.
- Changing a tunnel's target with `serve --port` now reaches devices that are
  already connected, from their next connection on.
- A `localhost` target is dialed as 127.0.0.1 and ::1 directly, without the
  system resolver.
- The IPv6 metadata services of Google Cloud (`fd20:ce::254`) and Oracle Cloud
  (`fd00:c1::a9fe:a9fe`) are refused as targets, like AWS's.
- An old link with a swapped relay could redirect a working pairing to another
  relay. A link's relays are now saved only after the server answered through
  them.
- `voidwire service` escapes `%` and `$` in the systemd unit and refuses paths
  with control characters, which could inject unit directives.
- `pairings.json` is written through a new temporary file, so a symlink
  planted in the client home isn't followed.
- `connect -` and `probe -` read the link from stdin, so other users on a
  shared machine can't read it from the process list.
- The npm installer extracts the binary with `--no-same-owner`, and the
  release tarballs record root as owner. A `sudo npm install -g` left the
  files owned by the CI runner's uid before.
- Releases run only from `main`, in a `release` environment that holds the
  Homebrew deploy key and that npm's trusted publishing is tied to. The
  compiler comes from rustup instead of a third-party action, and the image's
  base is pinned by digest.

## [0.2.1] - 2026-12-31

No changes to the `voidwire` binary or protocol. This release moves
publishing into CI.

### Changed

- A new version on `main` now publishes itself. GitHub Actions builds the
  binaries, tags the commit, makes the GitHub release, pushes the image to
  GHCR, publishes the npm package and updates the Homebrew tap. Pushes that
  don't change the version publish nothing.
- npm releases use npm's trusted publishing (OIDC from the release workflow),
  so they come with a provenance attestation and need no stored npm token.
- The Homebrew tap is updated with a deploy key scoped to the tap repository.
- CI actions updated: `actions/checkout` and `actions/setup-node` v7,
  `actions/upload-artifact` v7, `actions/download-artifact` v8,
  `docker/login-action` and `docker/setup-buildx-action` v4. Dependabot also
  watches the release image's and the NAT lab's base images.

## [0.2.0] - 2026-12-31

voidwire 0.2 is a rewrite in Rust on a new protocol, built on
[iroh](https://iroh.computer). It doesn't work with 0.1 links, homes or relays.
The design is in [`docs/protocol-v2.md`](docs/protocol-v2.md). It ships as static
binaries for Linux and macOS, a Homebrew tap, a Docker image on GHCR and an npm
installer.

### Added

- Direct connections. Peers start on the relay and move to a direct UDP path
  when their NATs allow it, then fall back to the relay when that path dies
  and go direct again later. Live streams carry on through the switch.
- Enrollment keys: a link's code never goes over the wire. Both sides derive a
  one-time key from it, and the server admits that key in the TLS handshake.
  Each pairing then gets its own client key.
- `--relay-only` on `serve` and `connect`, so the other side never learns this
  host's IP.
- `--bind all|primary` on `serve` (default `primary`) and `connect` (default
  `all`): which local addresses are offered for direct paths. With `primary`,
  the server rebuilds its endpoint when the default route changes.
- `serve --portmap`: ask the router for a port mapping (off by default).
- Several `--relay` flags, or commas in `$VOIDWIRE_RELAY`, give the server and
  its links a fallback list.
- `voidwire migrate [--from DIR]` imports a 0.1 home's tunnels, targets and
  caps.
- `connect` and `probe` take the tunnel name of a saved pairing as well as a
  link. `probe` prints the path, direct or relay, and its round trip.
- `VOIDWIRE_RELAY_CA`: a PEM file of extra CA roots, for a relay with a private
  CA.
- `deploy/iroh-relay/`: iroh-relay 1.7 with Docker Compose, Let's Encrypt
  certificates, per-connection rate limits and private metrics.

### Changed

- The CLI is a Rust binary (`crates/voidwire`, on `crates/voidwire-core`). The
  `vw` alias stays.
- Links are `voidwire://v2#` and carry the server id and `https://` relay
  URLs. `voidwire://v1` links are refused with a message saying why.
- Relay addresses are `https://host[:port]` or `host[:port]`, and `http://`
  only for loopback and private hosts, instead of `wss://` and `ws://`.
- TLS 1.3 with raw public keys on both ends replaces Noise NK and the Ed25519
  challenge. The server decides admission in iroh's `after_handshake` hook,
  from memory, so a stranger with the server id learns nothing in the lab
  tests.
- Each local TCP connection is its own QUIC stream, and QUIC flow control
  replaces the mux, its windows and the send-buffer backpressure.
- A changed bandwidth cap reaches the tunnel's open connections within about
  a second, without waiting for a new connection.
- Server state is `store.sqlite` (SQLite in WAL mode) and `server.key` in the
  server home. The client home holds `pairings.json`, with one key per server
  and tunnel, instead of one `device.json`.
- `status` shows the server id, the saved relays, whether `serve` runs and the
  last network options, instead of the route and key fingerprint.
- `whoami` lists each pairing with its device id.

### Removed

- Paseo's relay protocol and `rt-*` routes, with `rotate-route`. Key rotation
  (`rotate-key` in the design) isn't in 0.2.0.
- `connect --channels`: QUIC streams replace relay channels.
- `--relay paseo`. voidwire 0.2 doesn't use Paseo code or Paseo's relay.
- `service --print`: `service` prints unless given `--install`.
- The TypeScript library (`voidwire/client`, `openTunnelWire`, `listen`) and
  `docs/library.md`.
- The 0.1 TypeScript sources and tests, the Node build and its CI jobs,
  `deploy/relay/` (Paseo's relay behind Caddy) and the 0.1 daemon
  `Dockerfile`. They remain at the `v0.1.0` and `v0.1.1` tags.

### Upgrading from 0.1

1. Stop the 0.1 server or service.
2. Run your own iroh-relay (see `deploy/iroh-relay/`).
3. Run `voidwire migrate`. It copies the tunnels, targets and caps of the home
   and leaves the 0.1 files as they were.
4. Start `voidwire serve --relay https://relay.example.com`. The relay is saved
   for later starts. With a service, run
   `voidwire service --relay https://relay.example.com --install` instead. The
   unit has the same name as 0.1's for that home, so it replaces it.
5. Mint a link for each device with `voidwire link --name <tunnel>`. Devices
   and codes don't carry over, because the server's key changed.

## [0.1.1] - 2026-12-30

### Changed

- Shorter README with a Mermaid diagram; the details moved to `docs/`
  (how it works, relays, CLI reference, security model, library use).
- `package.json` bin paths normalized as `npm pkg fix` suggests.

No code changes.

## [0.1.0] - 2026-12-30

First public release.

### Added

- `voidwire` CLI (alias `vw`): `serve`, `link`, `devices`, `revoke`,
  `rotate-route`, `status`, `audit` and `service` on the machine with the app;
  `connect`, `probe` and `whoami` on the client.
- End-to-end encrypted TCP tunnels through an untrusted relay: Noise NK
  (Paseo's channel) authenticates the server, and an Ed25519 challenge
  authenticates each device.
- Single-use, expiring pairing links (`voidwire://v1#...`); device revocation
  that closes live channels.
- Fixed targets: the server only dials the loopback or private target
  registered for a tunnel; link-local and cloud metadata addresses are refused.
- Stream multiplexing with flow control, half-close and backpressure; up to 8
  relay channels per tunnel; per-tunnel bandwidth caps shared by all channels.
- No default relay: `--relay`, `$VOIDWIRE_RELAY`, the relay saved in the home,
  or a prompt in a terminal. Paseo's public relay only as an explicit
  `--relay paseo` for short tests from a terminal.
- `deploy/relay/`: Paseo's open-source relay behind Caddy, with TLS from Let's
  Encrypt, your own certificate files, or Caddy's internal CA.
- One server per home, SQLite state with locked read-modify-write updates,
  systemd and launchd service files, and a Docker image.

[Unreleased]: https://github.com/taha-svc/voidwire/compare/v0.2.2...HEAD
[0.2.2]: https://github.com/taha-svc/voidwire/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/taha-svc/voidwire/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/taha-svc/voidwire/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/taha-svc/voidwire/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/taha-svc/voidwire/releases/tag/v0.1.0
