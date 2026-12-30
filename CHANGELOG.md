# Changelog

All notable changes to voidwire are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (0.x: minor versions may break
things).

## [Unreleased]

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

[Unreleased]: https://github.com/taha-svc/voidwire/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/taha-svc/voidwire/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/taha-svc/voidwire/releases/tag/v0.1.0
