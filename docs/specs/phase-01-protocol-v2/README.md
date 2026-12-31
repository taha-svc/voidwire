# Phase 01: protocol v2 on iroh

**Status:** in-progress
**Started:** 2026-12-31
**Done:** n/a
**Pending review:** `TASKS.md`

## Isolation

- **Branch:** `phase/01-protocol-v2`, cut from `spike/iroh`
- **Worktree:** n/a

## Pointers

- **Design:** [`docs/protocol-v2.md`](../../protocol-v2.md). It holds the
  goals, non-goals, protocol and decisions. This folder has no separate
  `requirements.md` or `design.md`; the requirement IDs below point into it.
- **Evidence:** [`spikes/iroh-tcp/RESULTS.md`](../../../spikes/iroh-tcp/RESULTS.md)
- **Tasks:** T1 to T26 in [`TASKS.md`](TASKS.md)
- **PR / merge commit:** n/a

## Requirements

Drawn from the design doc. Tasks map to these IDs.

| ID | Requirement | Design section |
|---|---|---|
| R1 | Pairing links with single-use codes: `voidwire://v2#`, relays listed, code never sent | Pairing link; Enrollment |
| R2 | Pinned devices and revocation: revoked devices are cut off within about 2 s | Enrollment, devices and revocation |
| R3 | Strangers who know the server id learn nothing: admission in `after_handshake`, from memory | Connection setup; Who learns what |
| R4 | Fixed targets: loopback or private only, metadata addresses refused, no target in the protocol | Data streams |
| R5 | One TCP connection per QUIC stream, with half-close, resets and flow-control backpressure | Data streams |
| R6 | Per-tunnel bandwidth caps shared by every device, applied live | Bandwidth caps |
| R7 | Direct paths when NATs allow, relay fallback and return, with v2 transport settings | Overview; Transport settings |
| R8 | Privacy controls: `--relay-only`, `--bind all\|primary` (serve defaults to primary), no address lookup, port mapping off by default | Paths and privacy |
| R9 | No default relay: `--relay`, then `$VOIDWIRE_RELAY`, then saved, then a terminal prompt | Relays |
| R10 | CLI parity with 0.1 (minus `rotate-route` and `--channels`), `vw` alias, services, audit log | Implementation plan |
| R11 | Self-hostable relay: iroh-relay with TLS, per-connection limits, private metrics | Relays |
| R12 | Migration from 0.1 homes (tunnels, targets, caps), and 0.1 links refused with a clear message | Compatibility and migration |
| R13 | Distribution: static binaries, Homebrew, Docker, npm installer; 0.1 deprecated | Compatibility and migration; Implementation plan |

## Why isolated

v2 replaces the TypeScript implementation with a Rust one and changes the wire
protocol, links and relay. `main` keeps shipping 0.1 until v2 reaches parity,
so the work lives on its own branch.
