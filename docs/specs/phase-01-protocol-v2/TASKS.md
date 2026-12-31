# Phase 01 tasks: protocol v2 on iroh

Every code task is test-first: write the failing test, make it pass, then
tidy. Estimates: **S** is up to half a day, **M** about a day, **L** about two
days. Requirement IDs (R1 to R13) are listed in [README.md](README.md). Design
sections refer to [`docs/protocol-v2.md`](../../protocol-v2.md).

Paths below are relative to the repo root. Core code lives in
`crates/voidwire-core/src/`, the CLI in `crates/voidwire/src/`.

## Foundation

### T1. Set up the Cargo workspace and Rust CI

- **Description:** Add a root `Cargo.toml` workspace with `crates/voidwire-core`
  (library) and `crates/voidwire` (binaries `voidwire` and `vw`). Exclude
  `spikes/`. Pin iroh and iroh-relay to 1.7. Add a `rust` CI job.
- **Requirements:** R10, R13. **Design:** Implementation plan.
- **Acceptance:** `cargo test --workspace` passes on an empty test.
  `cargo fmt --check` and `cargo clippy -- -D warnings` pass. CI runs fmt,
  clippy and tests on Linux and macOS, alongside the existing Node jobs.
- **Depends on:** none. **Estimate:** S. **Status:** done

### T2. Parse and format pairing links

- **Description:** `Link` type with `parse` and `format` for
  `voidwire://v2#<base64url(JSON)>`. Relay entries may be a URL string or
  `{url, quic}`. `quic` defaults to 7842.
- **Requirements:** R1, R12. **Design:** Pairing link.
- **Acceptance:** Round-trip tests. `http://` is accepted only for loopback
  and private hosts. A `voidwire://v1#` link fails with a message that says
  0.1 links don't work with v2. Unknown versions, bad base64, a missing field,
  and a code that isn't 32 bytes are all rejected.
- **Depends on:** T1. **Estimate:** S. **Status:** done

### T3. Derive enrollment keys and sign enroll requests

- **Description:** `enrollment_key(code, server_id)` using HKDF-SHA256 with
  info `voidwire/enroll-key/2`, giving an Ed25519 secret key. Build and verify
  the `enroll` signature over `"voidwire/enroll/2" || 0 || server id || 0 ||
  tunnel || 0 || enrollment public key`.
- **Requirements:** R1, R3. **Design:** Enrollment, devices and revocation.
- **Acceptance:** Fixed test vectors. A different server id gives a different
  key. A signature fails for another tunnel, another server or another
  enrollment key.
- **Depends on:** T1. **Estimate:** S. **Status:** done

### T4. Build the server store

- **Description:** rusqlite with bundled SQLite in WAL mode. Tables: tunnels
  (name, target host and port, bandwidth), devices (tunnel, public key, label,
  enrolled at), enrollment keys (tunnel, public key, expires at, used at),
  audit. Operations: add, update and remove tunnels; add an enrollment from
  its public key (the caller makes the code and derives the key with T3);
  consume an enrollment and pin a key in one transaction;
  revoke; list; read the audit log; report changes via `PRAGMA data_version`.
- **Requirements:** R1, R2, R6, R10. **Design:** Enrollment, devices and
  revocation; Implementation plan.
- **Acceptance:** The store never holds a code, only the enrollment public key.
  Two connections racing to consume one enrollment: exactly one wins. A
  consumed enrollment stays consumed and a revoked device stays revoked when
  another process writes. `data_version` changes after another connection
  commits. Schema version is recorded for later migrations.
- **Depends on:** T1. **Estimate:** M. **Status:** done

### T5. Validate targets

- **Description:** Port 0.1's `validateTarget`
  (`src/server/config.ts`): an IP address or `localhost` only; loopback,
  private and 100.64.0.0/10 allowed; link-local and the metadata addresses
  (100.100.100.200, fd00:ec2::254) refused; port 1 to 65535.
- **Requirements:** R4. **Design:** Data streams.
- **Acceptance:** Every case in 0.1's `test/target-policy.test.ts` passes as
  a Rust test, including other spellings of the same IPv6 address.
- **Depends on:** T1. **Estimate:** S. **Status:** done

### T6. Lay out the home: server key and lock

- **Description:** `$VOIDWIRE_HOME` (default `~/.voidwire`) holding
  `server.key` (32 bytes, mode 0600) and `server.lock`. The key is created
  once under the lock. A second `serve` on the same home is refused.
- **Requirements:** R10. **Design:** Identities and keys.
- **Acceptance:** Two processes creating the key at once end with one key.
  The file is 0600. A second lock holder gets a clear error; a stale lock from
  a dead process is taken over.
- **Depends on:** T1. **Estimate:** S. **Status:** done

### T7. Build endpoints with the v2 settings

- **Description:** One builder for server and client endpoints: relay map from
  the link or the home, `presets::Minimal`, no address lookup, port mapping
  off unless asked, path idle 5 s, keepalive 2 s, 1024 bidirectional streams,
  0 unidirectional, `--relay-only`, `--bind all|primary` (primary binds IPv4
  to the default-route interface with its prefix and the default-route flag,
  IPv6 on `[::]`).
- **Requirements:** R7, R8. **Design:** Paths and privacy; Which local
  addresses become candidates; Transport settings.
- **Acceptance:** Tests read the settings back from the built config.
  Against an in-process relay (iroh `test-utils`), two endpoints connect.
  Relay-only advertises no IP address. Primary advertises only the
  default-route IPv4 address plus the public one.
- **Depends on:** T1. **Estimate:** M. **Status:** done

### T8. Admit peers in `after_handshake`

- **Description:** An `EndpointHooks` impl backed by an in-memory set of
  allowed keys (pinned devices and live enrollment keys). A watcher reloads
  the set when `data_version` changes. The hook never awaits I/O.
- **Requirements:** R2, R3. **Design:** Connection setup (Rules); Who learns
  what.
- **Acceptance:** A stranger is rejected with code 1. A pinned key and a live
  enrollment key are accepted. An expired or consumed enrollment key is
  rejected. A revoke or new link made by another process is seen within 2 s.
  A rejected stranger's `remote_info` lists no IP address for the server. The
  packet-level leak check runs in T23's NAT lab.
- **Depends on:** T4, T7. **Estimate:** M. **Status:** done

### T9. Encode the control protocol

- **Description:** Length-prefixed JSON frames (32-bit big-endian length, at
  most 16 KiB) and the message types: `hello`, `ready`, `enroll`, `enrolled`,
  `error`, `moved`. Constants for connection close codes and stream reset
  codes.
- **Requirements:** R1, R5. **Design:** Connection setup; Data streams.
- **Acceptance:** Round-trip tests for every message. An oversized frame, a
  truncated frame and an unknown `type` are protocol errors (close code 3).
- **Depends on:** T1. **Estimate:** S. **Status:** done

### T10. Run the server's control stream

- **Description:** Accept loop and per-connection task. On the first
  bidirectional stream: `hello` from a pinned key gives `ready`; `enroll` from
  a live enrollment key verifies the signature and tunnel, consumes the
  enrollment and pins the key in one transaction, replies `enrolled` and
  closes. Anything else gives the generic `auth_failed`.
- **Requirements:** R1, R2, R3. **Design:** Connection setup; Enrollment,
  devices and revocation.
- **Acceptance:** Integration tests with an in-process relay cover: enroll
  then hello; a used enrollment key; an enrollment key for another tunnel; a
  bad signature; a pinned key naming another tunnel. No hello within 10 s
  closes the connection. A 65th connection without a hello closes the
  oldest. A data stream opened before `ready` is reset.
- **Depends on:** T3, T8, T9. **Estimate:** L. **Status:** done

### T11. Build the bandwidth bucket

- **Description:** A per-tunnel, per-direction token bucket shared by every
  connection and device of the tunnel, with a live rate update.
- **Requirements:** R6. **Design:** Bandwidth caps.
- **Acceptance:** With tokio's paused clock, a 2 MiB/s bucket passes 2 MiB
  per second within 5%. Two consumers share one budget. A rate change applies
  to the next refill. Rate 0 means no cap.
- **Depends on:** T1. **Estimate:** S. **Status:** done

### T12. Carry TCP over data streams

- **Description:** On the server, read the stream-kind byte, dial the
  tunnel's registered target and copy both ways through the bandwidth
  bucket. Map TCP half-close to QUIC `finish` and errors to resets with the
  design's codes.
- **Requirements:** R4, R5, R6. **Design:** Data streams; Bandwidth caps.
- **Acceptance:** Echo-target tests: data both ways, half-close in each
  direction, the target resetting (code 2), the target down (code 1), an
  unknown kind (code 4). A capped tunnel runs at its cap. 200 parallel
  streams complete.
- **Depends on:** T5, T10, T11. **Estimate:** M. **Status:** done

### T13. Revoke live devices

- **Description:** When a device is removed, close its connections with code
  2. Audit the event.
- **Requirements:** R2. **Design:** Enrollment, devices and revocation.
- **Acceptance:** A revoke from another process closes a live connection
  within 2 s, and its reconnect is rejected in the hook.
- **Depends on:** T10. **Estimate:** S. **Status:** done

## Client

### T14. Store pairings and enroll from a link

- **Description:** Client home (default `~/.voidwire-client`): one record per
  pairing with the server id, relays, tunnel, label and its own secret key,
  mode 0600. `enroll(link)` derives the enrollment key, connects, sends
  `enroll` with a fresh pairing key, saves the pairing, then reconnects with
  the pairing key.
- **Requirements:** R1. **Design:** Identities and keys; Enrollment.
- **Acceptance:** End-to-end test against the T10 server: a link enrolls once
  and the pairing works afterwards. Using the same link again fails with
  `auth_failed`. An existing pairing for the same server and tunnel is reused
  instead of enrolling again.
- **Depends on:** T2, T3, T10. **Estimate:** M. **Status:** done

### T15. Run the client listener

- **Description:** Bind the loopback listener, open one stream per accepted
  TCP connection after `ready`, and reconnect when the QUIC connection drops.
  The listener stays bound across reconnects.
- **Requirements:** R5, R7. **Design:** Overview; Data streams.
- **Acceptance:** End-to-end: an HTTP request through the tunnel. Killing
  the server and starting it again: the next local connection works without
  restarting the client. 100 parallel local connections complete.
- **Depends on:** T12, T14. **Estimate:** M. **Status:** done

### T16. Rebuild the server endpoint on network changes

- **Description:** With `--bind primary`, watch netwatch for a change of the
  default-route interface or its IPv4 address and rebuild the endpoint.
- **Requirements:** R7, R8. **Design:** Which local addresses become
  candidates.
- **Acceptance:** Unit test with a fake interface state: a change triggers
  one rebuild, an unrelated change triggers none. After a forced rebuild the
  same server id accepts a new connection. The NAT-lab renumber check (direct
  path back within 10 s) runs in T23.
- **Depends on:** T7, T10. **Estimate:** M. **Status:** done

## CLI

### T17. Choose the relay

- **Description:** Port 0.1's rules: `--relay` (repeatable for a fallback
  list), then `$VOIDWIRE_RELAY`, then the relay saved in the home, then a
  prompt in a terminal; otherwise stop and explain. Save the choice.
- **Requirements:** R9. **Design:** Relays.
- **Acceptance:** One test per step of the order. No terminal and no relay
  gives the 0.1 error text, updated for v2. `http://` relays only for
  loopback or private hosts.
- **Depends on:** T2, T6. **Estimate:** S. **Status:** done

### T18. Add the server commands

- **Description:** `serve`, `link`, `devices`, `revoke`, `status`, `audit`,
  with 0.1's flags where they still apply (`--port`, `--name`, `--host`,
  `--bandwidth`, `--link`, `--ttl`, `--label`) plus `--relay-only`, `--bind`
  and `--portmap`. Running `serve --port N --name T` while a server runs
  registers T and exits, as in 0.1.
- **Requirements:** R6, R8, R10. **Design:** Implementation plan.
- **Acceptance:** CLI tests (assert_cmd) for each command and its errors.
  `status` shows relay, server id, bind mode, tunnels and caps.
- **Depends on:** T10, T13, T17. **Estimate:** L. **Status:** done

### T19. Add the client commands

- **Description:** `connect <link-or-pairing> [--port] [--host]
  [--relay-only] [--bind]`, `probe` (handshake only; prints the path,
  direct or relay, and round trip), `whoami` (lists pairings and device ids).
- **Requirements:** R7, R10. **Design:** Implementation plan.
- **Acceptance:** CLI tests for each command. `probe` reports `direct` within
  2 s against a local server.
- **Depends on:** T15, T17, T18 (both add commands to the CLI). **Estimate:** M. **Status:** done

### T20. Generate service files

- **Description:** Port `voidwire service` (systemd user unit and launchd
  LaunchAgent, `--install`), now pointing at the Rust binary.
- **Requirements:** R10. **Design:** Implementation plan.
- **Acceptance:** Snapshot tests of both files. Activation commands are
  printed, never run.
- **Depends on:** T18. **Estimate:** S. **Status:** done

### T21. Import 0.1 homes

- **Description:** `voidwire migrate [--from DIR]` reads 0.1's
  `voidwire.sqlite` and copies tunnels, targets and caps. Devices and codes
  are not copied.
- **Requirements:** R12. **Design:** Compatibility and migration.
- **Acceptance:** A fixture database written by 0.1.1 imports correctly. The
  command prints that every device must pair again. Running it twice doesn't
  duplicate tunnels.
- **Depends on:** T4, T18. **Estimate:** S. **Status:** done

## Relay, tests, docs and release

### T22. Replace `deploy/relay` with iroh-relay

- **Description:** In `deploy/iroh-relay/` (0.1's e2e suite still reads
  `deploy/relay/`; T25 removes it): Docker Compose (or a systemd unit) running
  iroh-relay 1.7
  with a `config.toml`: Let's Encrypt certificates, metrics bound to
  localhost, per-connection `client.rx` limits, access open by default.
  Document ports 443/tcp and 7842/udp.
- **Requirements:** R11. **Design:** Relays.
- **Acceptance:** `docker compose up` on a VPS serves a relay that the
  spike client (`spikes/iroh-tcp`) connects through. `/metrics` isn't
  reachable from outside. A configured limit holds (the spike's 10 Mbit/s
  check).
- **Depends on:** T1. **Estimate:** M. **Status:** done. Local: manual cert, spike client through it, rx limit, metrics private. VPS (2026-12-31, as `taha` without sudo, so ports 8080/8443 and a self-signed cert): healthz reachable, `/metrics` not reachable from outside, relayed transfer at the 1.25 MB/s cap (9.7 Mbit/s down, 9.5 up). Let's Encrypt is untested: it needs ports 80/443, so root.
### T23. Run end-to-end tests in CI

- **Description:** Rust integration tests that start a relay, `voidwire serve`
  and `voidwire connect` as processes and move data. Port the spike's Docker
  NAT lab to an opt-in workflow (`workflow_dispatch`).
- **Requirements:** R7, R13. **Design:** Implementation plan.
- **Acceptance:** The process-level e2e runs on every push. The lab workflow
  reproduces the spike's matrix: cone/cone direct, symmetric relayed, the
  leak test and the 40-candidate case, and T16's server renumber (direct
  again within 10 s).
- **Depends on:** T19, T22. **Estimate:** M. **Status:** done

### T24. Rewrite the docs for v2

- **Description:** README, `docs/cli.md`, `docs/how-it-works.md`,
  `docs/security-model.md`, `docs/relays.md` and CHANGELOG for v2, with the
  unslop pass. `docs/library.md` goes away.
- **Requirements:** R10, R11, R13. **Design:** all.
- **Acceptance:** Every command and flag in the CLI has a doc entry. The
  security model lists what each party learns, from the design's table.
  Mermaid diagrams render.
- **Depends on:** T18, T19, T22. **Estimate:** M. **Status:** done

### T25. Ship binaries and installers

- **Description:** A release workflow building static binaries for Linux
  (x86_64 and aarch64, musl) and macOS (arm64 and x86_64) with checksums; a
  Homebrew tap formula; a Docker image; the npm package as a small installer
  for the binary. Mark 0.1 deprecated on npm.
- **Requirements:** R13. **Design:** Compatibility and migration.
- **Acceptance:** A tag on the branch produces all artifacts. `npm i -g
  voidwire` and `brew install` both give a working `voidwire --version`, which
  reports 0.2.0. (The TypeScript sources, `@getpaseo/*` dependencies and Node
  CI were removed ahead of the release, and NOTICE updated.)
- **Depends on:** T23, T24, T27, T28, T29, T30. **Estimate:** L. **Status:** in-progress. Ship: GitHub release binaries, Homebrew tap, Docker image on GHCR, npm installer, deprecate 0.1. Merge into main at release (one squashed commit, as for 0.1).

### T26. File the iroh upstream issue

- **Description:** One issue covering the spike's findings: hold NAT
  traversal until `after_handshake` accepts, a filter for local candidates,
  and the 32-candidate cap dropping public addresses.
- **Requirements:** R3, R8. **Design:** Open questions 1 and 2.
- **Acceptance:** The issue is filed, with the lab steps to reproduce, and
  linked from the design doc.
- **Depends on:** none. **Estimate:** S. **Status:** done, not posted. The findings already have upstream threads (n0-computer/iroh#3535 for holding NAT traversal, #4399 and PR #4397 for a candidate filter); the 32-candidate cap has none. Drafts for all three were written; the user chose not to post them for now.
### T27. Re-pair from a new link and pick up its relays

- **Description:** `connect <link>` reuses a saved pairing for the same server
  and tunnel. If that pairing is refused (revoked), enroll with the new link
  and replace it. A saved pairing also takes the relays of a newer link.
- **Requirements:** R1, R2. **Design:** Enrollment, devices and revocation.
- **Acceptance:** A revoked device pairs again from the same client home with
  a new link. A link with a different relay list updates the saved pairing.
  An old, used link with a working pairing still connects without enrolling.
- **Depends on:** T19. **Estimate:** S. **Status:** done

### T28. Apply changed caps to live tunnels

- **Description:** The server updates a tunnel's buckets when the store
  changes, not only when the next connection says hello.
- **Requirements:** R6. **Design:** Bandwidth caps.
- **Acceptance:** `serve --port N --name T --bandwidth R` while a tunnel is
  busy changes its rate within 2 s, with no new connection.
- **Depends on:** T12. **Estimate:** S. **Status:** done

### T29. Pass serve's privacy flags through `service`

- **Description:** `voidwire service` takes `--relay-only`, `--bind` and
  `--portmap` and puts them in the unit's command line.
- **Requirements:** R8, R10. **Design:** Paths and privacy.
- **Acceptance:** Snapshot tests show the flags in both unit formats, and
  nothing when they're not given.
- **Depends on:** T20. **Estimate:** S. **Status:** done

### T30. Update CONTRIBUTING and SECURITY for v2

- **Description:** Development setup, tests (cargo, the NAT lab) and the
  security-sensitive areas for the Rust code.
- **Requirements:** R13. **Design:** Implementation plan.
- **Acceptance:** No 0.1-only instructions remain, except where marked as
  0.1. Unslop scanners pass.
- **Depends on:** T24. **Estimate:** S. **Status:** done

## Not in this phase

- Key rotation (`rotate-key` with the 7-day `moved` grace period): waits on
  open question 7.
- Public relay hardening (per-IP limits, traffic guard): its own plan.
- Relay access tokens and n0's relays: open questions 5 and 6.
- The real-world direct rate and IPv6: open questions 3 and 4. T19's `probe`
  is the tool to measure them.
- The iOS app.

## Dependency graph

| Task | Depends on | Blocks | Estimate | Layer |
|---|---|---|---|---|
| T1 | none | T2, T3, T4, T5, T6, T7, T9, T11, T22 | S | infra |
| T2 | T1 | T14, T17 | S | core |
| T3 | T1 | T10, T14 | S | core |
| T4 | T1 | T8, T21 | M | data |
| T5 | T1 | T12 | S | core |
| T6 | T1 | T17 | S | core |
| T7 | T1 | T8, T16 | M | core |
| T8 | T4, T7 | T10 | M | server |
| T9 | T1 | T10 | S | core |
| T10 | T3, T8, T9 | T12, T13, T14, T16, T18 | L | server |
| T11 | T1 | T12 | S | core |
| T12 | T5, T10, T11 | T15 | M | server |
| T13 | T10 | T18 | S | server |
| T14 | T2, T3, T10 | T15 | M | client |
| T15 | T12, T14 | T19 | M | client |
| T16 | T7, T10 | none | M | server |
| T17 | T2, T6 | T18, T19 | S | cli |
| T18 | T10, T13, T17 | T19, T20, T21, T24 | L | cli |
| T19 | T15, T17, T18 | T23, T24 | M | cli |
| T20 | T18 | none | S | cli |
| T21 | T4, T18 | none | S | cli |
| T22 | T1 | T23, T24 | M | infra |
| T23 | T19, T22 | T25 | M | e2e |
| T24 | T18, T19, T22 | T25 | M | docs |
| T25 | T23, T24, T27-T30 | none | L | infra |
| T26 | none | none | S | docs |
| T27 | T19 | none | S | client |
| T28 | T12 | none | S | server |
| T29 | T20 | none | S | cli |
| T30 | T24 | none | S | docs |

## Parallel workgroups

| Gate | Parallel tasks (no shared files) |
|---|---|
| Start | `T1` (`Cargo.toml`, `crates/*/Cargo.toml`, `.github/workflows/ci.yml`) ∥ `T26` (no repo files) |
| After **T1** | `T2` (`link.rs`) ∥ `T3` (`enroll.rs`) ∥ `T4` (`store.rs`) ∥ `T5` (`target.rs`) ∥ `T6` (`home.rs`) ∥ `T7` (`endpoint.rs`) ∥ `T9` (`control.rs`) ∥ `T11` (`bandwidth.rs`) ∥ `T22` (`deploy/iroh-relay/`) |
| After **T4, T7** | `T8` (`admission.rs`) |
| After **T2, T6** | `T17` (`crates/voidwire/src/relay_choice.rs`) |
| After **T3, T8, T9** | `T10` (`server.rs`) |
| After **T10** | `T12` (`streams.rs`) ∥ `T13` (`revoke.rs`, call site in `server.rs`) ∥ `T14` (`client.rs`, `pairings.rs`) |
| After **T13** | `T16` (`netchange.rs`, endpoint rebuild in `server.rs`) |
| After **T12, T14** | `T15` (`listener.rs`) |
| After **T13, T17** | `T18` (`crates/voidwire/src/cmd/server.rs`) |
| After **T15, T18** | `T19` (`crates/voidwire/src/cmd/client.rs`) |
| After **T18** | `T20` (`service.rs`) ∥ `T21` (`migrate.rs`); both add one command to the CLI's command list, a one-line merge |
| After **T18, T19, T22** | `T23` (`crates/voidwire/tests/`, `.github/workflows/nat-lab.yml`) ∥ `T24` (`README.md`, `docs/`) |
| After **T23, T24** | `T27` (`client.rs`, `client_commands.rs`) ∥ `T28` (`server.rs`) ∥ `T29` (`service.rs`) ∥ `T30` (`CONTRIBUTING.md`, `SECURITY.md`) |
| After **T27 to T30** | `T25` (`.github/workflows/release.yml`, `package.json`, `Formula/`) |

T10 leaves the integration points the next gate needs: `TunnelCtx`, a
`streams::serve_stream` stub that T12 fills in, and a registry of live
connections by client key for T13. T13 and T16 both edit `server.rs`, so T16
waits for T13.

## Critical paths

1. **T1 → T7 → T8 → T10 → T12 → T15 → T19 → T23 → T25** (S + M + M + L + M + M
   + M + M + L, about 11 days). This is where wall-clock time lives.
2. **T1 → T4 → T8**, joining path 1 at T8 (S + M).
3. **T10 → T13 → T18 → T24 → T25** (S + L + M after T10, about 3.5 days
   against path 1's 4), so it has about half a day of slack.

Everything else runs alongside: T2, T3, T5, T6, T9, T11, T17, T22 and T26 can
all finish before T10 needs them.
