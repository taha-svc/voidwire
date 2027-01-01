# Server key rotation

Status: implemented — resolves open question 7 in
[protocol-v2.md](protocol-v2.md#key-rotation).

## Why and threat model

In protocol v2, the server's Ed25519 key in `server.key` is both its identity
and its route: every pairing link and client pairing names the public key. There
are two distinct reasons to replace it:

- **Leaked server ID or routine rotation.** `server.key` is still secret; only
  the public endpoint ID leaked (through an old link, logs, or relay metadata).
  Keep the old key alive in a bounded grace period (default `7d`) so pinned
  devices migrate automatically via `moved`, while unused pairing links are
  cancelled at once.
- **Compromised `server.key` (or full server home compromise).** Anyone holding
  the old secret key can impersonate the old endpoint and send a malicious
  `moved` message redirecting unmigrated clients to a server they control. Use
  immediate cutover (`--grace 0` / `--grace off`) so no grace endpoint runs and
  `server.key.old` is deleted immediately. Combine with `--revoke-devices` to
  also unpin every device across every tunnel; every device then needs a new
  pairing link.

### Who learns what during the grace period

| Party | Result on the grace endpoint |
| --- | --- |
| Stranger with old server ID or cancelled link | Rejected in `after_handshake` (code `1`). The grace endpoint is always `relay_only: true`, so it leaks no IP address even if iroh's `register_connection` race is lost. Never learns the new server ID. |
| Revoked device | Rejected in `after_handshake` (code `1`) via the shared live `Admission` state. Never learns the new server ID. |
| Pinned device naming a wrong tunnel or protocol version | Gets `auth_failed` (code `1`). Never learns the new server ID. |
| Pinned device sending `hello` for its own tunnel | Receives `moved` with the new server ID and relays, closes with code `5`, connects to the new server ID, and saves the updated pairing only after the new server answers `ready`. |

Because the grace endpoint is always `relay_only: true`, it never advertises IP
candidates or sends hole-punch packets regardless of whether `serve` uses
`--bind primary`, `--bind all`, or `--relay-only`.

## Goals and non-goals

Goals:

- Hot rotation on a running `serve` within about 1–2 s without restarting the
  process, plus offline rotation when `serve` is stopped.
- Automatic migration for both live-connected and offline pinned devices
  during the grace window.
- Zero IP-leak exposure on the old endpoint (`relay_only: true`).
- Crash-safe atomic key files and SQLite state, with proper locking against
  concurrent `link` calls.
- Immediate cutover (`--grace 0`), early termination (`--end-grace`), and
  optional full device revocation (`--revoke-devices`).
- Clear visibility in `status` and `audit`.

Non-goals:

- Multi-generation redirect chains. At most one `server.key.old` slot exists at
  a time.
- Rotating client pairing keys. Clients already get a fresh key per pairing via
  `revoke` and a new `link`.
- Pruning orphaned entries from a client's `pairings.json` after an expired or
  zero-grace rotation (see [Decisions](#decisions)).

## CLI surface

```text
voidwire rotate-key [--grace DURATION] [--end-grace] [--revoke-devices]
```

| Flag | Meaning |
| --- | --- |
| `--grace DURATION` | Keep the old key serving `moved` redirects for this long. Default `7d`. Accepts `<N>s`, `<N>m`, `<N>h`, `<N>d`, plain integer seconds, or `0`, `off`, `none` for immediate cutover. Non-zero range: `1s` to `90d`. Conflicts with `--end-grace`. |
| `--end-grace` | End an active grace period early, remove `server.key.old`, and record `grace_ended` without minting another key. |
| `--revoke-devices` | Unpin every device across every tunnel in the same transaction. Requires `--grace 0`, `off`, or `none`. Conflicts with `--end-grace`. |

### Preconditions

`rotate-key` requires an initialized home with both `store.sqlite` and
`server.key`. If `store.sqlite` is missing it fails with `no state at <path>;
run voidwire serve first`; if `server.key` is missing it fails with `no server
key at <path>`. It never silently creates a key. It works whether `serve` is
running or stopped.

### Output examples

Rotation with grace:

```text
server key rotated: <old_id> -> <new_id>
grace key active until 2027-01-07T00:00:00Z (7d)
cancelled 2 unused pairing link(s)
a running serve picks this up within a couple of seconds
```

If an earlier grace key was still active when rotating again, `rotate-key` adds
`previous grace key <prev_old> was replaced; devices still on it need a new link`.

Immediate cutover with `--grace 0 --revoke-devices`:

```text
server key rotated: <old_id> -> <new_id>
old key removed immediately (no grace period)
cancelled 2 unused pairing link(s)
revoked 3 device(s) across all tunnels; every device needs a new link
a running serve picks this up within a couple of seconds
```

Without `--revoke-devices`, it prints ``every device needs a new link from
`voidwire link` `` (their old pins stay in the store, so they just cannot reach
the server via the old ID).

Ending grace early with `--end-grace`:

```text
grace period ended; removed old key <old_id>
a running serve stops the old endpoint within a couple of seconds
```

If no grace period is active, `--end-grace` succeeds and prints:

```text
no active grace period
```

### Integration with existing commands

- **`voidwire status`**: when a grace period is active (`grace_until > now`),
  prints a line directly under `server id`:

  ```text
  server id   <new_id>
  grace key   <old_id> (until 2027-01-07T00:00:00Z)
  ```

  When no grace period is active, `status` output is unchanged.
- **`voidwire audit`**: adds two server-wide events (`tunnel = NULL`):
  - `key_rotated`: `detail = "old=<old_id> new=<new_id> grace=<secs>s|none"`
    (plus ` revoked=<n>` when `--revoke-devices` is set).
  - `grace_ended`: `detail = "old=<old_id>"`.
- **`voidwire service`**: unaffected. Generated systemd units and launchd
  LaunchAgents run `voidwire serve --home <home>` and need no edits or manual
  restart.

## On-disk layout, store schema v2, and locking

### Files in the server home

| File | Mode | Contents |
| --- | --- | --- |
| `server.key` | `0600` | Active 32-byte Ed25519 secret key. |
| `server.key.old` | `0600` | Previous 32-byte secret key. Present only during an active grace period; removed on expiry, `--end-grace`, `--grace 0`, or on the next `serve` startup if already expired. |
| `key.lock` | `0600` | Advisory lock serializing `rotate-key` and expired-key cleanup (exclusive) against `link` (shared). Separate from `server.lock`, which `serve` holds while running. |

### SQLite schema v2

`SCHEMA_VERSION` moves from `1` to `2` with an additive migration when opening a
version-1 store. Opening a store with `user_version > 2` returns an error
instead of running against an unknown schema.

```sql
CREATE TABLE key_rotation (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    old_public_key BLOB,
    new_public_key BLOB NOT NULL,
    rotated_at INTEGER NOT NULL,
    grace_until INTEGER
);
```

`store.sqlite` continues to store public keys only and never any secret key
material, keeping the invariant in
[security-model.md](security-model.md#keys-on-disk). `append_audit` widens its
`tunnel` parameter from `&str` to `Option<&str>` so server-wide rotation events
record `NULL` for `tunnel`.

Store methods added for rotation:

- `record_key_rotation(old_public_key, new_public_key, grace_until,
  revoke_devices)`: single `IMMEDIATE` transaction that runs `DELETE FROM
  enrollments WHERE used_at IS NULL`, optionally `DELETE FROM devices`, upserts
  the singleton `key_rotation` row, and appends `key_rotated` to `audit`.
  Returns the counts of cancelled enrollments and revoked devices.
- `end_key_rotation_grace()`: clears `old_public_key` and `grace_until` in
  `key_rotation` and appends `grace_ended` to `audit` if a grace period was
  active.
- `key_rotation()`: reads the singleton row, if any.

### Crash-safe rotation steps

`rotate-key` performs these steps while holding an exclusive lock on `key.lock`:

1. Read the current `server.key` (fail if missing or not 32 bytes).
2. Generate `new_key`.
3. If grace > 0: write `old_key` to a unique `create_new` temp file (mode
   `0600`), call `sync_all`, and atomically `rename` it to `server.key.old`.
4. Write `new_key` to a unique `create_new` temp file (mode `0600`), call
   `sync_all`, and atomically `rename` it to `server.key`. Issue a best-effort
   `sync_all` on the parent home directory.
5. If grace == 0: remove `server.key.old` (ignoring `NotFound`).
6. Commit one SQLite `IMMEDIATE` transaction via `record_key_rotation`
   (cancelling unused enrollments, optionally revoking devices, upserting
   `key_rotation`, and appending `key_rotated`). This commit bumps `PRAGMA
   data_version`, waking the running server.
7. Release `key.lock`.

`--end-grace` also takes exclusive `key.lock`, reads `key_rotation`, calls
`remove_old_server_key_if_matches(home, old_public_key)`, and calls
`end_key_rotation_grace()`.

### Concurrency and race analysis

- **`link` vs `rotate-key`**: `voidwire link` (and `serve --link`) holds a
  shared lock on `key.lock` across reading `server.key` and inserting the
  enrollment row. A link minted for `old_key` finishes before step 6 cancels
  unused enrollments; a link minted for `new_key` starts only after step 6 and
  is never accidentally cancelled.
- **No deadlock with `serve`**: `serve` never acquires `key.lock` while holding
  a SQLite lock or mutex.
- **Consistent key pairing on disk**: because every `rename` finishes before the
  SQLite commit, `serve` checks `active_key.public() == rotation.new_public_key`
  and (when grace is active) `old_key.public() == rotation.old_public_key`
  before binding. If back-to-back rotations are in flight, it logs and retries
  on the next poll instead of binding mismatched keys.
- **Grace expiry vs a second rotation**: the expiry timer deletes
  `server.key.old` via `remove_old_server_key_if_matches(home, expected_old_id)`
  under exclusive `key.lock`, so a timer from an older rotation can never unlink
  a newer rotation's `server.key.old`.

## Wire protocol (`moved` and close code `5`)

Both primitives are already reserved in `crates/voidwire-core/src/control.rs`:

- Message:

  ```json
  {"type": "moved", "server": "<64 lowercase hex>", "relays": [...]}
  ```

- Connection close code: `CLOSE_MOVED = 5` (reason `b"moved"`).

This change tightens `ControlMessage::Moved.relays` from
`Vec<serde_json::Value>` to `Vec<RelayEntry>` using a shared
`pub(crate) mod wire_relays` helper extracted from `link.rs`. Each entry
serializes as a plain URL string for default QUIC port `7842` or
`{"url": "...", "quic": <port>}` otherwise, matching the link format. Parsing
rejects an empty relay list and any non-local `http://` relay URL.

```mermaid
sequenceDiagram
  participant Op as rotate-key
  participant S as Running serve
  participant C as Client (live or offline)
  Op->>S: Rotate key files, commit key_rotation + audit
  S->>S: data_version change: bind new primary, await online
  S-->>C: Close old primary connections with code 5 (moved)
  S->>S: Close old primary endpoint
  S->>S: Bind relay-only grace endpoint on old key
  C->>S: Connect to old ID with pinned key, hello {v: 2, tunnel}
  S-->>C: moved {server: new_id, relays}, close code 5
  C->>S: Connect to new_id, hello {v: 2, tunnel}
  S-->>C: ready {v: 2, tunnel, bandwidth, max_streams}
  C->>C: Atomically migrate pairings.json (old_id -> new_id)
```

Live-connected clients see `CLOSE_MOVED` immediately and dial the old ID to
receive the `moved` frame; offline clients hit the grace endpoint on their next
`connect` or `probe`. Both paths finish by verifying `ready` from the new
server before touching `pairings.json`.

## Server lifecycle (`voidwire-core`)

### `DevicesOnlyAdmission`

`Admission` gains `devices_only()`, returning a `DevicesOnlyAdmission` handle
that shares the same `Arc<Inner>` key map. Its `after_handshake` hook accepts
only `Admitted::Device` and rejects enrollment keys, revoked devices, and
unknown keys immediately with `CLOSE_AUTH_FAILED` (code `1`), without awaiting
disk or network.

### Grace endpoint behavior

The grace endpoint runs with:

- `secret_key = server.key.old`
- `relay_only: true` (always, regardless of the primary endpoint's flags)
- `portmap: false`
- the server's `relays` and `ca_tls_config`
- `DevicesOnlyAdmission`

On each accepted connection it enforces `MAX_PENDING` and `hello_timeout`,
resets any data stream opened early (`RESET_TUNNEL_CLOSING`), and expects
`ControlMessage::Hello { v: 2, tunnel }` where the caller's key is pinned to
`tunnel` and `tunnel` still exists in the store. Otherwise it replies with
`error { code: "auth_failed" }` and closes with code `1`.

On a valid `hello`, it writes `ControlMessage::Moved { server: new_id, relays }`,
calls `send.finish()`, waits up to `hello_timeout` on `send.stopped()` so the
frame flushes, and closes with `CLOSE_MOVED` (code `5`, reason `b"moved"`).

### `ServerOptions` and per-endpoint isolation

- `ServerOptions` adds `relay_entries: Option<Vec<RelayEntry>>`. When `None`,
  it derives entries from `RelayMap` (`relay_entries(&RelayMap)` in `link.rs`);
  `serve` passes `Some(relays.clone())` so the `moved` frame keeps the exact
  relay order from `--relay` / `$VOIDWIRE_RELAY` / saved relays.
- `accept_loop` and `serve_connection` take the owning endpoint's `id`, so
  `verify_enroll` always checks against the endpoint that accepted the
  connection.
- `live` connections are tracked per endpoint rather than globally, so closing
  an old endpoint never closes connections already established on the new one.

### Cold start (`Server::spawn`)

On startup, `Server::spawn` reads `key_rotation`:

- If `grace_until > now` and `server.key.old` exists with a public key matching
  `old_public_key`, it binds the relay-only grace endpoint and schedules its
  expiry timer.
- If `grace_until` has passed (or was cleared), it removes any stale
  `server.key.old` via `remove_old_server_key_if_matches` and leaves only the
  primary endpoint running.

### Hot rotation in the store watcher

The existing 500 ms `watch_caps` loop (or sibling store watcher) also watches
`key_rotation` changes when `PRAGMA data_version` advances. All rotations,
`--end-grace` stops, `--bind primary` rebuilds, and `shutdown` serialize on the
`shared.rebuild` async mutex, and `Mutex<Store>` is never held across an
`.await`.

On a new rotation:

1. Refresh `admission` immediately (picks up cancelled enrollments and, under
   `--revoke-devices`, cleared devices).
2. Read and verify `server.key` (and `server.key.old` when grace is active)
   against `key_rotation`.
3. Update `EndpointOptions.secret_key` to the new key.
4. Bind the new primary endpoint and await `endpoint.online()` (bounded to 5 s)
   *before* closing old connections, so the new endpoint is already reachable on
   the relay when clients react to `moved`.
5. Swap the new endpoint in as the server's primary and start its `accept_loop`.
6. Stop any prior grace endpoint left over from an earlier rotation.
7. Close the old primary's live connections with `CLOSE_MOVED` if grace is
   active (else `CLOSE_SHUTTING_DOWN`), then await `old_primary.close().await`
   *before* binding the grace endpoint, so two endpoints never hold the same key
   on a relay at the same time.
8. If grace is active, bind the relay-only grace endpoint on `server.key.old`
   and start its expiry timer.

### Grace expiry, `--end-grace`, and shutdown

- **Expiry timer or `--end-grace`**: under `shared.rebuild`, close the grace
  endpoint (closing its live connections with `CLOSE_SHUTTING_DOWN`), then call
  `remove_old_server_key_if_matches(home, expected_old_id)`.
- **`Server::shutdown`**: close both the primary endpoint and any active grace
  endpoint with `CLOSE_SHUTTING_DOWN`. Keep `server.key.old` on disk so a
  restart during the grace period resumes it.

### Relay changes during grace

If the operator restarts `serve` with a new `--relay` while a grace period is
active, include the previous relay in the `--relay` list until the grace window
ends. Otherwise unmigrated clients will dial the previous relay and fail to
reach the grace endpoint.

## Client lifecycle (`voidwire-core` and CLI)

### Atomic pairing migration (`pairings.rs`)

Add `pairings::migrate(home, old_server, updated)` holding `pairings.lock` and
writing via the existing symlink-safe temp file + `sync_all` + `rename` path:

- Replaces `(old_server, updated.tunnel)` with `updated` in place, so bare
  tunnel names (`voidwire connect web`) do not become ambiguous after rotation.
- Also rewrites `server` and `relays` on sibling pairings in `pairings.json`
  that still point at `old_server`, unless a pairing for `(updated.server,
  sibling.tunnel)` already exists.

### Following `moved` (`client.rs`)

- `connect` follows at most one `Moved { server: new_server, relays }` hop. It
  rejects `new_server == old_server` or an empty relay list, closes the old
  endpoint *before* dialing `new_server`, and rejects a chained second `Moved`
  as `ClientError::Unexpected`.
- `connect_in(home, pairing, options)` performs `connect` and calls
  `pairings::migrate` *only after* `new_server` returns `Ready`. If connecting
  to `new_server` fails, `pairings.json` stays untouched so the client can
  retry on the next attempt.
- `enroll` reuses `connect_in` when a saved pairing already exists for
  `link.server` and `link.tunnel`, so an already-paired device given an old link
  still migrates during grace, while a fresh device given a cancelled link gets
  `ClientError::AuthFailed`.

### Proactive migration in `listener.rs`

Add `listen_in(home: Option<PathBuf>, pairing, local, options)`:

- Keeps `pairing` mutable inside `Shared`, updates it after a `Moved`
  migration, and exposes `server_id()` so the CLI can print the current server
  ID after initial connect.
- Persists migrations via `pairings::migrate` both on initial connect and on
  subsequent reconnects.
- Watches `conn.closed()`. When the close code is `CLOSE_MOVED` (and only
  `CLOSE_MOVED`), triggers a proactive reconnect with short backoff (~5 s) even
  when no local TCP traffic arrives. This lets idle `voidwire connect` sessions
  migrate right after `rotate-key` instead of risking expiry before the next
  local request.

### CLI updates (`client_commands.rs`)

- `connect` and `probe` call `listen_in` and `connect_in` with the client home.
- Stdout prints the post-migration server ID (`listening on ... (server ...)`
  and `ready: ... (server ...)`).
- When a pairing migrates, stderr logs a short notice naming the old and new
  short server IDs.

## Edge cases and failure modes

| Case | Behavior |
| --- | --- |
| Double rotation within grace | Second rotation overwrites `server.key.old` with the previous active key and replaces the grace endpoint. Devices from the first old key that never migrated need a new link; devices from the second old key migrate normally. |
| Crash between `rename` and SQLite commit | `server.key` is already rotated, `key_rotation` is not yet updated. Re-running `rotate-key` is safe once a new key is rotated; on `serve`, key-vs-store verification avoids binding a mismatched pair. |
| `link` racing with `rotate-key` | Shared vs exclusive `key.lock` strictly orders the two. Links minted before rotation are cancelled cleanly; links minted after use the new server ID and stay live. |
| Grace expiry racing with a second rotation | `remove_old_server_key_if_matches` holds exclusive `key.lock` and checks the file's public key against `expected_old_id`, so it never deletes the second rotation's `server.key.old`. |
| Client offline past grace expiry | Grace endpoint is gone and `server.key.old` is deleted. The client fails to reach the old ID; it must pair again with a new link (which replaces the saved entry once connected). |
| `Moved` redirect loop or unreachable new server | Client enforces `new_server != old_server`, at most 1 hop, and non-empty relays. If `new_server` fails to answer `Ready`, `pairings.json` is left untouched for retry. |
| Private CA (`VOIDWIRE_RELAY_CA`) | Grace endpoint inherits `ca_tls_config`, so it works with private-CA relays without extra flags. |
| `--relay-only` server or client | Works unchanged. The grace endpoint is always `relay_only: true` even when the primary server allows direct paths. |
| `voidwire service` | No unit or plist changes needed. `serve` handles rotation and grace resumption automatically. |

## Implementation and test plan

1. **`home.rs`**: add `load_server_key`, `load_old_server_key`,
   `rotate_server_key(home, keep_old)`,
   `remove_old_server_key_if_matches(home, expected_old)`, and
   `lock_key_exclusive` / `lock_key_shared` on `<home>/key.lock`. Tests in
   `tests/home.rs`: multi-process locking, `0600` modes under `umask 022`,
   symlink safety on temp files, and mismatched-key cleanup safety.
2. **`store.rs`**: bump `SCHEMA_VERSION` `1` → `2` with additive
   `key_rotation` migration, reject `user_version > 2`, make `append_audit` take
   `tunnel: Option<&str>`, and add `record_key_rotation`,
   `end_key_rotation_grace`, and `key_rotation`. Tests in `tests/store.rs`:
   v1 → v2 upgrade, cancellation of unused links, optional device revocation,
   audit rows, and no-secrets invariant.
3. **`link.rs` and `control.rs`**: extract `pub(crate) mod wire_relays` and
   `relay_entries(&RelayMap)`, change `ControlMessage::Moved.relays` to
   `Vec<RelayEntry>`. Tests: round-trip both relay shapes and reject empty
   lists and non-local `http://` URLs.
4. **`admission.rs` and `server.rs`**: add `DevicesOnlyAdmission`,
   `ServerOptions::relay_entries`, per-endpoint `id` and `live` tracking, cold
   grace resume and stale cleanup, hot rotation in the store watcher serialized
   on `shared.rebuild`, `CLOSE_MOVED` framing, and expiry timer. Tests in
   `tests/server.rs`: hot rotation, cold restart during grace, expiry,
   `--grace 0`, double rotation, and rejection of strangers, enrollments,
   revoked devices, and wrong tunnels on the grace endpoint.
5. **`pairings.rs`, `client.rs`, and `listener.rs`**: add `pairings::migrate`,
   `client::connect_in` with 1-hop `Moved` handling and post-`Ready`
   persistence, `enroll` reuse, and `listen_in` with proactive `CLOSE_MOVED`
   reconnect and `server_id()`. Tests in `tests/client.rs` and
   `tests/listener.rs`: happy-path migration, sibling tunnels, rejected
   self-redirect/chained `Moved`, failed new server leaves `pairings.json`
   unchanged, and idle listener migration.
6. **CLI (`lib.rs`, `server_commands.rs`, `client_commands.rs`)**: add
   `rotate-key`, hold shared `key.lock` in `link`, pass `relay_entries` in
   `serve`, show `grace key` in `status`, and wire `listen_in`/`connect_in` in
   `connect`/`probe`. Tests in `tests/server_commands.rs`,
   `tests/client_commands.rs`, and `tests/e2e.rs`: live `serve` + `connect`
   migrating across `rotate-key`, `status`, `audit`, `whoami`, `--grace 0`,
   `--end-grace`, and `--revoke-devices`.
7. **Docs**: update `docs/cli.md`, `docs/protocol-v2.md` (status, Key rotation,
   open question 7), `docs/security-model.md`, and `docs/how-it-works.md`.

Verification commands:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Decisions

1. **Sibling tunnel migration:** enabled — once `new_server` answers `ready`,
   `pairings::migrate` updates every pairing in `pairings.json` sharing
   `old_server` (unless `(new_server, sibling.tunnel)` already exists).
2. **CLI flags:** `--grace` (default `7d`, `0`/`off`/`none` for immediate
   cutover), `--end-grace`, and `--revoke-devices` (requires
   `--grace 0`/`off`/`none`), with no `--no-grace` alias.
3. **Orphaned client pairings:** out of scope for now (no `forget` command).
4. **Target branch:** implemented directly on `feat/default-relay-warning`.
