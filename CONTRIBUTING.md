# Contributing to voidwire

Thanks for helping. Bug reports, fixes, docs and tests are all welcome. For a
larger change (protocol, crypto, CLI shape), please open an issue first so we
can agree on the approach.

This is voidwire 0.2, a rewrite in Rust on [iroh](https://iroh.computer). The
design is in [docs/protocol-v2.md](docs/protocol-v2.md). The 0.1 TypeScript
code is gone; it lives on at the `v0.1.0` and `v0.1.1` tags.

## Development setup

You need the current stable Rust toolchain, which is what CI uses, with
`rustfmt` and `clippy`.

```sh
git clone https://github.com/taha-svc/voidwire && cd voidwire
cargo build --workspace
cargo run -p voidwire -- --help      # or install it: cargo install --locked --path crates/voidwire
```

CI runs these three on Linux and macOS. Run them before you push:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`crates/voidwire-core` is the library: links, enrollment, the store,
admission, the server and client, and the data streams. `crates/voidwire` is
the CLI, with the `voidwire` and `vw` binaries. `spikes/iroh-tcp` is the iroh
spike. It sits outside the workspace, and the NAT lab uses its test tools.

## Tests

`cargo test --workspace` doesn't use the network outside your machine. The
integration tests start an in-process iroh relay (iroh's `test-utils`), and
the CLI tests run the built `voidwire` binary, with such a relay where a test
needs one.

Unit tests in the source files cover link parsing, the enrollment key
derivation and `enroll` signatures, the control frames, the target policy,
the token buckets and relay choice. The enrollment vectors come from
`openssl`, not from this code, so a changed derivation can't pass by
construction.

The tests in `crates/voidwire-core/tests` are named after the module they
test:

| File | Covers |
| --- | --- |
| `store.rs` | WAL mode and schema version, tunnels, enrollments, devices and the audit log, `data_version` after another connection commits, two connections racing to consume one enrollment, and a store file that never holds a link code |
| `admission.rs` | which keys the `after_handshake` hook lets in, expired and consumed enrollment keys, a revoke or new link from another store handle seen within 2 s, and a stranger rejected with code 1 who learns no server IP |
| `server.rs` | enroll then hello, each `auth_failed` case, the hello timeout, protocol errors, the cap on pending connections, and shutdown |
| `client.rs` | the pairing store (`pairings.json`, mode 0600, concurrent saves) and enrolling with a link |
| `streams.rs` | TCP over QUIC streams: half-close, resets and their codes, bandwidth caps each way, and 200 parallel streams |
| `listener.rs` | the client's local listener, a reconnect after a server restart, and 100 parallel connections |
| `endpoint.rs` | the 0.2 transport settings, and the addresses `--relay-only` and `--bind primary` advertise |
| `netchange.rs` | when a `--bind primary` endpoint rebuilds, and that the server id still works after a rebuild |
| `revoke.rs` | a revoke from another handle closes the live device, and its reconnect is refused |
| `home.rs` | the server key (two processes creating it end with one key; mode 0600), the error for a second lock holder, and taking over a stale lock from a dead process |

`crates/voidwire/tests` runs the binary: the server commands, the client
commands, `service`, `migrate` (on a 0.1.1 home in `tests/fixtures`) and
`VOIDWIRE_RELAY_CA`. `e2e.rs` starts `voidwire serve` and `voidwire connect`
as processes, moves 32 MiB and then 4 connections at once through the tunnel,
kills `serve`, and checks that the tunnel works again after a restart.

### The NAT lab

`lab/lab.sh` runs the release `voidwire` binary in Docker: two LANs, each
behind its own NAT router, and the iroh-relay image pinned in
`deploy/iroh-relay` with a certificate from the lab's own CA. It needs a Linux
host with Docker and `openssl`, and the containers get `NET_ADMIN`, so it isn't
part of `cargo test` or the CI jobs that run on every push.

```sh
timeout 1800 lab/lab.sh run
```

`run` builds the binaries and the image, then prints a PASS or FAIL line for
each scenario:

- A stranger who knows the server id and the relay connects with ALPN
  `voidwire/2`. It is refused, learns no server IP, and sees no UDP from the
  server's NAT.
- Cone NATs on both sides: three probes, all direct.
- The server's LAN address changes: a probe is direct again within 10 s.
- Symmetric NATs on both sides: the probe reports relay, and 8 MiB goes each
  way through `voidwire connect`.
- 40 extra server addresses that sort first: still direct with
  `--bind primary`.

On GitHub, start the **NAT lab** workflow (`.github/workflows/nat-lab.yml`)
from the Actions tab; it runs only when started by hand. Run the lab when you
change the endpoint settings, admission, or the endpoint rebuild on network
changes. To look around by hand, run `lab/lab.sh build` once, then
`lab/lab.sh up symmetric cone`, `lab/lab.sh probe` and `lab/lab.sh down`.

### Fix bugs test-first

Add a test that fails, then make it pass. Tests go through public interfaces
(the `voidwire` binary and the public API of `voidwire_core`) rather than
private fields. Give every wait a timeout, so a broken test fails instead of
hanging.

## Changes to security-sensitive code

These areas need tests that show the failure a change prevents:

- **Enrollment keys and signatures** (`enroll.rs`): the HKDF derivation from
  the link code and the server id, and the bytes an `enroll` signature
  covers. Both ends have to agree on them, so a change to either is a
  protocol change.
- **Admission** (`admission.rs`): the `after_handshake` hook decides from
  keys held in memory and never awaits disk or network. A slower rejection
  lets a stranger with the server id learn the server's addresses; see
  [the security model](docs/security-model.md#admission-and-the-address-leak).
  The control stream in `server.rs` gives every refusal the same
  `auth_failed`.
- **The store** (`store.rs`): it holds the enrollment public key, never the
  code, and consumes an enrollment and pins the device key in one
  transaction.
- **Key files**: `server.key` (`home.rs`) and `pairings.json`
  (`pairings.rs`) are mode 0600 in a 0700 home, and are written so that no
  reader sees half a file.
- **The target policy** (`target.rs`): the server dials only the loopback or
  private target registered for a tunnel, and refuses link-local and cloud
  metadata addresses.

Don't add new cryptographic primitives; use iroh's keys and TLS, and the
`hkdf` and `sha2` crates the workspace already has. New runtime dependencies
need a reason in the pull request.

## Pull requests

- Keep each pull request to one change, with a clear description of why.
- Run `cargo fmt`, `cargo clippy` and `cargo test` as above before pushing.
- Add an entry under "Unreleased" in `CHANGELOG.md` for user-visible changes.

By contributing, you agree that your contributions are licensed under the
Apache License 2.0, the same license as the project (see `LICENSE`).

## Releasing

Releases publish themselves when a new version lands on `main`. Work for the
next release collects on the `next` branch (with a draft pull request into
`main`); `main` keeps one squashed commit per release.

1. On `next`, set `version` in `[workspace.package]` in `Cargo.toml`, run
   `cargo build` so `Cargo.lock` follows, and give the "Unreleased" entries in
   `CHANGELOG.md` a `## [<version>] - <date>` heading.
2. Squash-merge `next` into `main` (the pull request's "Squash and merge"
   button does it).

`.github/workflows/release.yml` runs on every push to `main`. If the workspace
version already has a `v<version>` tag, it stops there. If not, and the
CHANGELOG has the version's heading, it:

- builds static (musl) binaries for x86_64 and aarch64 Linux and both macOS
  targets, and checks each runnable one prints the version
- tags the commit `v<version>` and makes the GitHub release, with the
  CHANGELOG section as the notes and these assets:
  - `voidwire-<version>-<target>.tar.gz`: `voidwire`, `vw`, `LICENSE`,
    `NOTICE` and `README.md` in a `voidwire-<version>-<target>/` directory,
    every entry owned by uid 0 and gid 0
  - `SHA256SUMS` for the four tarballs
  - `voidwire.rb`, the Homebrew formula from `scripts/homebrew-formula.sh`
  - `voidwire-<version>.tgz`, the npm package from `npm/prepare.mjs` and
    `npm pack`
- pushes `ghcr.io/taha-svc/voidwire:<version>` and `:latest` (linux/amd64 and
  linux/arm64), built by the root `Dockerfile` from the two Linux binaries
- publishes the npm package with npm's trusted publishing: npm accepts the
  workflow's OIDC token, so the repository holds no npm token
- pushes the formula to `taha-svc/homebrew-voidwire` with the
  `HOMEBREW_TAP_DEPLOY_KEY` secret, a deploy key with write access to the tap
  repository only

Each publish step skips what is already published. If a step fails, re-run
the failed jobs, or run the workflow by hand on `main` (Actions, Release, Run
workflow): a tag that points at the current commit counts as unfinished. A
run on any other branch or tag releases nothing.

The jobs that publish or hold publish credentials (`release`, `image`, `npm`
and `homebrew`) run in the `release` environment. One-time setup, already
done for this repository:

- The environment: Settings, Environments, a `release` environment whose
  deployment branches and tags are "Selected branches and tags" with the one
  branch rule `main`. GitHub then refuses those jobs on any other ref, even
  when a branch's copy of `release.yml` drops its main-only check.
- Homebrew: an SSH key pair, the public half added to
  `taha-svc/homebrew-voidwire` as a deploy key with write access, the private
  half stored as the `HOMEBREW_TAP_DEPLOY_KEY` secret of the `release`
  environment. There is no repository secret of that name: workflows on any
  branch can read repository secrets.
- npm: a trusted publisher for `release.yml` in the `release` environment,
  `npm trust github voidwire --file release.yml --repo taha-svc/voidwire
  --env release --allow-publish` (or the package's Trusted Publisher settings
  on npmjs.com, with environment `release`). npm keeps one trusted publisher
  per package; to replace it, find its id with `npm trust list voidwire` and
  remove it with `npm trust revoke voidwire --id <id>` first.
