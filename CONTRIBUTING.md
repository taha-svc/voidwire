# Contributing to voidwire

Thanks for helping. Bug reports, fixes, docs and tests are all welcome. For a
larger change (protocol, crypto, CLI shape), please open an issue first so we
can agree on the approach.

## Development setup

```sh
git clone https://github.com/taha-svc/voidwire && cd voidwire
corepack enable              # uses the pnpm version pinned in package.json
pnpm install
pnpm typecheck
pnpm test
```

pnpm 11 itself needs Node.js 22.13 or newer; voidwire runs on Node.js 20 and
newer, and CI tests both 20 and 22.

## Tests

- `pnpm test` runs the unit and local tests. They start an in-process relay
  and never use the network outside your machine.
- `pnpm test:e2e` runs the end-to-end suite against the Paseo relay image
  pinned in `deploy/relay/docker-compose.yml` (needs Docker).
- `pnpm test:e2e:paseo` uses Paseo's public relay. It's a free service run for
  Paseo clients; please don't run it routinely or in CI.

Fix bugs test-first: add a test that fails, then make it pass. Tests go through
public interfaces (the CLI, `VoidwireServer`, `listen`, `openTunnelWire`,
`TunnelSession`) rather than private fields.

## Changes to security-sensitive code

Changes to the handshake, signed bytes, enrollment codes, key storage,
flow control or the target policy need tests that show the failure they
prevent. Don't add new cryptographic primitives; use `@noble` or Paseo's
channel. New runtime dependencies need a reason in the pull request.

## Pull requests

- Keep each pull request to one change, with a clear description of why.
- Run `pnpm typecheck` and `pnpm test` before pushing.
- Add an entry under "Unreleased" in `CHANGELOG.md` for user-visible changes.

By contributing, you agree that your contributions are licensed under the
Apache License 2.0, the same license as the project (see `LICENSE`).
