# Relays

You choose the relay; voidwire never picks one. `serve` takes `--relay`, then
`$VOIDWIRE_RELAY`, then the relay saved in the home, then asks in a terminal;
otherwise it stops and explains. `deploy/relay/` runs Paseo's open-source relay
behind Caddy with TLS. Paseo's public relay is only an explicit `--relay paseo`
for short tests (see below).

## Running your own relay

[`deploy/relay/`](../deploy/relay/README.md) has the Docker Compose setup, the TLS
modes and how to upgrade the pinned relay image.

## Trying it on Paseo's public relay

For a quick test without running a relay, `--relay paseo` uses
`relay.paseo.sh`. That relay is Paseo's free service, run for Paseo clients:
its [terms](https://paseo.sh/terms) call it "an optional service that connects
Paseo clients to your daemon", subject to "reasonable and fair use". voidwire is
not affiliated with Paseo, so it keeps this to short, attended tests:

- `serve` uses it only from a terminal, and prints a notice every time. It is
  refused under systemd, launchd, Docker in the background or `nohup`, even if
  an earlier session saved it.
- `voidwire service` never installs a server on it.
- `connect` uses one relay channel on it, whatever `--channels` says.
- voidwire's own tests never use it unless asked (`pnpm test:e2e:paseo`).

The relay address formats are listed under Options in the [CLI reference](cli.md#options).
