# Relays

voidwire 0.2 needs an [iroh-relay](https://github.com/n0-computer/iroh/tree/main/iroh-relay)
that both ends can reach. Peers set up each connection through it, and their
traffic stays on it when they can't go direct. It forwards encrypted QUIC
packets and never sees tunnel contents or keys.

By default, voidwire uses `https://relay.voidwire.dev/`. You can override it
with `--relay` or `$VOIDWIRE_RELAY`, or run your own relay (below). voidwire
doesn't use n0's public relays, and 0.1's relays don't work with voidwire 0.2
since 0.2 speaks iroh's relay protocol.

## Choosing a relay

`serve` and `service --install` take `--relay`, then `$VOIDWIRE_RELAY`, then
the relays saved in the home, then `https://relay.voidwire.dev/` after you
accept the risks of using the shared default relay (interactive prompt on
`serve`, or `--accept-default-relay` for non-interactive runs and
`service --install`).

Risks of using the default relay:

- **Metadata:** the relay operator sees endpoint IDs, both IP addresses,
  connection times, and packet timing/sizes for relayed traffic (never tunnel
  contents, which stay end-to-end encrypted).
- **Availability:** it is a best-effort shared service with no uptime guarantee
  and may rate-limit, delay, drop connections, or shut down at any time.
- **Alpha status:** voidwire 0.2 and the default relay have not had an
  independent security review.

Whatever you picked is saved in `<home>/relays`, so later starts keep using it.
The [CLI reference](cli.md#choosing-the-relay) has the details and the address
formats.

Several `--relay` flags (or commas in `$VOIDWIRE_RELAY`) give the server, and
so its links, a fallback list. Each client keeps the relays from the link it
paired with. A device paired before a relay change keeps the old list until
`connect` is given a link with the new one.

voidwire expects each relay's QUIC address discovery on UDP port 7842, the
iroh-relay default. The link format can name another port, but the CLI has no
flag for it.

## Running your own

[`deploy/iroh-relay/`](../deploy/iroh-relay/README.md) runs iroh-relay 1.7,
the version of the iroh crate voidwire uses, with Docker Compose. The image is
pinned by digest. The relay gets and renews its own Let's Encrypt certificate.

```sh
cd deploy/iroh-relay && cp .env.example .env   # set RELAY_HOSTNAME and RELAY_CONTACT
docker compose up -d
curl https://relay.example.com/healthz          # {"status":"ok",...}
```

| Port | Use |
| --- | --- |
| 443/tcp | The relay over HTTPS, and the Let's Encrypt challenge |
| 7842/udp | QUIC address discovery, which tells clients their public address and helps hole punching |
| 80/tcp | `/generate_204`, which iroh clients fetch to detect captive portals |

Point a DNS A record for `RELAY_HOSTNAME` at the host before the first start,
and use the same name in the relay URL. The metrics listener stays on the
container's loopback, so `/metrics` isn't public. That README also covers
your own certificate files, checking the relay works, and upgrades.

## Limits

`[limits.client.rx]` in `config.toml` caps how fast the relay reads from each
connection to it. The default is 1250000 bytes/s, or 10 Mbit/s. Each endpoint
keeps one connection to the relay, so the cap covers a voidwire server's whole
relayed upload, for all its clients together. Direct connections don't cross
the relay and aren't limited. Remove the section for no limit.

## What a relay costs

- A direct connection costs the relay almost nothing. In the spike, 128 MiB
  over a direct path cost the relay 6 KiB; the same transfer relayed cost
  272 MiB.
- A relayed connection costs a little over twice its payload, since bytes go
  in and out.
- An idle relayed connection costs about 2.6 KB/s with a 1 s keepalive.
- During the field test the relay used 16 MB of memory and about 1% of one
  CPU.

So capacity goes to the users behind symmetric NATs or blocked UDP, who can't
go direct.

## Private relays

**Access control.** `access = "everyone"` in `config.toml` lets any endpoint
use the relay. iroh-relay can instead take an allowlist or denylist of endpoint
ids, a shared bearer token, or an HTTP callback; see its
[access control docs](https://github.com/n0-computer/iroh/tree/main/iroh-relay#access-control).
voidwire 0.2 doesn't send a bearer token. An allowlist has to name every
endpoint that uses the relay, and each new pairing brings two client ids the
list doesn't have yet: the link's enrollment key and the new pairing key.

**A private CA.** For a relay whose certificate comes from your own CA, set
`VOIDWIRE_RELAY_CA` to a PEM file with the CA certificate. voidwire adds it to
the roots it trusts for the relay. Set it on the server and on every client.

**Plain HTTP.** voidwire accepts `http://` relays on loopback and private
addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`,
`fc00::/7`) and `localhost`. Tunnel traffic stays end-to-end encrypted, but
anyone on that network can see the endpoint ids and timing.
