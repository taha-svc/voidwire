# Self-hosted iroh relay

voidwire 0.2 connects peers over iroh. When two peers can't reach each other
directly, their traffic goes through a relay that both can reach. This
directory runs [iroh-relay](https://github.com/n0-computer/iroh) 1.7, the
version of the iroh crate voidwire uses, from n0's image
`n0computer/iroh-relay`, pinned by digest in `docker-compose.yml`. The relay
only forwards ciphertext: it never sees tunnel contents or keys.

```sh
cp .env.example .env        # set RELAY_HOSTNAME and RELAY_CONTACT
docker compose up -d
curl https://relay.example.com/healthz   # {"status":"ok","version":"1.7.0",...}
```

Settings live in `config.toml`. `RELAY_HOSTNAME`, `RELAY_CONTACT` and
`RELAY_CERT_MODE` come from `.env` and are filled into it when the container
starts. After editing either file, run `docker compose up -d --force-recreate`.

## Ports

| Port | Use |
| --- | --- |
| 443/tcp | The relay (HTTPS and WebSocket), and the Let's Encrypt TLS-ALPN-01 challenge |
| 7842/udp | QUIC address discovery: clients learn their public address, which helps hole punching |
| 80/tcp | `/generate_204`, which iroh clients fetch to detect captive portals |

Open all three in the VPS firewall. 9090/tcp (metrics) is not published and
binds the container's loopback only; see "Checking it works".

## DNS

Point an A record for `RELAY_HOSTNAME` at the VPS before the first start. The relay asks Let's
Encrypt for a certificate on startup and renews it itself, and Let's Encrypt
must reach this host on 443 under that name. Let's Encrypt rate-limits failed
attempts, so if `docker compose logs` shows ACME errors, fix DNS or the
firewall before restarting again.

`RELAY_HOSTNAME` must be the name clients put in the relay URL
(`https://relay.example.com`): relay protocol v3 binds each client handshake to
it.

## Certificates

`RELAY_CERT_MODE` in `.env`:

| Mode | Certificate |
| --- | --- |
| `LetsEncrypt` (default) | Issued and renewed by the relay, cached in `./certs` |
| `Manual` | Read from `./certs/default.crt` and `./certs/default.key` (PEM) |

`Manual` is for testing, or for a certificate you already have. A self-signed
one for a test relay at 10.0.0.5:

```sh
mkdir -p certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj /CN=10.0.0.5 -addext subjectAltName=IP:10.0.0.5 \
  -keyout certs/default.key -out certs/default.crt
```

Clients only accept a self-signed certificate if they skip relay certificate
checks, as `spikes/iroh-tcp` does.

## Limits

`[limits.client.rx]` in `config.toml` caps how fast the relay reads from each
client connection (a token bucket: `bytes_per_second`, plus up to
`max_burst_bytes` at once). The default 1250000 is 10 Mbit/s. Each endpoint
keeps one connection to the relay, so this caps a voidwire server's whole
relayed upload, for all its clients together, not one tunnel. Direct
connections don't cross the relay and aren't limited. Remove the section for
no limit.

`relayserver_bytes_rx_ratelimited_total` in the metrics counts bytes that had
to wait for the limit.

## Access

`access = "everyone"` lets any endpoint use the relay, which is what a public
relay wants. For a private relay, iroh-relay can also take an allowlist or
denylist of endpoint ids, a shared bearer token, or an HTTP callback; see the
"Access control" section of the
[iroh-relay README](https://github.com/n0-computer/iroh/tree/main/iroh-relay#access-control).

## Checking it works

```sh
curl https://relay.example.com/healthz                    # {"status":"ok",...}
curl -i http://relay.example.com/generate_204             # HTTP/1.1 204 No Content
docker compose exec iroh-relay wget -qO- http://127.0.0.1:9090/metrics | grep ^relayserver_
curl --max-time 5 http://relay.example.com:9090/metrics   # from outside: must fail
```

`docker compose logs` shows errors only. For more, add `RUST_LOG: info` under
`environment:` in `docker-compose.yml`.

End to end with the spike (`spikes/iroh-tcp`, `cargo build --release`). On
one machine:

```sh
iroh-tcp-spike sink --listen 127.0.0.1:4000 &
SPIKE_RELAY_ONLY=1 iroh-tcp-spike serve --relay https://relay.example.com --target 127.0.0.1:4000
# logs: serving; give the client --server <id>
```

`SPIKE_RELAY_ONLY=1` turns off the server's direct paths, so all traffic
crosses the relay. On another:

```sh
iroh-tcp-spike connect --relay https://relay.example.com --server <id> --listen 127.0.0.1:4001 &
iroh-tcp-spike blast --to 127.0.0.1:4001 --down --mib 16   # about 10 Mbit/s with the default limit
iroh-tcp-spike blast --to 127.0.0.1:4001 --mib 16          # same for upload
```

The connect log should show `path="RELAY"`.

## Upgrading

Keep the relay on the same minor version as the iroh crate in voidwire's
`Cargo.toml`. To upgrade, pick the new tag on Docker Hub, get its digest with
`docker buildx imagetools inspect n0computer/iroh-relay:<tag>`, update
`image:`, and check the config fields against that version's `src/main.rs`.
