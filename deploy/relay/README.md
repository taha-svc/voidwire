# Self-hosted relay

voidwire needs a relay that both ends can reach. It doesn't ship one: it uses
[Paseo's open-source relay](https://github.com/getpaseo/paseo-relay)
(Apache-2.0), the same software that runs Paseo's public relay. This directory
runs it behind [Caddy](https://caddyserver.com), which handles TLS. voidwire is
not affiliated with Paseo; the relay image is pulled from Paseo's registry.

```sh
cp .env.example .env        # set RELAY_DOMAIN and RELAY_TLS_MODE
docker compose up -d
curl https://relay.example.com/health    # {"status":"ok"}

# on the machine with the app
voidwire serve --port 3000 --name web --relay wss://relay.example.com --link
```

The relay only forwards ciphertext: both ends run their own end-to-end
encryption, and the relay never sees tunnel contents or keys.

## TLS modes

Set `RELAY_TLS_MODE` in `.env`:

| Mode | Certificate | Use it when |
| --- | --- | --- |
| `auto` (default) | Let's Encrypt, renewed by Caddy | `RELAY_DOMAIN` has public DNS and ports 80 and 443 reach this host |
| `files` | `RELAY_TLS_DIR/RELAY_TLS_CERT` and `RELAY_TLS_KEY` (PEM) | You already have a certificate, e.g. from your own CA or a wildcard |
| `internal` | Caddy's own CA | A LAN relay; clients must trust Caddy's root certificate |

With `files` or `internal`, voidwire (Node) trusts the CA through
`NODE_EXTRA_CA_CERTS=/path/to/ca.pem`. For `internal`, copy the root out with
`docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt`.

`files` and `internal` were checked end to end: compose up, `voidwire serve`
over `wss://`, pairing, and a 3 MB transfer with matching bytes. `auto` needs a
public hostname, so it can't be tested from a laptop.

## Without TLS, on a LAN

For a relay that only your own network reaches, skip Caddy:

```sh
docker run -d --restart unless-stopped -p 4000:4000 -e PASEO_RELAY_HOST=0.0.0.0 \
  ghcr.io/getpaseo/paseo-relay@sha256:<digest from docker-compose.yml>
voidwire serve --port 3000 --relay ws://10.0.0.5:4000
```

voidwire accepts plain `ws://` only for loopback and private addresses. The
tunnel is end-to-end encrypted either way, but TLS also hides the handshake and
routing metadata from the network.

## Upgrading the relay

The image is pinned by digest in `docker-compose.yml`, as paseo-relay's README
asks. To upgrade, check the paseo-relay repository for the new digest, update
`image:`, run `docker compose up -d`, and run voidwire's e2e suite, which starts
the pinned image (`RUN_RELAY_E2E=1 pnpm test:e2e`).

The relay's settings (`PASEO_RELAY_*`: connection limits, memory guard,
timeouts) are documented in the paseo-relay README; add them under
`relay.environment`.
