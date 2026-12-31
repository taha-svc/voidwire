# Security policy

voidwire is experimental and has not had an independent security review.
Please report vulnerabilities privately so they can be fixed before details
are public.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.2.x (unreleased, built from this branch) | Yes |
| 0.1.x | Yes, until 0.2.0 ships |

Fixes for 0.1 go into the latest 0.1 release. There are no long-term support
branches.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the repository's
**Security** tab and choose **Report a vulnerability**
(https://github.com/taha-svc/voidwire/security/advisories/new). If that isn't
possible, email taha1112@gmail.com with "voidwire security" in the subject.

Include what you found, how to reproduce it, and the version or commit. You can
expect an acknowledgement within a few days.

## Scope

In scope for voidwire 0.2:

- enrollment: link codes, the enrollment keys derived from them, and `enroll`
  signatures
- admission in the `after_handshake` hook, and what a refused peer learns
- pairing links and the server id the client checks
- key and state storage (`server.key` and `store.sqlite` in `~/.voidwire`,
  `pairings.json` in `~/.voidwire-client`)
- data streams, bandwidth caps and the fixed-target policy
- the CLI, including `service`, `migrate` and `VOIDWIRE_RELAY_CA`

In scope for 0.1:

- the device sign-in protocol (challenge, signed bytes, enrollment codes)
- pairing links and server key pinning
- key and state storage (`~/.voidwire`, `~/.voidwire-client`)
- the tunnel mux, flow control and the fixed-target policy
- the relay client (route proof, reconnects) and the CLI

Out of scope here, please report upstream:

- iroh and iroh-relay: https://github.com/n0-computer/iroh
- for 0.1, Paseo's relay software and its public relay: https://github.com/getpaseo/paseo-relay
- for 0.1, Paseo's Noise channel and record framing (`@getpaseo/relay`): https://github.com/getpaseo/paseo
- the security of a relay or reverse proxy you deploy yourself

## Security model in short

In voidwire 0.2 the relay is untrusted: it forwards encrypted QUIC packets and
sees the server and client ids, both ends' IP addresses, timing, and the
sizes of relayed packets. TLS 1.3 with raw public keys authenticates both
ends. The client checks the server id from the link, and the server's
`after_handshake` hook lets in only device keys it pinned and live enrollment
keys. The server only ever dials the target registered for a tunnel. See
[docs/security-model.md](docs/security-model.md) for the details and known
limits.

In 0.1 the relay forwards ciphertext and sees only IP addresses, timing, sizes
and route ids. Noise NK authenticates the server to the client (the link pins
its static key); an Ed25519 challenge-response authenticates the client
device.
