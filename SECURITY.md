# Security policy

voidwire is experimental (0.x) and has not had an independent security review.
Please report vulnerabilities privately so they can be fixed before details
are public.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the repository's
**Security** tab and choose **Report a vulnerability**
(https://github.com/taha-svc/voidwire/security/advisories/new). If that isn't
possible, email taha1112@gmail.com with "voidwire security" in the subject.

Include what you found, how to reproduce it, and the version or commit. You can
expect an acknowledgement within a few days. Fixes go into the latest 0.x
release; there are no long-term support branches yet.

## Scope

In scope:

- the device sign-in protocol (challenge, signed bytes, enrollment codes)
- pairing links and server key pinning
- key and state storage (`~/.voidwire`, `~/.voidwire-client`)
- the tunnel mux, flow control and the fixed-target policy
- the relay client (route proof, reconnects) and the CLI

Out of scope here, please report upstream:

- Paseo's relay software and its public relay: https://github.com/getpaseo/paseo-relay
- Paseo's Noise channel and record framing (`@getpaseo/relay`): https://github.com/getpaseo/paseo
- the security of a relay or reverse proxy you deploy yourself

## Security model in short

The relay is untrusted: it forwards ciphertext and sees only IP addresses,
timing, sizes and route ids. Noise NK authenticates the server to the client
(the link pins its static key); an Ed25519 challenge-response authenticates the
client device. The server only ever dials the target registered for a tunnel.
See [docs/security-model.md](docs/security-model.md) for the details and known
limits.
