# iroh spike: results

Throwaway code to check whether iroh can carry voidwire tunnels. It is a TCP
proxy over iroh QUIC: one TCP connection becomes one QUIC stream. n0 discovery
and n0 relays are off. The only relay is our own, embedded in the same binary.

Lab only. These numbers come from Docker on one machine with simulated NATs.
They say nothing about the real-world direct rate, which needs a field test.

## Lab

```mermaid
flowchart LR
  subgraph lanA[LAN A]
    A[peer-a<br/>serve + target app]
  end
  subgraph lanB[LAN B]
    B[peer-b<br/>connect + load]
  end
  A --- NA[nat-a<br/>netfilter NAT]
  B --- NB[nat-b<br/>netfilter NAT]
  NA --- WAN((wan))
  NB --- WAN
  WAN --- R[relay<br/>iroh-relay + QAD]
```

- NAT modes: `cone` is MASQUERADE with port preservation, like most home
  routers. `symmetric` is `MASQUERADE --random-fully`, a new port for every
  destination. `udp-block` drops all UDP leaving the LAN.
- Both NAT routers drop unsolicited WAN packets in INPUT, like a home router.
- netem: 20 ms on each NAT's WAN side and 30 ms at the relay. A direct round
  trip is about 40 ms and a relayed one about 100 ms. Each site gets
  200 Mbit/s unless noted.
- Scripts: `lab/lab.sh` (one scenario) and `lab/matrix.sh` (all of them).

## Results

### Direct connections (5 fresh clients per row)

| NAT A | NAT B | Direct | Time to direct | Throughput (32 MiB) |
|---|---|---|---|---|
| cone | cone | 5/5 | 291 ms | 156 Mbit/s |
| cone | symmetric | 0/5 | | 71 Mbit/s relayed |
| symmetric | symmetric | 0/5 | | 71 Mbit/s relayed |
| cone | udp-block | 0/5 | | 70 Mbit/s relayed |

Every connection starts on the relay. The handshake takes one relayed round
trip (102 ms), so data flows before the direct path exists. The direct path
takes over about 190 ms later.

### Relay cost

| Case | Payload moved | Bytes through the relay |
|---|---|---|
| direct (cone/cone) | 128 MiB | 6 KiB |
| relayed (symmetric/symmetric) | 128 MiB | 272 MiB |

An idle relayed connection costs about 2.6 KB/s with a 1 s keepalive.

### Relay rate limit

iroh-relay's per-connection `client_rx` limit set to 1.25 MB/s gave
10.1 Mbit/s down and 9.9 Mbit/s up. It holds exactly.

### Failover: UDP cut at the client's NAT mid-download (50 Mbit/s link)

| Path timeouts | Stall | Switch to relay | Back to direct after UDP returns |
|---|---|---|---|
| iroh default (idle 15 s, keepalive 5 s) | about 16 s | +15.3 s | about 39 s |
| tuned (idle 3 s, keepalive 1 s) | about 4 s | +3.3 s | about 21 s |

The download completed in both cases. The TCP connection never broke.

### Roaming: the client's public IP changes mid-download

Tuned timeouts. The relay took over 3.3 s after the change, and a new direct
path through the new address came up 17.4 s after it. The download completed.
Throughput on the relay climbed from 1 to 38 Mbit/s over about 10 s.

### Many connections

100 TCP connections at once, 2 MiB each, over one QUIC connection: all 100
completed in 9.2 s (182 Mbit/s total on a 200 Mbit/s link). The median
connection got 1.9 Mbit/s. The QUIC default allows 100 concurrent streams, so
this was right at the limit.

### Relay-only mode (hide the server's IP)

With IP transports off on the server (`Builder::clear_ip_transports`), it
advertises only the relay, no direct path forms, and the tunnel works at
58 Mbit/s.

## What this means for protocol v2

- Hole punching works between two port-preserving NATs. A symmetric NAT on
  either side means relay, and so does blocked UDP. The relay needs to be
  sized for that share of users.
- Direct traffic costs the relay almost nothing. The per-connection rate
  limit lets a public relay cap the relayed share.
- iroh's default path idle timeout of 15 s is too slow for us. Use about 5 s
  with a 2 s keepalive on desktop. Mobile may want the defaults for battery.
- Raise the concurrent stream limit above 100. Browsers open many
  connections at once.
- Relay-only works as the IP privacy opt-out.
- Going back to direct after an outage takes 20 to 40 s. The tunnel stays up
  on the relay in the meantime.
- The spike skips relay certificate checks. Real relays need real TLS.

## Lab gotcha

A NAT that accepts unsolicited WAN packets into its own stack breaks hole
punching. The first probe from the peer arrives before the outbound mapping
exists, conntrack records it, and MASQUERADE then gives the outbound flow a
different port. Real routers drop those packets, so the lab does too.

## Not covered

- The real-world direct rate. Needs a relay on a public IP and two real
  networks (home Wi-Fi and a phone hotspot).
- IPv6. With IPv6 on both ends, no NAT is involved.
- NATs with endpoint-independent filtering (full cone), where cone to
  symmetric might work.
- iOS.
