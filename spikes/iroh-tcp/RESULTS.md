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
- iroh offers every local address, Docker bridges included, to the peer as a
  hole-punch candidate. `Builder::addr_filter` only covers what is published to
  address lookup, so keeping those out needs another approach.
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

## Field test (31 Dec 2026)

Relay on an OVH VPS in the US (Ubuntu 26.04, public IPv4). Server on the home
PC, which sits behind two NAT routers (10.77.77.1, then 192.168.0.1). Both keep
the source port. Port mapping (UPnP, PCP, NAT-PMP) was off, so only hole
punching could open a direct path. Path timeouts: idle 5 s, keepalive 2 s.
The home to VPS round trip is about 80 ms. Scripts are in `field/`.

| Client | Direct | Time to direct | Throughput | Path |
|---|---|---|---|---|
| VPS host, public IP | 5/5 | 331 to 352 ms | 86 / 84 Mbit/s | direct to the home NAT |
| VPS, behind a port-preserving NAT namespace | 5/5 | 334 to 355 ms | 90 / 89 Mbit/s | direct to the home NAT |
| VPS, behind a symmetric NAT namespace | 0/5 | | 74 / 71 Mbit/s | relay |
| Mac mini on the home LAN | yes | 353 ms | 854 / 933 Mbit/s | direct over the LAN address |
| Mac mini, relay forced | no | | 51 / 47 Mbit/s | home to US relay and back, 166 ms |

Throughput is down / up for 16 to 256 MiB. Over the internet the home upload
(about 110 Mbit/s) is the limit, so direct and relayed look alike when the
client sits next to the relay. The Mac mini rows show the real gap: relaying
two peers on the same LAN through a distant relay costs 17x the throughput
and 166 ms of latency.

Failover over the internet (UDP cut at the client's NAT for 10 s mid-download):
the relay took over 5.2 s after the cut, data stalled for about 6 s, and the
download finished. Direct came back 45 s after UDP returned.

The relay used 16 MB of memory and about 1% of one CPU.

The NAT namespace on the VPS needed two fixes to behave like a router
elsewhere: an SNAT rule so the relay on the same host sees the NAT's address,
and an `/etc/netns/lan/hosts` file, because the host's `/etc/hosts` maps its
own name to 127.0.1.1.

## Address leak test (open question 1 of protocol v2)

Does a stranger who knows only the server id and the relay learn the server's
addresses when the server rejects it? Lab, port-preserving NATs, 100 ms relay
round trip. `lab.sh leak` runs one stranger (`iroh-tcp-spike leak`), lists
what its endpoint learned (`Endpoint::remote_info`), and captures UDP at the
stranger's NAT. The server runs with `SPIKE_REJECT=incoming|hook|app` and
`SPIKE_REJECT_DELAY_MS`.

| Server rejects | Trials | Learned the address | Packets from the server's NAT | Packets to it |
|---|---|---|---|---|
| before the handshake (`Incoming::refuse`) | 2 | no | 0 | 0 |
| in `after_handshake`, at once | 10 | no | 0 | 0 |
| in `after_handshake`, after 50 ms | 2 | yes | 2 | 3 |
| after a 200 ms wait, like reading a hello | 2 | yes | 17 | 18 |
| never (accepts) | 2 | yes | 31 | 29 |
| never, server relay-only | 2 | no | 0 | 0 |

At 50 ms `remote_info` showed nothing, because the path never opened, but the
stranger sent packets to the server's public address, so it had learned it.
The packet counts are the better evidence. The timing decides the result, not
where the rejection happens. iroh queues the server's candidates when it
registers the connection, before the hook runs, and its docs warn that a
rejected peer may already have them.

## Hole-punch candidates (open question 2 of protocol v2)

`SPIKE_BIND=primary` binds IPv4 only to the default-route interface (with its
prefix length and the default-route flag) and leaves IPv6 on `[::]`. Without
it, iroh offers every address of every interface that is up.

| Test | `all` (iroh default) | `primary` |
|---|---|---|
| Home server with 26 Docker bridges: IPv4 candidates | 28 | 2 |
| PC with 3 Docker bridges: candidates | 5 | 2 |
| Same LAN, server with the bridges, 5 trials | direct 5/5, 339 to 368 ms, 930 / 827 Mbit/s | direct 5/5, 352 to 386 ms, 898 / 856 Mbit/s |
| VPS client to that server across the internet | direct | direct 3/3, 354 to 376 ms, 90 / 92 Mbit/s |
| Lab server with 20 extra addresses (22 candidates) | direct | direct |
| Lab server with 31 extra (33 candidates) | direct, 1 "failed adding local addr" | direct |
| Lab server with 40 extra in 172.31.x, sorted after its real addresses | direct, 10 warnings | direct |
| Lab server with 40 extra in 9.9.x, sorted before its real addresses | relay only for 15 s, 10 warnings | direct |
| Lab client renumbered mid-download (10.10.2.10 to .20) | relay after 0.3 s, direct 0.9 s after the change | relay after 0.3 s, still relay 60 s later ("socket closed") |

iroh caps candidates at 32 (`MAX_QNT_ADDRESSES`) and adds them from a sorted
set, so past the cap it drops whatever sorts last, which can be the public
address. Commands: `SERVER_EXTRA_ADDRS`, `SERVER_EXTRA_NET`, `SERVER_BIND`,
`CLIENT_BIND` and `lab.sh lanroam`.

## Not covered

- A second real network (a phone hotspot or another home). The far side of
  the field test was a NAT namespace on the VPS.
- IPv6. With IPv6 on both ends, no NAT is involved.
- NATs with endpoint-independent filtering (full cone), where cone to
  symmetric might work.
- iOS.
