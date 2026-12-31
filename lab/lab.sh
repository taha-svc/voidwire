#!/usr/bin/env bash
# NAT lab for voidwire 0.2: the spike's lab (spikes/iroh-tcp/lab) with the real
# voidwire binary and the iroh-relay image pinned in deploy/iroh-relay. Two
# LANs, each behind its own NAT router, and a relay on a shared "wan" network
# that stands in for the internet.
#
#   peer-a (serve + sink) -- nat-a --+-- wan --+-- nat-b -- peer-b (probe, connect, stranger)
#                                    |
#                                  relay (10.99.0.10, certificate from the lab's CA)
#
# NAT modes:
#   cone       MASQUERADE, port preserving (what most home routers do)
#   symmetric  MASQUERADE --random-fully (new port per destination)
#   udp-block  MASQUERADE, and all UDP from the LAN dropped (relay over TCP only)
#
# Usage:
#   lab.sh run                      build, run every scenario, print PASS/FAIL lines
#   lab.sh build                    release voidwire and spike binaries, and the image
#   lab.sh up <mode-a> <mode-b> [n] fresh lab; n extra server addresses in 9.9.x
#   lab.sh probe                    one voidwire probe from peer-b
#   lab.sh down
set -euo pipefail
cd "$(dirname "$0")/.."

IMG=voidwire-lab:local
P=vw2
RELAY_URL=https://10.99.0.10
RELAY_IMAGE=$(grep -oE 'n0computer/iroh-relay:[^[:space:]]+' deploy/iroh-relay/docker-compose.yml)
CA=/lab/ca.pem
# netem as in the spike's matrix: 20 ms and 200 Mbit/s at each NAT's WAN side,
# 30 ms at the relay.
WAN_DELAY_MS=20 WAN_RATE=200mbit RELAY_DELAY_MS=30

ex() { docker exec "$@"; }
log() { echo "[lab] $*" >&2; }

down() {
  docker rm -f $P-relay $P-nat-a $P-nat-b $P-peer-a $P-peer-b >/dev/null 2>&1 || true
  docker network rm $P-wan $P-lan-a $P-lan-b >/dev/null 2>&1 || true
}

build() {
  cargo build --release --locked -p voidwire
  cargo build --release --locked --manifest-path spikes/iroh-tcp/Cargo.toml
  local ctx
  ctx=$(mktemp -d)
  cp lab/Dockerfile target/release/voidwire spikes/iroh-tcp/target/release/iroh-tcp-spike "$ctx"
  docker build -q -t $IMG "$ctx" >/dev/null
  rm -rf "$ctx"
  docker pull -q "$RELAY_IMAGE" >/dev/null
}

# The lab's CA in <dir>/ca.pem, and in <dir>/relay the relay's config and its
# certificate for IP 10.99.0.10, signed by that CA.
make_certs() { # dir
  local d=$1
  mkdir "$d/relay"
  cp lab/relay.toml "$d/relay"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=voidwire-lab-ca -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign -keyout "$d/ca.key" -out "$d/ca.pem" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=10.99.0.10 \
    -keyout "$d/relay/default.key" -out "$d/relay.csr" 2>/dev/null
  printf 'subjectAltName=IP:10.99.0.10\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > "$d/ext"
  openssl x509 -req -in "$d/relay.csr" -CA "$d/ca.pem" -CAkey "$d/ca.key" -CAcreateserial \
    -days 2 -extfile "$d/ext" -out "$d/relay/default.crt" 2>/dev/null
}

nat_setup() { # container mode
  local c=$1 mode=$2
  ex "$c" sh -euc "
    WAN=\$(ip -o -4 addr show | awk '/ 10\.99\.0\./{print \$2}')
    LAN=\$(ip -o -4 addr show | awk '/ 10\.10\./{print \$2}')
    ip route del default 2>/dev/null || true
    # A home router's own firewall: unsolicited packets from the WAN are dropped
    # before conntrack confirms them. Without this, an early hole-punch probe
    # creates a conntrack entry that clashes with the outbound mapping and
    # MASQUERADE picks a new port (the NAT turns symmetric for that peer).
    iptables -A INPUT -i \$WAN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A INPUT -i \$WAN -j DROP
    iptables -P FORWARD DROP
    iptables -A FORWARD -i \$LAN -o \$WAN -j ACCEPT
    iptables -A FORWARD -i \$WAN -o \$LAN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    case $mode in
      cone)      iptables -t nat -A POSTROUTING -o \$WAN -j MASQUERADE ;;
      symmetric) iptables -t nat -A POSTROUTING -o \$WAN -j MASQUERADE --random-fully ;;
      udp-block) iptables -t nat -A POSTROUTING -o \$WAN -j MASQUERADE
                 iptables -I FORWARD 1 -i \$LAN -p udp -j DROP ;;
      *) echo bad mode $mode; exit 1 ;;
    esac
    tc qdisc add dev \$WAN root netem delay ${WAN_DELAY_MS}ms rate $WAN_RATE limit 100000 || echo 'netem unavailable'
  "
}

up() { # mode-a mode-b [extra server addresses]
  local ma=${1:-cone} mb=${2:-cone} extra=${3:-0}
  down
  docker network create --internal --subnet 10.99.0.0/24 $P-wan >/dev/null
  docker network create --internal --subnet 10.10.1.0/24 $P-lan-a >/dev/null
  docker network create --internal --subnet 10.10.2.0/24 $P-lan-b >/dev/null
  local run="docker run -d --cap-add NET_ADMIN --init"
  local certs
  certs=$(mktemp -d)
  make_certs "$certs"
  docker create --name $P-relay --network $P-wan --ip 10.99.0.10 "$RELAY_IMAGE" \
    --config-path /lab/relay.toml >/dev/null
  docker cp "$certs/relay/." $P-relay:/lab >/dev/null
  docker start $P-relay >/dev/null
  # why: the relay image has no tc, so netem runs from a container in its
  # network namespace.
  docker run --rm --network container:$P-relay --cap-add NET_ADMIN $IMG \
    tc qdisc add dev eth0 root netem delay ${RELAY_DELAY_MS}ms limit 100000 || echo 'netem unavailable'
  $run --name $P-nat-a --sysctl net.ipv4.ip_forward=1 --network $P-wan --ip 10.99.0.2 $IMG >/dev/null
  $run --name $P-nat-b --sysctl net.ipv4.ip_forward=1 --network $P-wan --ip 10.99.0.3 $IMG >/dev/null
  docker network connect --ip 10.10.1.2 $P-lan-a $P-nat-a
  docker network connect --ip 10.10.2.2 $P-lan-b $P-nat-b
  $run --name $P-peer-a -e VOIDWIRE_RELAY_CA=$CA --network $P-lan-a --ip 10.10.1.10 $IMG >/dev/null
  $run --name $P-peer-b -e VOIDWIRE_RELAY_CA=$CA --network $P-lan-b --ip 10.10.2.10 $IMG >/dev/null
  for peer in $P-peer-a $P-peer-b; do
    ex $peer mkdir -p /lab
    docker cp "$certs/ca.pem" $peer:$CA >/dev/null
  done
  rm -rf "$certs"
  ex $P-peer-a ip route replace default via 10.10.1.2
  ex $P-peer-b ip route replace default via 10.10.2.2
  nat_setup $P-nat-a "$ma"
  nat_setup $P-nat-b "$mb"
  if [ "$extra" -gt 0 ]; then
    # why: 9.9.x sorts before 10.10.1.10, so with every address offered iroh's
    # 32-candidate cap drops the real ones (spike: relay only for 15 s).
    ex $P-peer-a sh -c "ip link add vw-extra type dummy && ip link set vw-extra up && for i in \$(seq 1 $extra); do ip addr add 9.9.\$i.1/24 dev vw-extra; done"
  fi
  ex -d $P-peer-a sh -c "iroh-tcp-spike sink --listen 127.0.0.1:9000 > /tmp/sink.log 2>&1"
  # The default --bind primary; info logs show endpoint rebuilds.
  ex -d -e RUST_LOG=warn,voidwire_core=info $P-peer-a sh -c \
    "voidwire serve --port 9000 --relay $RELAY_URL --link > /tmp/serve.log 2>&1"
  for _ in $(seq 1 100); do
    if ex $P-peer-a grep -q '^online' /tmp/serve.log 2>/dev/null; then break; fi
    sleep 0.2
  done
  ex $P-peer-a grep -q '^online' /tmp/serve.log || {
    log "serve did not come online"; ex $P-peer-a cat /tmp/serve.log
    docker logs --tail 20 $P-relay; return 1
  }
  log "up: nat-a=$ma nat-b=$mb extra-addrs=$extra server=$(server_id | cut -c1-12)"
}

server_id() { ex $P-peer-a sh -c "grep -m1 '^server id' /tmp/serve.log | awk '{print \$3}'"; }

# One voidwire probe from peer-b: its `path:` line. The first one enrolls with
# serve's link; later ones use the saved pairing.
probe() {
  local target=web
  if ex $P-peer-b voidwire whoami | grep -q '^(no pairings)'; then
    target=$(ex $P-peer-a grep -m1 '^voidwire://' /tmp/serve.log)
  fi
  local out
  out=$(ex $P-peer-b timeout 15 voidwire probe "$target" 2>&1) || { echo "probe failed: ${out//$'\n'/ }"; return 1; }
  grep '^path: ' <<<"$out"
}

# Scenarios: each prints its detail and succeeds on PASS.

# cone/cone: three fresh probes, all direct.
direct() {
  local r all=""
  for _ in 1 2 3; do
    r=$(probe) || true
    all+="${all:+; }$r"
  done
  echo "$all"
  [ "$(grep -o 'path: direct' <<<"$all" | wc -l)" = 3 ]
}

# symmetric/symmetric: the probe reports relay, and 8 MiB goes each way
# through voidwire connect.
relayed() {
  local r
  r=$(probe) || true
  ex -d $P-peer-b sh -c "voidwire connect web --port 9100 > /tmp/connect.log 2>&1"
  for _ in $(seq 1 100); do
    if ex $P-peer-b grep -q '^listening on' /tmp/connect.log 2>/dev/null; then break; fi
    sleep 0.2
  done
  local down up
  down=$(ex $P-peer-b timeout 60 iroh-tcp-spike blast --to 127.0.0.1:9100 --down --mib 8 2>&1) || down="down failed: $down"
  up=$(ex $P-peer-b timeout 60 iroh-tcp-spike blast --to 127.0.0.1:9100 --mib 8 2>&1) || up="up failed: $up"
  ex $P-peer-b sh -c "pkill -f '^voidwire connect' || true"
  echo "$r; ${down//$'\n'/ }; ${up//$'\n'/ }"
  [[ $r == "path: relay"* && $down == "down 8 MiB"* && $up == "up 8 MiB"* ]]
}

# An unenrolled stranger who knows the server id and relay connects with ALPN
# voidwire/2. It must be refused, learn no server IP, and see no UDP from the
# server's NAT (10.99.0.2) or to it or the server's LAN address.
leak() {
  local wan_b out n_in n_out
  wan_b=$(ex $P-nat-b sh -c "ip -o -4 addr show | awk '/ 10\.99\.0\./{print \$2}'")
  ex -d $P-nat-b sh -c "timeout 12 tcpdump -nli $wan_b -w /tmp/leak.pcap 'udp and (src host 10.99.0.2 or dst host 10.99.0.2 or host 10.10.1.10)' 2>/dev/null"
  sleep 1
  out=$(ex -e RUST_LOG=error $P-peer-b timeout 30 iroh-tcp-spike leak --relay $RELAY_URL \
    --server "$(server_id)" --alpn voidwire/2 --wait-ms 3000 2>&1) || true
  for _ in $(seq 1 75); do
    ex $P-nat-b pgrep -x tcpdump >/dev/null || break
    sleep 0.2
  done
  n_in=$(ex $P-nat-b sh -c "tcpdump -nr /tmp/leak.pcap 'src host 10.99.0.2' 2>/dev/null | wc -l")
  n_out=$(ex $P-nat-b sh -c "tcpdump -nr /tmp/leak.pcap 'dst host 10.99.0.2 or host 10.10.1.10' 2>/dev/null | wc -l")
  echo "$out udp_from_server_nat=$n_in udp_to_server_addrs=$n_out"
  [[ $out == *auth_failed* && $out == *'"leaked_ips": 0'* && $n_in == 0 && $n_out == 0 ]]
}

# The server's LAN address changes (10.10.1.10 to .20): serve rebuilds its
# endpoint and a new probe is direct again within 10 s.
renumber() {
  ex $P-peer-a sh -c 'ip addr del 10.10.1.10/24 dev eth0; ip addr add 10.10.1.20/24 dev eth0; ip route replace default via 10.10.1.2'
  local start r ms
  start=$(date +%s%N)
  while :; do
    r=$(probe) || true
    ms=$((($(date +%s%N) - start) / 1000000))
    [[ $r == "path: direct"* ]] && break
    [ $ms -gt 10000 ] && break
    sleep 0.5
  done
  local rebuilds
  rebuilds=$(ex $P-peer-a grep -c 'rebuilding the endpoint' /tmp/serve.log || true)
  echo "$r after ${ms} ms, serve rebuilds: $rebuilds"
  [[ $r == "path: direct"* ]] && [ $ms -le 10000 ]
}

# Runs scenario `$2` and prints `PASS|FAIL <$1>: <detail>`.
results=()
scenario() { # label function
  local detail status=PASS
  detail=$("$2" 2>&1) || status=FAIL
  results+=("$status $1: ${detail//$'\n'/ }")
  echo "${results[-1]}"
}

run() {
  build
  trap down EXIT
  up cone cone
  scenario "leak: a stranger with ALPN voidwire/2 learns nothing" leak
  scenario "cone/cone: probe reports direct" direct
  scenario "renumber: direct again within 10 s" renumber
  up symmetric symmetric
  scenario "symmetric/symmetric: relay, and data flows" relayed
  up cone cone 40
  scenario "40 extra addresses sorted first: direct with --bind primary" direct
  echo
  echo "summary:"
  printf '  %s\n' "${results[@]}"
  for r in "${results[@]}"; do [[ $r == PASS* ]] || return 1; done
}

cmd=${1:-}; shift || true
case $cmd in
  run) run ;;
  build) build ;;
  up) up "$@" ;;
  probe) probe ;;
  down) down ;;
  *) sed -n 2,21p "$0"; exit 1 ;;
esac
