#!/usr/bin/env bash
# NAT lab for the iroh spike. Two LANs, each behind its own NAT router, and a
# relay on a shared "wan" network that stands in for the internet.
#
#   peer-a (serve + sink) -- nat-a --+-- wan --+-- nat-b -- peer-b (connect + blast)
#                                    |
#                                  relay
#
# NAT modes:
#   cone       MASQUERADE, port preserving (what most home routers do)
#   symmetric  MASQUERADE --random-fully (new port per destination)
#   udp-block  MASQUERADE, and all UDP from the LAN dropped (relay over TCP only)
#
# Usage:
#   lab.sh up <mode-a> <mode-b> [relay-rx-bps] [wan-delay-ms] [wan-rate]
#   lab.sh trial            one fresh client: prints JSON {direct, t_direct_ms, ...}
#   lab.sh bench <MiB>      throughput through the current client
#   lab.sh failover         block UDP mid-transfer, then unblock
#   lab.sh down
set -euo pipefail

IMG=vw-spike:lab
P=vw
SPIKE=iroh-tcp-spike
RELAY_URL=https://10.99.0.10:8443

ex() { docker exec "$@"; }
log() { echo "[lab] $*" >&2; }

down() {
  docker rm -f $P-relay $P-nat-a $P-nat-b $P-peer-a $P-peer-b >/dev/null 2>&1 || true
  docker network rm $P-wan $P-lan-a $P-lan-b >/dev/null 2>&1 || true
}

nat_setup() { # container mode delay rate
  local c=$1 mode=$2 delay=$3 rate=$4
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
    if [ $delay -gt 0 ] || [ -n '$rate' ]; then
      if [ -n '$rate' ]; then
        tc qdisc add dev \$WAN root handle 1: netem delay ${delay}ms rate $rate limit 100000 || echo 'netem unavailable'
      else
        tc qdisc add dev \$WAN root netem delay ${delay}ms || echo 'netem unavailable'
      fi
    fi
  "
}

up() {
  local ma=${1:-cone} mb=${2:-cone} rx=${3:-} delay=${4:-0} rate=${5:-}
  down
  docker network create --internal --subnet 10.99.0.0/24 $P-wan >/dev/null
  docker network create --internal --subnet 10.10.1.0/24 $P-lan-a >/dev/null
  docker network create --internal --subnet 10.10.2.0/24 $P-lan-b >/dev/null
  local run="docker run -d --cap-add NET_ADMIN --init"
  $run --name $P-relay --network $P-wan --ip 10.99.0.10 $IMG >/dev/null
  $run --name $P-nat-a --sysctl net.ipv4.ip_forward=1 --network $P-wan --ip 10.99.0.2 $IMG >/dev/null
  $run --name $P-nat-b --sysctl net.ipv4.ip_forward=1 --network $P-wan --ip 10.99.0.3 $IMG >/dev/null
  docker network connect --ip 10.10.1.2 $P-lan-a $P-nat-a
  docker network connect --ip 10.10.2.2 $P-lan-b $P-nat-b
  $run --name $P-peer-a --network $P-lan-a --ip 10.10.1.10 $IMG >/dev/null
  $run --name $P-peer-b --network $P-lan-b --ip 10.10.2.10 $IMG >/dev/null
  ex $P-peer-a ip route replace default via 10.10.1.2
  ex $P-peer-b ip route replace default via 10.10.2.2
  ex $P-relay sh -c 'ip route del default 2>/dev/null || true'
  if [ "${RELAY_DELAY:-0}" -gt 0 ]; then
    ex $P-relay tc qdisc add dev eth0 root netem delay "${RELAY_DELAY}ms" ${RELAY_RATE:+rate $RELAY_RATE} limit 100000
  fi
  nat_setup $P-nat-a "$ma" "$delay" "$rate"
  nat_setup $P-nat-b "$mb" "$delay" "$rate"

  local rxarg=""; [ -n "$rx" ] && rxarg="--rx-bps $rx"
  ex -d $P-relay sh -c "$SPIKE relay --host 10.99.0.10 $rxarg > /tmp/relay.log 2>&1"
  if [ "${SERVER_EXTRA_ADDRS:-0}" -gt 0 ]; then
    ex $P-peer-a sh -c "ip link add vw-br type dummy && ip link set vw-br up && for i in \$(seq 1 ${SERVER_EXTRA_ADDRS}); do ip addr add ${SERVER_EXTRA_NET:-172.31}.\$i.1/24 dev vw-br; done"
  fi
  ex -d $P-peer-a sh -c "$SPIKE sink --listen 127.0.0.1:9000 > /tmp/sink.log 2>&1"
  sleep 1
  ex -d -e SPIKE_PATH_IDLE_MS=${SPIKE_PATH_IDLE_MS:-} -e SPIKE_PATH_KEEPALIVE_MS=${SPIKE_PATH_KEEPALIVE_MS:-} ${SERVER_RELAY_ONLY:+-e SPIKE_RELAY_ONLY=1} ${SPIKE_REJECT:+-e SPIKE_REJECT=$SPIKE_REJECT} ${SPIKE_REJECT_DELAY_MS:+-e SPIKE_REJECT_DELAY_MS=$SPIKE_REJECT_DELAY_MS} ${SERVER_BIND:+-e SPIKE_BIND=$SERVER_BIND} $P-peer-a sh -c "$SPIKE serve --relay $RELAY_URL --target 127.0.0.1:9000 > /tmp/serve.log 2>&1"
  for _ in $(seq 1 50); do
    if ex $P-peer-a grep -q "serving" /tmp/serve.log 2>/dev/null; then break; fi
    sleep 0.2
  done
  server_id >/dev/null || { log "server did not come up"; ex $P-peer-a cat /tmp/serve.log; exit 1; }
  log "up: nat-a=$ma nat-b=$mb relay-rx=${rx:-unlimited} delay=${delay}ms rate=${rate:-none} relay-delay=${RELAY_DELAY:-0}ms relay-rate=${RELAY_RATE:-none} server=$(server_id | cut -c1-12)"
}

server_id() { ex $P-peer-a grep -oE "id=[a-f0-9]{64}" /tmp/serve.log | head -1 | cut -d= -f2; }

start_client() {
  ex $P-peer-b sh -c "pkill -f '^$SPIKE connect' || true"
  sleep 0.3
  ex -d -e SPIKE_PATH_IDLE_MS=${SPIKE_PATH_IDLE_MS:-} -e SPIKE_PATH_KEEPALIVE_MS=${SPIKE_PATH_KEEPALIVE_MS:-} ${CLIENT_BIND:+-e SPIKE_BIND=$CLIENT_BIND} -e RUST_LOG="${CLIENT_LOG:-info,iroh=warn,noq=warn,iroh_relay=warn,iroh_tcp_spike=info}" $P-peer-b sh -c "$SPIKE connect --relay $RELAY_URL --server $(server_id) --listen 127.0.0.1:9100 > /tmp/connect.log 2>&1"
  for _ in $(seq 1 200); do
    if ex $P-peer-b grep -q "listening" /tmp/connect.log 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  log "client did not connect"; ex $P-peer-b cat /tmp/connect.log; return 1
}

# One fresh client. Waits up to 15 s for a direct path.
trial() {
  start_client
  local wait=${1:-15} t_direct=null handshake
  for _ in $(seq 1 $((wait * 5))); do
    t_direct=$(ex $P-peer-b grep 'path="DIRECT"' /tmp/connect.log | head -1 | grep -oE ' t_ms=[0-9]+' | cut -d= -f2 || true)
    [ -n "$t_direct" ] && break
    t_direct=null
    sleep 0.2
  done
  handshake=$(ex $P-peer-b sh -c "grep -oE 'handshake_ms=[0-9]+' /tmp/connect.log | cut -d= -f2")
  local first rtt
  first=$(ex $P-peer-b grep 'selected path' /tmp/connect.log | head -1 | grep -oE 'path="[A-Z]+' | cut -d'"' -f2)
  rtt=$(ex $P-peer-b sh -c "grep 'selected path' /tmp/connect.log | tail -1 | grep -oE 'rtt_ms=[0-9]+' | cut -d= -f2")
  local remote
  remote=$(ex $P-peer-b sh -c "grep 'selected path' /tmp/connect.log | tail -1 | grep -oE 'remote=[^ ]+' | cut -d= -f2-")
  echo "{\"direct\": $([ "$t_direct" = null ] && echo false || echo true), \"t_direct_ms\": $t_direct, \"handshake_ms\": ${handshake:-null}, \"first_path\": \"$first\", \"rtt_ms\": ${rtt:-null}, \"remote\": \"$remote\"}"
}

bench() {
  local mib=${1:-64}
  ex $P-peer-b $SPIKE blast --to 127.0.0.1:9100 --down --mib "$mib"
  ex $P-peer-b $SPIKE blast --to 127.0.0.1:9100 --mib "$mib"
}

# Download through a direct path, cut UDP at the client NAT after 5 s, restore
# at 20 s, then wait up to 60 s for the direct path to come back.
failover() {
  local mib=${1:-160} hold=${2:-10}
  ex -e SPIKE_PROGRESS=1 $P-peer-b sh -c "$SPIKE blast --to 127.0.0.1:9100 --down --mib $mib > /tmp/failover.out 2>&1; echo exit=\$? >> /tmp/failover.out" &
  local bp=$!
  sleep 5
  echo "block   $(date -u +%H:%M:%S.%3N)"
  ex $P-nat-b iptables -I FORWARD 1 -p udp -j DROP
  sleep "$hold"
  echo "restore $(date -u +%H:%M:%S.%3N)"
  ex $P-nat-b iptables -D FORWARD 1
  wait $bp
  echo "done    $(date -u +%H:%M:%S.%3N)"
  ex $P-peer-b cat /tmp/failover.out
  for _ in $(seq 1 30); do
    if [ "$(ex $P-peer-b grep 'selected path' /tmp/connect.log | tail -1 | grep -c DIRECT)" = 1 ]; then break; fi
    sleep 2
  done
  echo "checked $(date -u +%H:%M:%S.%3N)"
  ex $P-peer-b grep 'selected path' /tmp/connect.log | sed -E 's/^[0-9-]+T([0-9:.]{12}).*path="([A-Z]+)".* remote=([^ ]+).*/\1 \2 \3/' | uniq
}

# Change the client NAT's public IP mid-transfer (like moving from Wi-Fi to LTE).
roam() {
  local mib=${1:-120}
  ex -e SPIKE_PROGRESS=1 $P-peer-b sh -c "$SPIKE blast --to 127.0.0.1:9100 --down --mib $mib > /tmp/roam.out 2>&1; echo exit=\$? >> /tmp/roam.out" &
  local bp=$!
  sleep 5
  echo "roam    $(date -u +%H:%M:%S.%3N)"
  ex $P-nat-b sh -euc '
    WAN=$(ip -o -4 addr show | awk "/ 10\.99\.0\./{print \$2}" | head -1)
    ip addr add 10.99.0.4/24 dev $WAN
    iptables -t nat -F POSTROUTING
    iptables -t nat -A POSTROUTING -o $WAN -j SNAT --to-source 10.99.0.4
    conntrack -F >/dev/null 2>&1 || true'
  wait $bp
  echo "done    $(date -u +%H:%M:%S.%3N)"
  ex $P-peer-b cat /tmp/roam.out
  sleep 20
  ex $P-peer-b grep 'selected path' /tmp/connect.log | sed -E 's/^[0-9-]+T([0-9:.]{12}).*path="([A-Z]+)".* remote=([^ ]+).*/\1 \2 \3/' | uniq
  ex $P-peer-a grep 'selected path' /tmp/serve.log | tail -4 | sed -E 's/^[0-9-]+T([0-9:.]{12}).*path="([A-Z]+)".* remote=([^ ]+).*/server \1 \2 \3/' | uniq
}

# N TCP connections at once, each its own QUIC stream.
parallel() {
  local n=${1:-50} mib=${2:-4}
  ex $P-peer-b sh -c "t0=\$(date +%s.%N); seq $n | xargs -P $n -I{} $SPIKE blast --to 127.0.0.1:9100 --down --mib $mib > /tmp/par.out 2>&1; t1=\$(date +%s.%N); echo ok=\$(grep -c Mbit /tmp/par.out) failed=\$(grep -vc Mbit /tmp/par.out) total_s=\$(echo \"\$t1 - \$t0\" | bc)"
  ex $P-peer-b sh -c "grep -oE '= [0-9.]+ Mbit' /tmp/par.out | awk '{print \$2}' | sort -n | awk '{a[NR]=\$1} END {print \"per-conn Mbit/s min=\" a[1] \" median=\" a[int(NR/2)+1] \" max=\" a[NR]}'"
}

# An unenrolled stranger who knows the server id and relay connects once.
# Reports what it learned, and every packet the server's NAT (10.99.0.2) or LAN
# address (10.10.1.10) sent toward the stranger's NAT outside the relay.
leak() {
  local wan_b
  wan_b=$(ex $P-nat-b sh -c "ip -o -4 addr show | awk '/ 10\.99\.0\./{print \$2}'")
  ex -d $P-nat-b sh -c "timeout 10 tcpdump -nli $wan_b -w /tmp/leak.pcap 'udp and (src host 10.99.0.2 or dst host 10.99.0.2 or host 10.10.1.10)' 2>/dev/null"
  sleep 1
  ex -e RUST_LOG=error $P-peer-b $SPIKE leak --relay $RELAY_URL --server "$(server_id)" --wait-ms 3000
  sleep 6
  local n_in n_out
  n_in=$(ex $P-nat-b sh -c "tcpdump -nr /tmp/leak.pcap 'src host 10.99.0.2' 2>/dev/null | wc -l")
  n_out=$(ex $P-nat-b sh -c "tcpdump -nr /tmp/leak.pcap 'dst host 10.99.0.2 or host 10.10.1.10' 2>/dev/null | wc -l")
  echo "{\"udp_from_server_nat\": $n_in, \"udp_to_server_addrs\": $n_out}"
  ex $P-peer-a grep -E "rejected|refused|connection" /tmp/serve.log | tail -2 | sed -E 's/^.*INFO iroh_tcp_spike: /  server log: /'
}

# The client's own LAN address changes mid-download (DHCP gives it a new lease),
# then wait up to 60 s for a direct path on the new address.
lanroam() {
  local mib=${1:-150}
  ex -e SPIKE_PROGRESS=1 $P-peer-b sh -c "$SPIKE blast --to 127.0.0.1:9100 --down --mib $mib > /tmp/lanroam.out 2>&1; echo exit=\$? >> /tmp/lanroam.out" &
  local bp=$!
  sleep 5
  echo "renumber $(date -u +%H:%M:%S.%3N)"
  ex $P-peer-b sh -c 'ip addr del 10.10.2.10/24 dev eth0; ip addr add 10.10.2.20/24 dev eth0; ip route replace default via 10.10.2.2'
  wait $bp
  echo "done     $(date -u +%H:%M:%S.%3N)"
  ex $P-peer-b sh -c "grep -vE 't=[0-9]+s (1[5-9]|[2-9][0-9])\.[0-9] Mbit' /tmp/lanroam.out"
  for _ in $(seq 1 30); do
    if [ "$(ex $P-peer-b grep 'selected path' /tmp/connect.log | tail -1 | grep -c 10.99.0.2)" = 1 ] && \
       [ "$(ex $P-peer-a sh -c "grep 'selected path' /tmp/serve.log | tail -1 | grep -c DIRECT")" = 1 ]; then break; fi
    sleep 2
  done
  echo "checked  $(date -u +%H:%M:%S.%3N)"
  ex $P-peer-b grep 'selected path' /tmp/connect.log | sed -E 's/^[0-9-]+T([0-9:.]{12}).*path="([A-Z]+)".* remote=([^ ]+).*/client \1 \2 \3/' | uniq
  ex $P-peer-a grep 'selected path' /tmp/serve.log | tail -3 | sed -E 's/^[0-9-]+T([0-9:.]{12}).*path="([A-Z]+)".* remote=([^ ]+).*/server \1 \2 \3/' | uniq
  ex $P-peer-b sh -c "grep -iE 'rebind|warn|error' /tmp/connect.log | cut -c1-200 | sort | uniq -c | sort -rn | head -5"
}

cmd=${1:-}; shift || true
case $cmd in
  up) up "$@" ;;
  down) down ;;
  trial) trial "$@" ;;
  bench) bench "$@" ;;
  failover) failover "$@" ;;
  client) start_client ;;
  roam) roam "$@" ;;
  parallel) parallel "$@" ;;
  leak) leak ;;
  lanroam) lanroam "$@" ;;
  *) sed -n 2,20p "$0"; exit 1 ;;
esac
