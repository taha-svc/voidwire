#!/usr/bin/env bash
# A home-router-like NAT in a network namespace on the VPS.
# Usage: natns.sh up cone|symmetric | down
set -euo pipefail
PUB=$(ip -4 -o addr show dev ens3 | awk '{print $4}' | cut -d/ -f1)
down() {
  ip netns del lan 2>/dev/null || true
  ip link del vw-h 2>/dev/null || true
  iptables -t nat -S | grep -- '-s 10.200.0.0/24' | sed 's/^-A/-D/' | while read -r r; do iptables -t nat $r; done || true
  iptables -S | grep -- 'vw-h\|vw-nat' | sed 's/^-A/-D/;s/^-I/-D/' | while read -r r; do iptables $r; done || true
  rm -rf /etc/netns/lan
}
up() {
  local rnd=""; [ "$1" = symmetric ] && rnd="--random-fully"
  down
  ip netns add lan
  mkdir -p /etc/netns/lan && echo "nameserver 1.1.1.1" > /etc/netns/lan/resolv.conf
  # The host's /etc/hosts maps its own name to loopback, which means nothing inside the namespace.
  printf '127.0.0.1 localhost\n%s %s\n' "$PUB" "$(hostname -f)" > /etc/netns/lan/hosts
  ip link add vw-h type veth peer name vw-n
  ip link set vw-n netns lan
  ip addr add 10.200.0.1/24 dev vw-h && ip link set vw-h up
  ip netns exec lan sh -c 'ip addr add 10.200.0.2/24 dev vw-n; ip link set vw-n up; ip link set lo up; ip route add default via 10.200.0.1'
  sysctl -qw net.ipv4.ip_forward=1
  # Outbound NAT to the internet, and to this host's own address (the relay lives here),
  # so the relay's address discovery sees the NATed address, as it would from outside.
  iptables -t nat -A POSTROUTING -s 10.200.0.0/24 -o ens3 -j MASQUERADE $rnd
  iptables -t nat -A INPUT -s 10.200.0.0/24 -d "$PUB" -j SNAT --to-source "$PUB" $rnd
  iptables -A FORWARD -i vw-h -o ens3 -j ACCEPT
  iptables -A FORWARD -i ens3 -o vw-h -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  # Like a router: unsolicited UDP from the WAN is dropped (the relay's QAD port excepted).
  iptables -I INPUT 1 -i ens3 -p udp -m conntrack --ctstate NEW ! --dport 7842 -m comment --comment vw-nat -j DROP
  echo "natns up: $1 (public $PUB)"
}
case ${1:-} in up) up "${2:-cone}" ;; down) down; echo "natns down" ;; *) echo "usage"; exit 1 ;; esac
