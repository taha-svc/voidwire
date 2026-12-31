#!/usr/bin/env bash
# Usage: failover.sh <server-id> <mib> <hold-s>   (client in netns lan, cone)
set -uo pipefail
ID=$1; MIB=${2:-200}; HOLD=${3:-10}
B=/home/ubuntu/iroh-tcp-spike
./field.sh "$ID" 0 lan > /dev/null
sudo ip netns exec lan env SPIKE_PROGRESS=1 $B blast --to 127.0.0.1:19100 --down --mib "$MIB" > /tmp/failover.out 2>&1 &
bp=$!
sleep 5
echo "block   $(date -u +%H:%M:%S.%3N)"; sudo iptables -I FORWARD 1 -i vw-h -p udp -j DROP
sleep "$HOLD"
echo "restore $(date -u +%H:%M:%S.%3N)"; sudo iptables -D FORWARD -i vw-h -p udp -j DROP
wait $bp
echo "done    $(date -u +%H:%M:%S.%3N)"
cat /tmp/failover.out
for _ in $(seq 1 30); do grep 'selected path' /tmp/connect-lan.log | tail -1 | grep -q DIRECT && break; sleep 2; done
echo "checked $(date -u +%H:%M:%S.%3N)"
grep 'selected path' /tmp/connect-lan.log | sed -E 's/^[0-9-]+T([0-9:.]{12}).*path="([A-Z]+)".* remote=([^ ]+).*/\1 \2 \3/' | uniq
