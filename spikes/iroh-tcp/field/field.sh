#!/usr/bin/env bash
# Field test client. Usage: field.sh <server-id> <mib> [netns]
set -uo pipefail
ID=$1; MIB=${2:-32}; NS=${3:-}
B=/home/ubuntu/iroh-tcp-spike
L=/tmp/connect${NS:+-$NS}.log
RUN=""; [ -n "$NS" ] && RUN="sudo ip netns exec $NS"
ENV="${EXTRA:-} SPIKE_NO_PORTMAP=1 SPIKE_PATH_IDLE_MS=5000 SPIKE_PATH_KEEPALIVE_MS=2000"
sudo pkill -f "^$B connect" 2>/dev/null; sleep 0.5
$RUN env $ENV nohup $B connect --relay https://${RELAY_HOST:?set RELAY_HOST}:8443 --server "$ID" --listen 127.0.0.1:19100 > $L 2>&1 < /dev/null &
for _ in $(seq 1 100); do grep -q listening $L 2>/dev/null && break; sleep 0.1; done
for _ in $(seq 1 100); do grep -q 'path="DIRECT"' $L && break; sleep 0.2; done
t_direct=$(grep 'path="DIRECT"' $L | head -1 | grep -oE ' t_ms=[0-9]+' | cut -d= -f2)
hs=$(grep -oE 'handshake_ms=[0-9]+' $L | cut -d= -f2)
echo "handshake_ms=${hs:-?} t_direct_ms=${t_direct:-none}"
grep 'selected path' $L | sed -E 's/^.*path="([A-Z]+)".* remote=([^ ]+) rtt_ms=([0-9]+) t_ms=([0-9]+).*/  \4ms \1 \2 rtt=\3ms/' | uniq
if [ "$MIB" -gt 0 ]; then
  $RUN $B blast --to 127.0.0.1:19100 --down --mib "$MIB"
  $RUN $B blast --to 127.0.0.1:19100 --mib "$MIB"
fi
