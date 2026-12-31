#!/usr/bin/env bash
# Runs the NAT matrix and appends JSON lines to $OUT.
set -uo pipefail
cd "$(dirname "$0")"
OUT=${OUT:-/tmp/iroh-matrix.jsonl}
TRIALS=${TRIALS:-5}
export RELAY_DELAY=${RELAY_DELAY:-30}
for pair in "cone cone" "cone symmetric" "symmetric symmetric" "cone udp-block"; do
  set -- $pair
  ./lab.sh up "$1" "$2" "" 20 200mbit 2>/dev/null
  for i in $(seq 1 "$TRIALS"); do
    r=$(./lab.sh trial 15)
    echo "{\"nat_a\": \"$1\", \"nat_b\": \"$2\", \"trial\": $i, \"result\": $r}" | tee -a "$OUT"
  done
  b=$(./lab.sh bench 32 2>&1 | grep -oE '[0-9.]+ Mbit/s' | cut -d' ' -f1 | paste -sd' ')
  set -- $pair $b
  echo "{\"nat_a\": \"$1\", \"nat_b\": \"$2\", \"bench_mbit_down\": ${3:-null}, \"bench_mbit_up\": ${4:-null}}" | tee -a "$OUT"
done
