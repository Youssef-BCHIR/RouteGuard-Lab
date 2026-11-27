#!/usr/bin/env bash
# Collect a concise, reproducible ROV evidence bundle from the running lab.
set -Eeuo pipefail
LAB=${LAB:-clab-projet-bgp}
OUT=${1:-results/rov-evidence-$(date +%Y%m%d-%H%M%S)}
mkdir -p "$OUT"

capture() {
  local node=$1 name=$2; shift 2
  docker exec "${LAB}-${node}" vtysh "$@" >"$OUT/${node}-${name}.txt" 2>&1 || true
}
for n in T-V T-A T-C; do
  docker inspect "${LAB}-${n}" >/dev/null 2>&1 || { echo "Missing ${LAB}-${n}; deploy the lab first." >&2; exit 1; }
  capture "$n" rpki -c "show rpki cache-connection" -c "show rpki prefix-table"
  capture "$n" bgp-summary -c "show bgp ipv4 unicast summary"
done
capture T-A received-from-attacker -c "show bgp ipv4 unicast neighbors 192.0.2.9 received-routes"
capture T-A accepted-from-attacker -c "show bgp ipv4 unicast neighbors 192.0.2.9 routes"
capture T-A attack-prefix -c "show bgp ipv4 unicast 198.51.100.0/25"
capture T-C received-from-ta -c "show bgp ipv4 unicast neighbors 10.0.0.2 received-routes"
capture T-C attack-prefix -c "show bgp ipv4 unicast 198.51.100.0/25"
{
  echo "Evidence captured: $(date -Is)"
  echo "Lab: $LAB"
  echo "Scenario/mode: ${SCENARIO:-UNSPECIFIED} / ${ROV_MODE:-UNSPECIFIED}"
  echo "Important: inspect the files; command success alone is not proof of route classification or OVS receipt."
} > "$OUT/metadata.txt"
echo "Evidence saved to $OUT"
