#!/usr/bin/env bash
# primary mode A: ROV ingress rejection on T-A (route-map ROV-IN).
# Run from the repository root. Live vtysh changes only, never saved (same philosophy as attack.sh):
# `containerlab destroy` + `deploy` always restores the configs of the repo.
#
# ROV-IN contains ONLY the ROV decision (deny Invalid, permit Valid, permit NotFound). It replaces CUST-IN
# on the T-A <- A-R session while enabled, so that the prefix-list (le 24) and the AS-path filter of CUST-IN
# cannot be the reason why the forged /25 disappears. This is what makes the rejection attributable to ROV.
#
#   rov-modeA.sh enable    attach ROV-IN inbound on T-A for A-R (refuses to run without VRPs on T-A)
#   rov-modeA.sh disable   re-attach the original CUST-IN and remove ROV-IN
#   rov-modeA.sh status    RTR state, VRPs, attached policy, received vs accepted routes from A-R
set -Eeuo pipefail

LAB=${LAB:-clab-projet-bgp}
TA=${LAB}-T-A
AR_IP=192.0.2.9
VICTIM=198.51.100.0
vty() { docker exec "$TA" vtysh "$@"; }

usage() { sed -n '2,15p' "$0"; exit 2; }

need_container() { docker inspect "$TA" >/dev/null 2>&1 || { echo "Missing container $TA: deploy the lab first." >&2; exit 1; }; }

vrps_ready() { # T-A must hold VRPs from the RTR cache before any ROV test (ENF-06)
  local t; t=$(vty -c "show rpki prefix-table" 2>&1) || true
  if ! grep -qE '(198\.51\.100\.0|203\.0\.113\.0)' <<<"$t"; then
    echo "T-A has no VRP: RTR not connected or cache empty. Check 'show rpki cache-connection' on T-A and the RPKI service." >&2
    echo "$t" >&2; exit 1
  fi
  grep -qE "${VICTIM//./\\.}.*65010" <<<"$t" || echo "WARNING: no VRP 198.51.100.0/24 AS65010 on T-A (a non-baseline scenario is active?)" >&2
}

case "${1:-}" in
  enable)
    need_container; vrps_ready
    vty -c "conf t" \
      -c "route-map ROV-IN deny 10" -c "match rpki invalid" -c "exit" \
      -c "route-map ROV-IN permit 20" -c "match rpki valid" -c "exit" \
      -c "route-map ROV-IN permit 30" -c "match rpki notfound" -c "exit" \
      -c "router bgp 65020" -c "address-family ipv4 unicast" \
      -c "neighbor $AR_IP soft-reconfiguration inbound" \
      -c "neighbor $AR_IP route-map ROV-IN in" \
      -c "exit-address-family" -c "end"
    vty -c "clear bgp ipv4 unicast $AR_IP soft in" >/dev/null
    echo "Mode A enabled on T-A: ROV-IN inbound from $AR_IP. Check with: $0 status"
    ;;
  disable)
    need_container
    vty -c "conf t" \
      -c "router bgp 65020" -c "address-family ipv4 unicast" \
      -c "neighbor $AR_IP route-map CUST-IN in" \
      -c "exit-address-family" \
      -c "no route-map ROV-IN" -c "end"
    vty -c "clear bgp ipv4 unicast $AR_IP soft in" >/dev/null
    echo "Mode A disabled: original CUST-IN re-attached on T-A, ROV-IN removed."
    ;;
  status)
    need_container
    echo "=== T-A: RTR cache ===";            vty -c "show rpki cache-connection" || true
    echo "=== T-A: VRP table ===";            vty -c "show rpki prefix-table" || true
    echo "=== T-A: policy attached to $AR_IP ==="
    vty -c "show running-config" | grep -E "neighbor $AR_IP (route-map|soft)" || echo "(no inbound route-map)"
    echo "=== T-A: received from A-R (before policy; V/I/N = RPKI state) ==="
    vty -c "show bgp ipv4 unicast neighbors $AR_IP received-routes" || true
    echo "=== T-A: accepted from A-R (after policy) ==="
    vty -c "show bgp ipv4 unicast neighbors $AR_IP routes" || true
    echo "=== T-A: ROV-IN counters ===";      vty -c "show route-map ROV-IN" || true
    ;;
  *) usage ;;
esac
