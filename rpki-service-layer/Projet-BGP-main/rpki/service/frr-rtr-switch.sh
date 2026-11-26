#!/usr/bin/env bash
# POST-HANDOFF (Member 2 territory). Live, unsaved switch of the RTR cache that T-V/T-A/T-C use.
# Same philosophy as attacks/attack.sh: vtysh-only, no file edits, `containerlab destroy+deploy`
# restores the repo configs (StayRTR). Refuses to run until verify-chain.sh --full has fully passed.
#   frr-rtr-switch.sh status | routinator | stayrtr
set -Eeuo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ROUTERS="T-V T-A T-C"

cur() { docker exec "${LAB}-$1" vtysh -c 'show running-config' | awk '$1=="rpki" && $2=="cache" {print $3, $4, $5}' | head -1; }  # "tcp HOST PORT"
vt() { local r=$1; shift; docker exec "${LAB}-$r" vtysh -c 'conf t' -c rpki -c "$*" >/dev/null; }  # one command per call (vtysh stops at first failure)

switch() { # switch <host> <port>
  for r in $ROUTERS; do
    c=$(cur "$r"); [ -n "$c" ] && vt "$r" "no rpki cache $c preference 1" || true
    vt "$r" "rpki cache tcp $1 $2 preference 1"; echo "$r: cache -> tcp $1 $2"
  done
  for r in $ROUTERS; do docker exec "${LAB}-$r" vtysh -c 'rpki reset' >/dev/null || true; done
  sleep 10
  for r in $ROUTERS; do docker exec "${LAB}-$r" vtysh -c 'clear bgp ipv4 unicast * soft in' >/dev/null || true; done
  status
}
status() { for r in $ROUTERS; do echo "== $r: $(cur "$r")"; docker exec "${LAB}-$r" vtysh -c 'show rpki cache-connection' -c 'show rpki prefix-table'; done; }

case "${1:-}" in
  status) status ;;
  routinator) [ -f "$STATE/VERIFIED" ] || die "handoff gate not passed: run ./rpki/service/verify-chain.sh --full first"
              switch "$ROUTINATOR_IP" "$RTR_PORT" ;;
  stayrtr) switch "$STAYRTR_IP" "$STAYRTR_PORT" ;;   # rollback; needs: attacks/attack.sh rtr-start
  *) sed -n '2,6p' "$0"; exit 2 ;;
esac
