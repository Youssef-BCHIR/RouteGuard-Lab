#!/usr/bin/env bash
# Controlled downstream OVS/T3 experiment. Run from the repository root.
# This is deliberately separate from primary ingress protection (mode A).
set -Eeuo pipefail

LAB=${LAB:-clab-projet-bgp}
TA=${LAB}-T-A
TC=${LAB}-T-C
TV=${LAB}-T-V
AR_IP=192.0.2.9
TA_LOOPBACK=10.0.0.2
TC_LOOPBACK=10.0.0.3
TV_LOOPBACK=10.0.0.1

usage() {
  cat <<'USAGE'
Usage: ./attacks/rov-ovs.sh enable|disable|status

 enable  T-A permits Invalid routes from A-R for this controlled test and
         sends RPKI OVS to the two other transit routers (T-C and T-V).
         T-C and T-V reject Invalid OVS from T-A.
 disable Removes the temporary OVS policy and restores primary mode A.
 status  Displays the relevant BGP policy and route state.

T-V needs the same OVS filter as T-C: T-A advertises the Invalid route to every
iBGP peer. With T-C alone, T-V keeps the /25, the traffic of the client is
forwarded by T-V towards T-A and the attacker, and V-R learns the /25 from T-V.

WARNING: enable temporarily permits Invalid routes into T-A. Use only in the
 isolated lab, with the attacker test announcement.
USAGE
}

need_container() { docker inspect "$1" >/dev/null 2>&1 || { echo "Missing container: $1" >&2; exit 1; }; }
vty() { docker exec "$1" vtysh "${@:2}"; }

for c in "$TA" "$TC" "$TV" "${LAB}-A-R"; do need_container "$c"; done

case "${1:-}" in
  enable)
    # Confirm the iBGP adjacencies exist before touching policy.
    for peer in "$TC_LOOPBACK" "$TV_LOOPBACK"; do
      vty "$TA" -c "show bgp ipv4 unicast summary" | grep -q "$peer" || {
        echo "T-A has no visible iBGP peer $peer; refusing OVS activation." >&2; exit 1;
      }
    done
    for n in "$TC" "$TV"; do
      vty "$n" -c "show bgp ipv4 unicast summary" | grep -q "$TA_LOOPBACK" || {
        echo "$n has no visible iBGP peer $TA_LOOPBACK; refusing OVS activation." >&2; exit 1;
      }
    done

    # Insert an earlier permit for Invalid routes, ahead of existing CUST-IN deny 5.
    # All other routes continue through the original CUST-IN filters at sequence 10.
    vty "$TA" -c "conf t" \
      -c "route-map CUST-IN permit 1" \
      -c "match rpki invalid" \
      -c "exit" \
      -c "router bgp 65020" \
      -c "address-family ipv4 unicast" \
      -c "neighbor $TC_LOOPBACK send-community extended rpki" \
      -c "neighbor $TV_LOOPBACK send-community extended rpki" \
      -c "exit-address-family" \
      -c "end"

    # Match the received OVS state on the iBGP ingress from T-A (T-C and T-V).
    for n in "$TC" "$TV"; do
      vty "$n" -c "conf t" \
        -c "route-map OVS-FROM-TA deny 5" \
        -c "match rpki-extcommunity invalid" \
        -c "exit" \
        -c "route-map OVS-FROM-TA permit 10" \
        -c "exit" \
        -c "router bgp 65020" \
        -c "address-family ipv4 unicast" \
        -c "neighbor $TA_LOOPBACK soft-reconfiguration inbound" \
        -c "neighbor $TA_LOOPBACK route-map OVS-FROM-TA in" \
        -c "exit-address-family" \
        -c "end"
    done

    # Re-evaluate both inbound policy and outbound iBGP attributes.
    vty "$TA" -c "clear bgp ipv4 unicast $AR_IP soft in" >/dev/null
    vty "$TA" -c "clear bgp ipv4 unicast $TC_LOOPBACK soft out" >/dev/null
    vty "$TA" -c "clear bgp ipv4 unicast $TV_LOOPBACK soft out" >/dev/null
    vty "$TC" -c "clear bgp ipv4 unicast $TA_LOOPBACK soft in" >/dev/null
    vty "$TV" -c "clear bgp ipv4 unicast $TA_LOOPBACK soft in" >/dev/null
    echo "OVS/T3 mode enabled. Verify actual OVS receipt on T-C and T-V before claiming success."
    ;;

  disable)
    # Remove only the temporary clauses/attachment. Keep original CUST-IN intact.
    for n in "$TC" "$TV"; do
      vty "$n" -c "conf t" \
        -c "router bgp 65020" \
        -c "address-family ipv4 unicast" \
        -c "no neighbor $TA_LOOPBACK route-map OVS-FROM-TA in" \
        -c "no neighbor $TA_LOOPBACK soft-reconfiguration inbound" \
        -c "exit-address-family" \
        -c "no route-map OVS-FROM-TA" \
        -c "end" || true
    done
    vty "$TA" -c "conf t" \
      -c "no route-map CUST-IN permit 1" \
      -c "router bgp 65020" \
      -c "address-family ipv4 unicast" \
      -c "no neighbor $TC_LOOPBACK send-community extended rpki" \
      -c "no neighbor $TV_LOOPBACK send-community extended rpki" \
      -c "exit-address-family" \
      -c "end" || true
    vty "$TA" -c "clear bgp ipv4 unicast $AR_IP soft in" >/dev/null
    vty "$TC" -c "clear bgp ipv4 unicast $TA_LOOPBACK soft in" >/dev/null
    vty "$TV" -c "clear bgp ipv4 unicast $TA_LOOPBACK soft in" >/dev/null
    echo "Temporary OVS policy removed. Primary mode A restored from the original CUST-IN policy."
    ;;

  status)
    echo '=== T-A: RPKI cache and victim VRPs ==='
    vty "$TA" -c "show rpki cache-connection" -c "show rpki prefix-table"
    echo '=== T-A: iBGP community advertisement configuration ==='
    vty "$TA" -c "show running-config" | grep -E "neighbor (${TC_LOOPBACK}|${TV_LOOPBACK}) send-community|route-map CUST-IN (deny|permit)" || true
    for n in "$TC" "$TV"; do
      echo "=== ${n#"${LAB}-"}: OVS import policy ==="
      vty "$n" -c "show running-config" | grep -E "OVS-FROM-TA|neighbor ${TA_LOOPBACK} route-map" || true
      echo "=== ${n#"${LAB}-"}: routes learned from T-A ==="
      vty "$n" -c "show bgp ipv4 unicast neighbors $TA_LOOPBACK received-routes" || true
    done
    ;;
  *) usage; exit 2 ;;
esac
