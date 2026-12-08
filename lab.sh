#!/usr/bin/env bash
# Projet-BGP - BGP prefix hijacking, and how RPKI / ROV stops it.
#
#   ./lab.sh deploy     1. start the BGP topology (no protection)
#   ./lab.sh attack     2. A-R (AS65030) hijacks the victim's prefix  -> the attack WORKS
#   ./lab.sh secure     3. start RPKI and turn on ROV + filters on the transit routers
#   ./lab.sh attack     4. same attack again                          -> the attack FAILS
#
#   ./lab.sh check      who receives the traffic sent to the victim server?
#   ./lab.sh clear      stop the attack
#   ./lab.sh unsecure   turn the protection off again
#   ./lab.sh destroy    remove the lab and the RPKI containers
#   ./lab.sh state      short status + real traffic path (used by the GUI)
set -u
cd "$(dirname "$0")"

LAB=clab-projet-bgp
TOPO=topology/lab.clab.yml
VICTIM_IP=198.51.100.10        # the victim's server (H-V)
HIJACK=198.51.100.0/25         # what the attacker announces: more specific than the victim's /24
ATTACKER_AS=65030
TRANSIT=(T-V T-A T-C)
declare -A PEER=([T-V]=192.0.2.6 [T-A]=192.0.2.9 [T-C]=192.0.2.11)   # eBGP neighbour of each transit router

say()     { printf '\n\033[1m== %s\033[0m\n' "$*"; }
die()     { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }
vty()     { local r=$1; shift; docker exec "$LAB-$r" vtysh "$@"; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }
need_lab() {
  running "$LAB-T-A" || die "the lab is not running. Start it with: ./lab.sh deploy"
  local out; out=$(vty T-A -c "show bgp summary" 2>&1)
  [[ $out == *"is not running"* ]] && die "FRR (bgpd) is not running in the routers. Redeploy the lab: ./lab.sh deploy"
  return 0
}
soft_in() { for r in "${TRANSIT[@]}"; do vty "$r" -c "clear bgp ipv4 unicast * soft in" >/dev/null; done; }
protected() { vty T-A -c "show running-config" 2>/dev/null | grep -qE "neighbor ${PEER[T-A]} route-map (ROV-IN|ROV-OVS) in"; }

# ---------------------------------------------------------------- step 1
deploy() {
  for c in docker containerlab jq; do command -v $c >/dev/null || die "missing command: $c"; done
  # FRR cannot read files with Windows line endings (CRLF), e.g. after a git checkout on Windows
  find configs topology -type f -exec sed -i 's/\r$//' {} +
  say "Step 1 - deploying the BGP topology (no protection)"
  running rpki-routinator && ./rpki/rpki.sh down   # they use the lab network
  containerlab deploy -t "$TOPO" --reconfigure || die "containerlab deploy failed"

  say "Configuring the hosts"
  for h in H-V H-A H-C; do
    docker exec "$LAB-$h" apk add -q --no-progress tcpdump >/dev/null 2>&1 || echo "  could not install tcpdump on $h (no internet?)"
  done
  docker exec "$LAB-H-V" sh -c "ip addr add $VICTIM_IP/24 dev eth1 2>/dev/null; ip route replace 203.0.113.0/24 via 198.51.100.1; ip route replace 192.0.2.0/24 via 198.51.100.1"
  docker exec "$LAB-H-A" sh -c "ip addr add $VICTIM_IP/25 dev eth1 2>/dev/null; ip route replace 203.0.113.0/24 via 198.51.100.1; ip route replace 192.0.2.0/24 via 198.51.100.1"
  docker exec "$LAB-H-C" sh -c "ip addr add 203.0.113.10/24 dev eth1 2>/dev/null; ip route replace 198.51.100.0/24 via 203.0.113.1; ip route replace 192.0.2.0/24 via 203.0.113.1"
  echo "  H-V = $VICTIM_IP (real server)   H-A = $VICTIM_IP (fake server)   H-C = 203.0.113.10 (client)"

  say "Waiting for BGP to converge"
  for _ in $(seq 1 45); do
    vty C-R -c "show bgp ipv4 unicast 198.51.100.0/24 json" 2>/dev/null | grep -q '"prefix"' && break; sleep 2
  done
  check
}

# ---------------------------------------------------------------- steps 2 and 4
attack() {
  need_lab
  say "Attack - A-R (AS$ATTACKER_AS) announces $HIJACK (the victim owns 198.51.100.0/24)"
  echo "  A more specific prefix always wins in routing, so if it is accepted, traffic goes to A-R."
  vty A-R -c "conf t" -c "ip route $HIJACK Null0" -c "router bgp $ATTACKER_AS" -c "address-family ipv4 unicast" -c "network $HIJACK" >/dev/null
  echo "  waiting 10 s for BGP to spread the route..."; sleep 10
  check
}

clear_attack() {
  need_lab
  vty A-R -c "conf t" -c "router bgp $ATTACKER_AS" -c "address-family ipv4 unicast" -c "no network $HIJACK" >/dev/null 2>&1
  vty A-R -c "conf t" -c "no ip route $HIJACK Null0" >/dev/null 2>&1
  echo "attack stopped: A-R no longer announces $HIJACK (wait ~5 s, then ./lab.sh check)"
}

# ---------------------------------------------------------------- step 3
secure() {
  need_lab
  say "Step 3a - starting RPKI: Krill signs the ROAs, Routinator validates them"
  ./rpki/rpki.sh up || die "RPKI did not start (see above)"

  say "Step 3b - turning on ROV + filters on T-V, T-A, T-C (configs/<router>/secure.conf)"
  for r in "${TRANSIT[@]}"; do vty "$r" -f /etc/frr/secure.conf >/dev/null && echo "  $r: protection on"; done

  echo "  waiting for the routers to download the VRPs over RTR..."
  for _ in $(seq 1 30); do vty T-A -c "show rpki prefix-table" 2>/dev/null | grep -q "^198\.51\.100\.0" && break; sleep 2; done
  soft_in; sleep 3
  rpki_view
  echo; echo "The network is protected. Run the attack again: ./lab.sh attack"
}

unsecure() {
  need_lab
  ctl unsecure >/dev/null && echo "protection off on T-V, T-A, T-C: no ROV filtering and no RPKI validation"
}

# ---------------------------------------------------------------- checks
rpki_view() {
  say "RPKI on T-A (the router facing the attacker)"
  vty T-A -c "show rpki cache-connection" 2>&1 | head -2 | sed 's/^/  /'
  echo "  VRPs on the router (who may announce what):"
  vty T-A -c "show rpki prefix-table" 2>/dev/null | grep -E "^[0-9]" | sed 's/^/    /'
  local line
  line=$(vty T-A -c "show bgp ipv4 unicast neighbors ${PEER[T-A]} received-routes" 2>/dev/null | grep " $HIJACK " | head -1)
  if [ -n "$line" ]; then
    echo "  Route received from A-R (I = RPKI invalid, V = valid, N = not found):"
    echo "    $line"
    if vty T-A -c "show bgp ipv4 unicast neighbors ${PEER[T-A]} routes" 2>/dev/null | grep -q " $HIJACK "; then
      echo "    -> ACCEPTED by T-A"
    else
      echo "    -> REJECTED by T-A (the ROA allows only AS65010, up to /24)"
    fi
  fi
}

check() {
  need_lab
  say "Best route of each router to the victim server $VICTIM_IP"
  printf "  %-6s %-18s %s\n" ROUTER PREFIX "AS PATH"
  local r j pfx path flag
  for r in V-R T-V T-A T-C C-R; do
    # Prefix actually installed (zebra longest match), then its BGP entry. Asking BGP for
    # the address directly returns nothing when ROV left an empty /25 node behind.
    pfx=$(vty "$r" -c "show ip route $VICTIM_IP json" 2>/dev/null | jq -r 'keys[0] // "-"' 2>/dev/null)
    j=$(vty "$r" -c "show bgp ipv4 unicast ${pfx:--} json" 2>/dev/null)
    path=$(jq -r '[.paths[]? | select(.bestpath.overall==true)][0].aspath.string // ""' <<<"$j" 2>/dev/null)
    [ "$path" = Local ] && path=""
    [ "${pfx:--}" = - ] && path="(no route)"
    flag=""; [[ " $path " == *" $ATTACKER_AS "* ]] && flag="   <-- to the ATTACKER"
    printf "  %-6s %-18s %s%s\n" "$r" "${pfx:--}" "${path:-(local)}" "$flag"
  done

  protected && rpki_view

  say "Traffic test - the client H-C pings $VICTIM_IP 5 times. Who receives the pings?"
  for h in H-V H-A; do
    docker exec -d "$LAB-$h" sh -c "timeout 10 tcpdump -lni eth1 'icmp[icmptype]=8' > /tmp/cap.txt 2>/dev/null"
  done
  sleep 1; docker exec "$LAB-H-C" ping -c 5 -i 0.5 -W 1 "$VICTIM_IP" >/dev/null 2>&1; sleep 7
  local hv ha
  hv=$(docker exec "$LAB-H-V" sh -c "grep -c 'echo request' /tmp/cap.txt || true" 2>/dev/null)
  ha=$(docker exec "$LAB-H-A" sh -c "grep -c 'echo request' /tmp/cap.txt || true" 2>/dev/null)
  echo "  received by the victim   H-V : ${hv:-0}"
  echo "  received by the attacker H-A : ${ha:-0}"
  echo
  if [ "${ha:-0}" -gt 0 ]; then echo "RESULT: HIJACKED - the attacker receives the victim's traffic"
  elif [ "${hv:-0}" -gt 0 ]; then echo "RESULT: SAFE - the traffic reaches the real victim"
  else echo "RESULT: NO TRAFFIC - nobody received the pings (is tcpdump installed on the hosts?)"; fi
}

# which router owns each next-hop address (to follow the forwarding tables hop by hop)
declare -A OWNER=([192.0.2.0]=T-V [192.0.2.1]=T-A [192.0.2.2]=T-V [192.0.2.3]=T-C [192.0.2.4]=T-A [192.0.2.5]=T-C
  [192.0.2.6]=V-R [192.0.2.7]=T-V [192.0.2.8]=T-A [192.0.2.9]=A-R [192.0.2.10]=T-C [192.0.2.11]=C-R
  [10.0.0.1]=T-V [10.0.0.2]=T-A [10.0.0.3]=T-C)

fib_path() {   # real data-plane path of a packet from the client H-C to the victim IP
  local r=C-R hops="H-C C-R" out nh
  for _ in 1 2 3 4 5 6; do
    out=$(docker exec "$LAB-$r" ip route get "$VICTIM_IP" 2>&1)
    case $out in *unreachable*|*blackhole*|*prohibit*|*"No route"*) echo "$hops drop"; return ;; esac
    nh=$(sed -n 's/.* via \([0-9.]*\) .*/\1/p' <<<"$out")
    if [ -z "$nh" ]; then   # directly connected: delivered to the host behind this router
      case $r in V-R) echo "$hops H-V" ;; A-R) echo "$hops H-A" ;; *) echo "$hops drop" ;; esac; return
    fi
    r=${OWNER[$nh]:-}; [ -z "$r" ] && { echo "$hops drop"; return; }   # e.g. default route to the mgmt network
    hops="$hops $r"
  done
  echo "$hops"
}

state() {   # key=value lines for the GUI
  if ! running "$LAB-T-A"; then echo "lab=down"; echo "attack=off"; echo "protection=off"
  else
    echo "lab=up"
    if vty A-R -c "show running-config" 2>/dev/null | grep "network $HIJACK" >/dev/null; then
      echo "attack=on"
      if vty T-A -c "show bgp ipv4 unicast neighbors ${PEER[T-A]} routes" 2>/dev/null | grep " $HIJACK " >/dev/null; then
        echo "hijack=accepted"
      elif vty T-A -c "show bgp ipv4 unicast neighbors ${PEER[T-A]} received-routes" 2>/dev/null | grep " $HIJACK " >/dev/null; then
        echo "hijack=rejected"
      fi
    else
      echo "attack=off"
    fi
    protected && echo "protection=on" || echo "protection=off"
    echo "path=$(fib_path)"
  fi
  running rpki-routinator && echo "rpki=up" || echo "rpki=down"
}

destroy() {
  ./rpki/rpki.sh down
  containerlab destroy -t "$TOPO" --cleanup
}

# richer operations delegated to the Python controller (report section 4.4)
ctl() { command -v python3 >/dev/null || die "python3 is required for '$1'"; python3 -m controller "$@"; }

case "${1:-}" in
  deploy)   deploy ;;
  attack)   shift; [ -n "${1:-}" ] && ctl attack "$1" || attack ;;   # attack [type]
  secure)   secure ;;
  check)    check ;;
  clear)    clear_attack ;;
  unsecure) unsecure ;;
  state)    state ;;
  destroy)  destroy ;;
  # --- controller-backed commands ---
  scenario)    shift; ctl scenario "$@" ;;        # scenario T0|T1|T2|T3|T4
  repeat)      shift; ctl repeat "$@" ;;          # repeat T2 -n 5  (warm-up + statistics)
  campaign)    shift; ctl campaign "$@" ;;        # campaign -n 3   (every scenario)
  rov-mode)    shift; ctl rov-mode "$@" ;;         # rov-mode disabled|ingress_reject|ovs_downstream
  classify)    ctl classify ;;                     # C1-C4 classification tests
  preconditions) shift; ctl preconditions "$@" ;;
  route)       shift; ctl route "$@" ;;            # route <router> <prefix>
  probe)       shift; ctl probe "$@" ;;
  attacks)     ctl attacks ;;                      # list attack types
  withdraw)    shift; ctl withdraw "$@" ;;
  gui)         exec ./gui/run.sh ;;
  test)        python3 tests/test_rov.py ;;
  *)        sed -n '2,14p' "$0"
            echo
            echo "Advanced (Python controller):"
            echo "  ./lab.sh scenario T0|T1|T2|T3|T4   run a full scenario + export evidence"
            echo "  ./lab.sh rov-mode <mode>           disabled | ingress_reject | ovs_downstream"
            echo "  ./lab.sh attack <type>             subprefix | exact | subprefix-spoof | origin-spoof"
            echo "  ./lab.sh repeat T2 -n 5            warm-up + 5 runs + mean/median/stdev"
            echo "  ./lab.sh campaign -n 3             every scenario, 3 runs each"
            echo "  ./lab.sh classify                  run the C1-C4 classification tests"
            echo "  ./lab.sh attacks                   list the attack types"
            echo "  ./lab.sh test                      run the unit tests"
            echo "  ./lab.sh gui                       start the Streamlit control panel"
            exit 1 ;;
esac
