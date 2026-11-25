#!/bin/bash
# Replays every attack scenario (before / after securing) and saves the evidence in results/.
#   results/<scenario>.txt  : routing view (measure.sh), traffic test, received vs accepted, CPU/RAM
#   results/summary.csv     : one line per scenario
# Usage (from the repo root, in WSL/Linux):  ./attacks/run-scenarios.sh
# Takes ~15 min. Destroys and redeploys the lab twice.
cd "$(dirname "$0")/.." || exit 1
REPO=$(pwd); K=$REPO/attacks; A=$K/attack.sh; M=$K/measure.sh
L=clab-projet-bgp; OUT=$REPO/results; TMP=$(mktemp -d)
mkdir -p "$OUT"; rm -f "$OUT"/*.txt
echo "scenario,stage,attack,routers_hijacked,ases_touched,pings_to_attacker_H-A,pings_to_victim_H-V,routes_received_from_A-R,routes_accepted_from_A-R,session_A-R,T-A_cpu,T-A_mem" > "$OUT/summary.csv"

settle() { sleep 8; }
deploy() {  # $1 = topology file
  containerlab destroy -t topology/lab.clab.yml --cleanup >/dev/null 2>&1
  containerlab destroy -t Projet-BGP-main/topology/lab.clab.yml --cleanup >/dev/null 2>&1
  containerlab deploy -t "$1" --reconfigure >/dev/null 2>&1 || { echo "deploy failed"; exit 1; }
  sleep 45; "$K/setup-hosts.sh" >/dev/null
  docker exec $L-T-A vtysh -c "conf t" -c "router bgp 65020" -c "address-family ipv4 unicast" \
    -c "neighbor 192.0.2.9 soft-reconfiguration inbound" >/dev/null
}
traffic() { # 10 pings H-C -> 198.51.100.10 ; who receives them?
  for h in H-A H-V; do docker exec -d $L-$h sh -c "timeout 14 tcpdump -lni eth1 'icmp[icmptype]=8' > /tmp/cap.txt 2>/dev/null"; done
  sleep 1; docker exec $L-H-C ping -c 10 -i 0.5 -W 1 198.51.100.10 > "$TMP/ping.txt" 2>&1; sleep 9
  HA=$(docker exec $L-H-A sh -c "grep -c 'echo request' /tmp/cap.txt"); HV=$(docker exec $L-H-V sh -c "grep -c 'echo request' /tmp/cap.txt")
}
record() {  # $1 scenario id, $2 stage, $3 attack, $4 description
  local f="$OUT/$1.txt"
  traffic
  local meas; meas=$("$M" 198.51.100.10)
  local rcv acc sess
  rcv=$(docker exec $L-T-A vtysh -c "show bgp ipv4 unicast neighbors 192.0.2.9 received-routes" | grep -cE "[0-9.]+/[0-9]+ ")
  acc=$(docker exec $L-T-A vtysh -c "show bgp ipv4 unicast neighbors 192.0.2.9 routes" | grep -cE "[0-9.]+/[0-9]+ ")
  sess=$(docker exec $L-T-A vtysh -c "show bgp ipv4 unicast summary" | awk '$1=="192.0.2.9"{print ($10 ~ /^[0-9]+$/) ? "Established" : $10" "$11}')
  local st; st=$(docker stats --no-stream --format "{{.Name}},{{.CPUPerc}},{{.MemUsage}}" | grep -E "projet-bgp-(T-|A-R|V-R|C-R)" | sort)
  local ta; ta=$(echo "$st" | grep "T-A," | awk -F, '{split($3,m," / "); print $2","m[1]}')
  {
    echo "# $1 - $4"
    echo "stage: $2 | attack: $3 | date: $(date '+%Y-%m-%d %H:%M:%S')"
    echo; echo "## RPKI cache (T-A)"; docker exec $L-T-A vtysh -c "show rpki cache-connection" 2>&1 | head -3
    echo; echo "## Routing view: best path of each router to 198.51.100.10"; echo "$meas"
    echo; echo "## Traffic: 10 pings H-C -> 198.51.100.10"
    echo "received by attacker H-A : $HA"; echo "received by victim   H-V : $HV"; tail -2 "$TMP/ping.txt"
    echo; echo "## T-A <- A-R (session: $sess): received $rcv / accepted $acc"
    echo "--- received (before policy, first 10):"
    docker exec $L-T-A vtysh -c "show bgp ipv4 unicast neighbors 192.0.2.9 received-routes" | grep -E "[0-9.]+/[0-9]+ " | head -10
    echo "--- accepted (after policy, first 10):"
    docker exec $L-T-A vtysh -c "show bgp ipv4 unicast neighbors 192.0.2.9 routes" | grep -E "[0-9.]+/[0-9]+ " | head -10
    echo; echo "## T-A view of 198.51.100.0/24 (with RPKI state)"
    docker exec $L-T-A vtysh -c "show bgp ipv4 unicast 198.51.100.0/24" | grep -E "^  [0-9]|Origin|Local" | head -8
    echo; echo "## CPU / RAM (routers)"; echo "$st"
  } > "$f"
  local rh ah
  rh=$(echo "$meas" | awk -F': ' '/routers hijacked/{split($2,a," "); print a[1]"/"a[3]}')
  ah=$(echo "$meas" | awk -F': ' '/ASes touched/{split($2,a," "); print a[1]"/"a[3]}')
  echo "$1,$2,$3,$rh,$ah,$HA,$HV,$rcv,$acc,$sess,$ta" >> "$OUT/summary.csv"
  echo "  $1: routers $rh, ASes $ah, H-A $HA / H-V $HV, accepted $acc/$rcv, $sess"
}
run() { # $1 id, $2 stage, $3 attack, $4 description
  $A "$3" >/dev/null; settle; record "$1" "$2" "$3" "$4"
}
reset_session() { $A clear >/dev/null; docker exec $L-T-A vtysh -c "clear bgp ipv4 unicast 192.0.2.9" >/dev/null; sleep 15; }

# ROA variants for the S6 edge cases
mkdir -p "$TMP/maxlen25" "$TMP/wrongasn" "$TMP/noroa"
sed 's/"maxLength": 24, "asn": "AS65010"/"maxLength": 25, "asn": "AS65010"/' rpki/roas.json > "$TMP/maxlen25/roas.json"
sed 's/"asn": "AS65010"/"asn": "AS65099"/' rpki/roas.json > "$TMP/wrongasn/roas.json"
grep -v 65010 rpki/roas.json | sed 's/},$/}/' > "$TMP/noroa/roas.json"
mkdir -p "$OUT/roa-variants"; for v in maxlen25 wrongasn noroa; do cp "$TMP/$v/roas.json" "$OUT/roa-variants/$v.json"; done

echo "== Stage 1: trusting BGP (configs/, no inbound policy)"
deploy topology/lab.clab.yml
$A policy-off >/dev/null
run S4-01-baseline   trusting clear      "no attack (reference)"
run S4-02-subprefix  trusting subprefix  "sub-prefix hijack 198.51.100.0/25"
run S4-03-exact      trusting exact      "exact-prefix hijack 198.51.100.0/24"
run S4-04-forged     trusting forged     "forged origin /24 (path 65030 65010)"
run S4-05-flood      trusting flood      "1000 bogus prefixes from A-R"
$A clear >/dev/null; settle

echo "== Stage 2: ROV only (configs/ + RTR cache)"
$A rtr-start >/dev/null; $A policy-on >/dev/null
run S6-01-rov-subprefix   rov subprefix  "sub-prefix hijack, ROV on"
run S6-02-rov-exact       rov exact      "exact-prefix hijack, ROV on"
run S6-03-rov-forged      rov forged     "forged origin /24, ROV on (Valid!)"
run S6-04-rov-forged-sub  rov forged-sub "forged origin /25, ROA maxLength 24"
$A rtr-start "$TMP/maxlen25/roas.json" >/dev/null
run S6-05-badroa-maxlen25 rov-bad-roa forged-sub "forged origin /25, misconfigured ROA maxLength 25"
$A rtr-start "$TMP/noroa/roas.json" >/dev/null
run S6-06-noroa-subprefix rov-no-roa subprefix "sub-prefix hijack, victim has NO ROA (NotFound)"
$A rtr-start "$TMP/wrongasn/roas.json" >/dev/null
run S6-07-wrongasn-clear  rov-wrong-roa clear "no attack, ROA with wrong ASN (victim becomes Invalid)"
$A rtr-start >/dev/null
$A rtr-stop >/dev/null; sleep 5
run S6-08-rtr-down-subprefix rov-rtr-down subprefix "validator stopped (VRPs kept until expire)"

echo "== Stage 3: filters only (Projet-BGP-main/, no RTR cache)"
$A rtr-stop >/dev/null 2>&1
deploy Projet-BGP-main/topology/lab.clab.yml
run S5-01-filters-subprefix filters subprefix "sub-prefix hijack, prefix filters"
run S5-02-filters-exact     filters exact     "exact-prefix hijack, prefix filters"
run S5-03-filters-forged    filters forged    "forged origin /24, AS-path filter"
$A flood 50 >/dev/null; sleep 12
record S5-04-filters-flood filters flood "50 bogus prefixes vs maximum-prefix 5"
reset_session

echo "== Stage 4: filters + ROV (Projet-BGP-main/ + RTR cache)"
$A rtr-start >/dev/null
run S6-09-full-subprefix  filters+rov subprefix  "sub-prefix hijack, filters + ROV"
run S6-10-full-exact      filters+rov exact      "exact-prefix hijack, filters + ROV"
run S6-11-full-forged-sub filters+rov forged-sub "forged origin /25, filters + ROV"

$A clear >/dev/null; $A rtr-stop >/dev/null
containerlab destroy -t Projet-BGP-main/topology/lab.clab.yml --cleanup >/dev/null 2>&1
rm -rf "$TMP"
echo "== done: $OUT/summary.csv"; column -s, -t < "$OUT/summary.csv"
