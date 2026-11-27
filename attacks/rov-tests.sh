#!/usr/bin/env bash
# Report scenarios T0..T4 and classification cases C1..C4, with saved evidence per scenario.
# Run from the repository root, in WSL/Linux, with:
#   - the lab deployed and ./attacks/setup-hosts.sh done
#   - the RPKI service up and baseline VRPs served (./rpki/service/verify-chain.sh --full passed)
#   - T-V / T-A / T-C pointing at Routinator (configs/*/frr.conf, or ./rpki/service/frr-rtr-switch.sh routinator)
#
#   ./attacks/rov-tests.sh                 T0 T1 T2 T3 T4 C1 C2 C3 C4, then restores the repo policy
#   ./attacks/rov-tests.sh T3              only those tests (each one sets up its own start state)
#   ./attacks/rov-tests.sh C1 C2 C3 C4     classification cases only (C4 switches the ROA to maxLength 25, then restores it)
#   REPS=3 ./attacks/rov-tests.sh          repeat the whole series 3 times (for mean / dispersion)
#   PCAP=1 ./attacks/rov-tests.sh T2       also save PCAPs of the BGP links (needs sudo and tcpdump on the host)
#
# Classification cases (each one is read twice):
#   1. policy off      -> the route is accepted, so its RPKI state can be read in the BGP table of T-A
#   2. ROV-IN on T-A   -> the decision is read (received from A-R vs accepted)
#
# Evidence: results/rov-tests/<timestamp>/run<N>/<ID>/  + summary.csv + classification.csv.
# All changes are live (not saved). Exit code != 0 if a check FAILED; the evidence is still written.
# A FAIL means "look at the files": a route absent from a table is only a proof if the check before it passed.
set -Eeuo pipefail
cd "$(dirname "$0")/.."

LAB=${LAB:-clab-projet-bgp}
A=./attacks/attack.sh; MA=./attacks/rov-modeA.sh; OVS=./attacks/rov-ovs.sh
SCEN=${SCEN:-./rpki/service/scenario.sh}
OUT=${OUT:-results/rov-tests/$(date +%Y%m%d-%H%M%S)}
REPS=${REPS:-1}
AR_IP=192.0.2.9; TA_LO=10.0.0.2; TC_LO=10.0.0.3; TV_LO=10.0.0.1
ATTACK=198.51.100.0/25
NOTFOUND_PFX=100.64.0.0/24
PFX=$ATTACK
FAILS=0; SCEN_CHANGED=0; D=/dev/null; RUN=1; HA=-; HV=-

vt() { local n=$1; shift; docker exec "${LAB}-$n" vtysh "$@"; }
settle() { sleep "${SETTLE:-10}"; }
say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

check() { # check <description> <actual> <expected>
  if [ "$2" = "$3" ]; then printf '  PASS  %s\n' "$1"; else printf '  FAIL  %s (got %s, expected %s)\n' "$1" "${2:-nothing}" "$3"; FAILS=$((FAILS+1)); fi
  echo "$([ "$2" = "$3" ] && echo PASS || echo FAIL) $1 got=$2 expected=$3" >> "$D/checks.txt"
}
ge8() { [ "${1:-0}" -ge 8 ] 2>/dev/null && echo yes || echo no; }   # at least 8 of 10 pings

# NB: capture first, grep after: `cmd | grep -q` + pipefail gives a false "no" when grep exits before cmd finishes writing.
in_adj() { # in_adj <node> <neighbor> <received-routes|routes> [prefix] -> yes/no : prefix present in that neighbor view
  local o re=${4:-$PFX}; o=$(vt "$1" -c "show bgp ipv4 unicast neighbors $2 $3" 2>/dev/null || true); re=${re//./\\.}
  grep -qE "(^|[^0-9.])${re}( |\$)" <<<"$o" && echo yes || echo no; }
in_table() { # in_table <node> [prefix] -> yes/no : prefix installed in the node's BGP table
  local o; o=$(vt "$1" -c "show bgp ipv4 unicast ${2:-$PFX} json" 2>/dev/null || true)
  grep -q '"prefix"' <<<"$o" && echo yes || echo no; }
norm() { tr -d ' ,\r' | tr 'A-Z' 'a-z'; }
state_of() { # state_of <text-file> <json-file> -> valid|invalid|notfound|"" (RPKI state of the first path, text or JSON output)
  local s; s=$(grep -ioE 'validation-state: *[a-z ]+' "$1" 2>/dev/null | head -1 | sed 's/.*: *//' || true)
  [ -z "$s" ] && s=$(grep -ioE '"rpkiValidationState" *: *"[a-z ]+"' "$2" 2>/dev/null | head -1 | sed 's/.*: *"//; s/"//' || true)
  printf '%s' "$s" | norm; }
state_from_peer() { # state_from_peer <peer-ip> <text-file> <json-file> -> RPKI state of the path learned from that peer
  local s
  s=$(jq -r --arg p "$1" '[.paths[]? | select((.peer.peerId // "")==$p) | .rpkiValidationState // empty][0] // empty' "$3" 2>/dev/null || true)
  [ -z "$s" ] && s=$(awk -v ip="$1" 'index($0," from " ip " "){f=1} f && /validation-state/{sub(/.*validation-state: */,""); print; exit}' "$2" 2>/dev/null || true)
  printf '%s' "$s" | norm; }
deny_hits() { # deny_hits <node> -> how many times "deny 5" (match rpki-extcommunity invalid) of OVS-FROM-TA was used
  local o; o=$(vt "$1" -c "show route-map OVS-FROM-TA" 2>/dev/null || true)
  awk '/^BGP:/{b=1} b && /deny, sequence 5 Invoked/{print $NF; exit}' <<<"$o"; }

precheck() { # ENF-06: never run a protected test without RTR + VRPs on all three routers
  say "Preconditions (RTR connected, VRPs present on T-V / T-A / T-C)"
  for n in T-V T-A T-C; do
    docker inspect "${LAB}-$n" >/dev/null 2>&1 || { echo "Missing ${LAB}-$n: deploy the lab first." >&2; exit 1; }
    local t; t=$(vt "$n" -c "show rpki prefix-table" 2>&1 || true)
    grep -qE '198\.51\.100\.0.*65010' <<<"$t" \
      || { echo "$n has no VRP 198.51.100.0/24 AS65010. Check 'show rpki cache-connection' on $n; restore the baseline: ./rpki/service/scenario.sh restore" >&2; exit 1; }
    echo "  $n: baseline VRP present"
  done
  [ "${PCAP:-0}" = 1 ] && { sudo -v || { echo "PCAP=1 needs sudo" >&2; exit 1; }; }
  return 0
}

ann_notfound() { # independent prefix, no covering VRP, origin AS65030 -> NotFound
  docker exec "${LAB}-A-R" vtysh -c "conf t" -c "ip route $NOTFOUND_PFX Null0" -c "router bgp 65030" \
    -c "address-family ipv4 unicast" -c "network $NOTFOUND_PFX" >/dev/null; }
drop_notfound() {
  docker exec "${LAB}-A-R" vtysh -c "conf t" -c "router bgp 65030" -c "address-family ipv4 unicast" -c "no network $NOTFOUND_PFX" >/dev/null 2>&1 || true
  docker exec "${LAB}-A-R" vtysh -c "conf t" -c "no ip route $NOTFOUND_PFX Null0" >/dev/null 2>&1 || true; }

reset_state() { # known start state: no OVS experiment, repo policy (CUST-IN) everywhere, no attack
  "$OVS" disable >/dev/null 2>&1 || true
  "$MA" disable  >/dev/null 2>&1 || true
  "$A" policy-on >/dev/null
  "$A" clear     >/dev/null
  drop_notfound
  settle
}

pcap_start() { # one capture per BGP link + RTR, started before the scenario actions
  [ "${PCAP:-0}" = 1 ] || return 0
  mkdir -p "$D/pcap"
  local spec
  for spec in "T-A eth1 179 A-R_T-A" "T-A eth3 179 T-A_T-C" "T-A eth2 179 T-A_T-V" "T-C eth1 179 T-C_C-R" "T-A eth0 323 RTR_T-A"; do
    set -- $spec
    sudo -n ip netns exec "${LAB}-$1" tcpdump -i "$2" -nn -U -w "$D/pcap/$4-$(date +%H%M%S).pcap" "tcp port $3" >/dev/null 2>&1 &
  done
  sleep 1
}
pcap_stop() {
  [ "${PCAP:-0}" = 1 ] || return 0
  sudo -n pkill -INT -f "tcpdump -i .* -w $OUT/" >/dev/null 2>&1 || true; sleep 1
  sudo -n chown -R "$(id -u):$(id -g)" "$OUT" >/dev/null 2>&1 || true
}

probe() { # 10 pings H-C -> 198.51.100.10, who receives them? (same method as run-scenarios.sh)
  for h in H-A H-V; do docker exec -d "${LAB}-$h" sh -c "timeout 14 tcpdump -lni eth1 'icmp[icmptype]=8' > /tmp/cap.txt 2>/dev/null" || true; done
  sleep 1
  docker exec "${LAB}-H-C" ping -c 10 -i 0.5 -W 1 198.51.100.10 > "$D/ping.txt" 2>&1 || true
  sleep 9
  HA=$(docker exec "${LAB}-H-A" sh -c "grep -c 'echo request' /tmp/cap.txt || true" 2>/dev/null); HA=${HA//[^0-9]/}; HA=${HA:-0}
  HV=$(docker exec "${LAB}-H-V" sh -c "grep -c 'echo request' /tmp/cap.txt || true" 2>/dev/null); HV=${HV//[^0-9]/}; HV=${HV:-0}
  echo "pings received by attacker H-A: $HA / by victim H-V: $HV" | tee "$D/probe.txt"
}

record() { # record <ID> <rov-mode> <description>   -> evidence files + one summary line (prefix under test: $PFX)
  { echo "scenario: $1"; echo "mode: $2"; echo "description: $3"; echo "prefix under test: $PFX"; echo "date: $(date -Is)"
    echo "VRP on T-A for the victim prefix:"; vt T-A -c "show rpki prefix-table" 2>&1 | grep -E "198\.51\.100|Prefix" || true; } > "$D/metadata.txt"
  SCENARIO="$1" ROV_MODE="$2" ./attacks/verify-rov.sh "$D/vtysh" >/dev/null
  vt T-A -c "show bgp ipv4 unicast $PFX"                 > "$D/T-A-prefix-detail.txt" 2>&1 || true
  vt T-A -c "show bgp ipv4 unicast $PFX json"            > "$D/T-A-prefix.json" 2>&1 || true
  vt T-A -c "show bgp ipv4 unicast 198.51.100.0/24"      > "$D/T-A-victim-prefix-detail.txt" 2>&1 || true
  vt T-V -c "show bgp ipv4 unicast 198.51.100.0/24"      > "$D/T-V-victim-prefix-detail.txt" 2>&1 || true
  vt T-V -c "show bgp ipv4 unicast 198.51.100.0/24 json" > "$D/T-V-victim-prefix.json" 2>&1 || true
  vt T-V -c "show bgp ipv4 unicast $PFX"                 > "$D/T-V-prefix.txt" 2>&1 || true
  vt T-A -c "show route-map ROV-IN"                      > "$D/T-A-routemap-ROV-IN.txt" 2>&1 || true
  vt T-A -c "show running-config"                        > "$D/T-A-running-config.txt" 2>&1 || true
  vt T-C -c "show route-map OVS-FROM-TA"                 > "$D/T-C-routemap-OVS-FROM-TA.txt" 2>&1 || true
  vt T-V -c "show route-map OVS-FROM-TA"                 > "$D/T-V-routemap-OVS-FROM-TA.txt" 2>&1 || true
  vt T-A -c "show bgp ipv4 unicast neighbors $TC_LO advertised-routes" > "$D/T-A-advertised-to-T-C.txt" 2>&1 || true
  vt T-A -c "show bgp ipv4 unicast neighbors $TV_LO advertised-routes" > "$D/T-A-advertised-to-T-V.txt" 2>&1 || true
  vt T-C -c "show bgp ipv4 unicast neighbors 192.0.2.11 advertised-routes" > "$D/T-C-advertised-to-C-R.txt" 2>&1 || true
  vt T-V -c "show bgp ipv4 unicast neighbors 192.0.2.6 advertised-routes"  > "$D/T-V-advertised-to-V-R.txt" 2>&1 || true
  vt T-C -c "show bgp ipv4 unicast 198.51.100.0/24"      > "$D/T-C-victim-prefix.txt" 2>&1 || true
  vt T-C -c "show ip route 198.51.100.10"                > "$D/T-C-fib-198.51.100.10.txt" 2>&1 || true
  vt T-V -c "show ip route 198.51.100.10"                > "$D/T-V-fib-198.51.100.10.txt" 2>&1 || true
  vt V-R -c "show bgp ipv4 unicast"                      > "$D/V-R-bgp-table.txt" 2>&1 || true
  vt C-R -c "show bgp ipv4 unicast"                      > "$D/C-R-bgp-table.txt" 2>&1 || true
  ./attacks/measure.sh 198.51.100.10                     > "$D/measure.txt" 2>&1 || true
  docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}" | grep -E 'NAME|projet-bgp|rpki' > "$D/cpu-ram.txt" 2>&1 || true
  RCV=$(in_adj T-A $AR_IP received-routes); ACC=$(in_adj T-A $AR_IP routes)
  TCT=$(in_table T-C); TCR=$(in_adj T-C $TA_LO received-routes)
  echo "$1,$2,prefix=$PFX,rcv_TA=$RCV,acc_TA=$ACC,in_table_TC=$TCT,rcv_TC_from_TA=$TCR,H-A=$HA,H-V=$HV,$(date -Is)" >> "$OUT/run$RUN/summary.csv"
  pcap_stop
}

begin() { D="$OUT/run$RUN/$1"; mkdir -p "$D"; : > "$D/checks.txt"; HA=-; HV=-; PFX=$ATTACK; say "$1 - $2"; pcap_start; }

t0() { begin T0 "Baseline: ROV active, only the legitimate /24"
  reset_state; "$MA" enable >/dev/null; settle; probe
  record T0 "A: ROV-IN on T-A" "no attack"
  check "T-V classifies the victim /24 as valid" "$(state_of "$D/T-V-victim-prefix-detail.txt" "$D/T-V-victim-prefix.json")" valid
  check "no attack /25 in T-A table" "$(in_table T-A)" no
  check "client reaches the victim host" "$(ge8 "$HV")" yes; }

t1() { begin T1 "Unprotected: no ROV policy, A-R announces the /25"
  reset_state; "$A" policy-off >/dev/null; "$A" subprefix >/dev/null; settle; probe
  record T1 "none: policy-off" "A-R announces $ATTACK"
  check "T-A receives the /25 from A-R (prerequisite for T2)" "$(in_adj T-A $AR_IP received-routes)" yes
  check "T-A accepts the /25 (no protection)" "$(in_adj T-A $AR_IP routes)" yes
  check "T-A classifies the /25 as invalid even if accepted" "$(state_of "$D/T-A-prefix-detail.txt" "$D/T-A-prefix.json")" invalid
  check "traffic reaches the attacker H-A" "$(ge8 "$HA")" yes; }

t2() { begin T2 "Mode A: T-A rejects the Invalid /25 at ingress"
  reset_state; "$A" subprefix >/dev/null; "$MA" enable >/dev/null; settle; probe
  record T2 "A: ROV-IN on T-A" "A-R announces $ATTACK, ROV-IN only (no prefix/AS-path filter)"
  check "T-A RECEIVED the /25 from A-R" "$(in_adj T-A $AR_IP received-routes)" yes
  check "T-A did NOT accept it (rejected by ROV-IN)" "$(in_adj T-A $AR_IP routes)" no
  check "the /25 is not in T-A table" "$(in_table T-A)" no
  check "the /25 never reaches T-V" "$(in_table T-V)" no
  check "the /25 never reaches T-C" "$(in_table T-C)" no
  check "client stays on the victim" "$(ge8 "$HV")" yes; }

t3() { begin T3 "Mode B: T-A permits Invalid + OVS, T-C and T-V reject (separate experiment)"
  reset_state; "$A" subprefix >/dev/null; settle
  "$OVS" enable; settle; probe
  record T3 "B: OVS downstream (T-A permit + send-community extended rpki, OVS-FROM-TA on T-C and T-V)" "A-R announces $ATTACK"
  local hc hv; hc=$(deny_hits T-C); hv=$(deny_hits T-V)
  check "T-A accepts the Invalid /25 on purpose (T3 only)" "$(in_adj T-A $AR_IP routes)" yes
  check "T-C RECEIVED the /25 from T-A" "$(in_adj T-C $TA_LO received-routes)" yes
  check "T-C received the OVS Invalid (deny 5 invoked: ${hc:-0})" "$([ "${hc:-0}" -gt 0 ] && echo yes || echo no)" yes
  check "T-C did NOT keep the /25" "$(in_table T-C)" no
  check "T-V RECEIVED the /25 from T-A" "$(in_adj T-V $TA_LO received-routes)" yes
  check "T-V received the OVS Invalid (deny 5 invoked: ${hv:-0})" "$([ "${hv:-0}" -gt 0 ] && echo yes || echo no)" yes
  check "T-V did NOT keep the /25" "$(in_table T-V)" no
  check "the /25 is not announced to V-R" "$(in_table V-R)" no
  check "the /25 is not exported to the client C-R" "$(in_table C-R)" no
  check "client stays on the victim" "$(ge8 "$HV")" yes
  check "no traffic reaches the attacker" "$([ "$HA" = 0 ] && echo yes || echo no)" yes; }

t4() { begin T4 "Recovery: A-R withdraws the /25, protection stays on"
  reset_state; "$A" subprefix >/dev/null; "$MA" enable >/dev/null; settle
  "$A" clear >/dev/null; settle; probe
  record T4 "A: ROV-IN on T-A" "A-R withdrew $ATTACK"
  check "T-A no longer receives the /25" "$(in_adj T-A $AR_IP received-routes)" no
  check "ROV-IN still attached on T-A" "$(grep -q "neighbor $AR_IP route-map ROV-IN in" "$D/T-A-running-config.txt" && echo yes || echo no)" yes
  check "client back on the victim" "$(ge8 "$HV")" yes; }

# ---- classification cases ---------------------------------------------------------------------------------
vrp_wait() { # vrp_wait <regex> : wait (max 2 min) until T-A holds that VRP line
  local i t; for i in $(seq 1 60); do t=$(vt T-A -c "show rpki prefix-table" 2>/dev/null || true); grep -qE "$1" <<<"$t" && return 0; sleep 2; done; return 1; }
scen() { # scen <baseline|maxlen25> : change the ROA in Krill, then wait for the routers to hold the new VRP
  local re='198\.51\.100\.0[[:space:]]+24[[:space:]]+-[[:space:]]+24[[:space:]]+65010'
  [ "$1" = maxlen25 ] && re='198\.51\.100\.0[[:space:]]+24[[:space:]]+-[[:space:]]+25[[:space:]]+65010'
  [ "$1" = maxlen25 ] && SCEN_CHANGED=1
  if [ "$1" = baseline ]; then "$SCEN" restore; SCEN_CHANGED=0; else "$SCEN" apply "$1"; fi
  vrp_wait "$re" || { echo "  FAIL  T-A did not get the '$1' VRP in time" ; FAILS=$((FAILS+1)); }
}
ann_exact()   { "$A" exact >/dev/null; }                              # /24 originated by AS65030
ann_toolong() { "$A" forged-sub >/dev/null; }                         # /25 whose origin is AS65010 (path 65030 65010)
ann_nf()      { ann_notfound; }                                       # independent prefix
ann_maxlen()  { scen maxlen25; "$A" forged-sub >/dev/null; }          # /25 from AS65010 while the ROA allows /25

case_run() { # case_run <ID> <prefix> <expected state> <accepted by ROV-IN yes|no> <announce function> <description>
  local id=$1 pfx=$2 want=$3 acc=$4 ann=$5 desc=$6 got rcv_ok
  begin "$id" "$desc"; reset_state; PFX=$pfx; "$ann"; settle
  # 1. unprotected: the route is accepted, its RPKI state is visible in the table
  "$A" policy-off >/dev/null; settle
  mkdir -p "$D/unprotected"
  vt T-A -c "show bgp ipv4 unicast $pfx"      > "$D/unprotected/T-A-route-detail.txt" 2>&1 || true
  vt T-A -c "show bgp ipv4 unicast $pfx json" > "$D/unprotected/T-A-route.json" 2>&1 || true
  vt T-A -c "show rpki prefix-table"          > "$D/unprotected/T-A-vrp-table.txt" 2>&1 || true
  got=$(state_from_peer $AR_IP "$D/unprotected/T-A-route-detail.txt" "$D/unprotected/T-A-route.json")
  check "T-A receives $pfx from A-R" "$(in_adj T-A $AR_IP received-routes "$pfx")" yes
  check "RPKI state of $pfx learned from A-R is $want" "$got" "$want"
  # 2. ROV-IN on T-A: the decision
  "$MA" enable >/dev/null; settle
  record "$id" "A: ROV-IN on T-A" "$desc"
  rcv_ok=$(in_adj T-A $AR_IP routes "$pfx")
  check "T-A RECEIVED $pfx (adj-in)" "$(in_adj T-A $AR_IP received-routes "$pfx")" yes
  check "ROV-IN accepts $pfx from A-R: $acc" "$rcv_ok" "$acc"
  [ -f "$OUT/run$RUN/classification.csv" ] || echo "case,prefix,state_expected,state_observed,accepted_expected,accepted_observed" > "$OUT/run$RUN/classification.csv"
  echo "$id,$pfx,$want,${got:-unknown},$acc,$rcv_ok" >> "$OUT/run$RUN/classification.csv"; }

c1() { case_run C1 198.51.100.0/24 invalid no ann_exact   "Wrong origin: /24 originated by AS65030, ROA authorizes AS65010"; }
c2() { case_run C2 198.51.100.0/25 invalid no ann_toolong "Excessive length: /25 originated by AS65010, ROA maxLength 24"; }
c3() { case_run C3 $NOTFOUND_PFX   notfound yes ann_nf    "NotFound: independent prefix with no covering VRP (accepted, not called Valid)"; }
c4() { case_run C4 198.51.100.0/25 valid yes ann_maxlen   "Control: /25 originated by AS65010 with ROA maxLength 25 (overly broad ROA)"
       scen baseline; }

# ---- main ---------------------------------------------------------------------------------------------------
restore() { # always leave the lab on the repo policy, even if a test aborted half-way
  trap - EXIT
  say "Restoring the repo policy on all routers"
  "$OVS" disable >/dev/null 2>&1 || true; "$MA" disable >/dev/null 2>&1 || true
  "$A" policy-on >/dev/null 2>&1 || true; "$A" clear >/dev/null 2>&1 || true; drop_notfound
  [ "$SCEN_CHANGED" = 1 ] && { "$SCEN" restore >/dev/null 2>&1 || true; }
  return 0
}
trap restore EXIT

TESTS=("$@"); [ ${#TESTS[@]} -eq 0 ] && TESTS=(T0 T1 T2 T3 T4 C1 C2 C3 C4)
precheck
for RUN in $(seq 1 "$REPS"); do
  mkdir -p "$OUT/run$RUN"; : > "$OUT/run$RUN/summary.csv"
  for t in "${TESTS[@]}"; do
    case "$t" in T0) t0;; T1) t1;; T2) t2;; T3) t3;; T4) t4;; C1) c1;; C2) c2;; C3) c3;; C4) c4;; *) echo "unknown test $t" >&2; exit 2;; esac
  done
done
restore
echo; echo "Evidence: $OUT   (checks failed: $FAILS)"
[ "$FAILS" -eq 0 ]
