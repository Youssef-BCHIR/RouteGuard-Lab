#!/usr/bin/env bash
# report scenarios T0..T4 with saved evidence per scenario.
# Run from the repository root, in WSL/Linux, with:
#   - the lab deployed and ./attacks/setup-hosts.sh done
#   - the RPKI service up and baseline VRPs served (./rpki/service/verify-chain.sh --full passed)
#   - T-V / T-A / T-C pointing at Routinator (configs/*/frr.conf, or ./rpki/service/frr-rtr-switch.sh routinator)
#
#   ./attacks/rov-tests.sh              T0 T1 T2 T3 T4, then restores the repo policy (attack.sh policy-on)
#   ./attacks/rov-tests.sh T2 T3        only those tests (each one sets up its own start state)
#   REPS=3 ./attacks/rov-tests.sh       repeat the whole series 3 times (for mean / dispersion)
#
# Evidence: results/rov-tests/<timestamp>/run<N>/<ID>/  + summary.csv. All changes are live (not saved).
# Exit code != 0 if a check FAILED; the evidence is still written. A FAIL means "look at the files",
# not "the design is wrong": e.g. a route absent from a table is only a proof if the check before it passed.
set -Eeuo pipefail
cd "$(dirname "$0")/.."

LAB=${LAB:-clab-projet-bgp}
A=./attacks/attack.sh; MA=./attacks/rov-modeA.sh; OVS=./attacks/rov-ovs.sh
OUT=${OUT:-results/rov-tests/$(date +%Y%m%d-%H%M%S)}
REPS=${REPS:-1}
AR_IP=192.0.2.9; TA_LO=10.0.0.2
ATTACK=198.51.100.0/25
FAILS=0

vt() { local n=$1; shift; docker exec "${LAB}-$n" vtysh "$@"; }
settle() { sleep "${SETTLE:-10}"; }
say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

check() { # check <description> <yes|no actual> <expected>
  if [ "$2" = "$3" ]; then printf '  PASS  %s\n' "$1"; else printf '  FAIL  %s (got %s, expected %s)\n' "$1" "$2" "$3"; FAILS=$((FAILS+1)); fi
  echo "$([ "$2" = "$3" ] && echo PASS || echo FAIL) $1 got=$2 expected=$3" >> "$D/checks.txt"
}
# NB: capture first, grep after: `cmd | grep -q` + pipefail gives false "no" when grep exits before cmd finishes writing.
in_adj() { # in_adj <node> <neighbor> <received-routes|routes> -> yes/no : /25 present in that neighbor view
  local o; o=$(vt "$1" -c "show bgp ipv4 unicast neighbors $2 $3" 2>/dev/null || true)
  grep -q "198\.51\.100\.0/25" <<<"$o" && echo yes || echo no; }
in_table() { # in_table <node> -> yes/no : /25 installed in the node's BGP table
  local o; o=$(vt "$1" -c "show bgp ipv4 unicast $ATTACK json" 2>/dev/null || true)
  grep -q '"prefix"' <<<"$o" && echo yes || echo no; }
state_of() { # state_of <text-file> <json-file> -> valid|invalid|notfound|"" (RPKI state of the best path, text or JSON output)
  local s; s=$(grep -ioE 'validation-state: *[a-z]+' "$1" 2>/dev/null | head -1 | sed 's/.*: *//' || true)
  [ -z "$s" ] && s=$(grep -ioE '"rpkiValidationState" *: *"[a-z]+"' "$2" 2>/dev/null | head -1 | sed 's/.*: *"//; s/"//' || true)
  echo "${s,,}"; }

precheck() { # ENF-06: never run a protected test without RTR + VRPs on all three routers
  say "Preconditions (RTR connected, VRPs present on T-V / T-A / T-C)"
  for n in T-V T-A T-C; do
    docker inspect "${LAB}-$n" >/dev/null 2>&1 || { echo "Missing ${LAB}-$n: deploy the lab first." >&2; exit 1; }
    local t; t=$(vt "$n" -c "show rpki prefix-table" 2>&1 || true)
    grep -qE '198\.51\.100\.0.*65010' <<<"$t" \
      || { echo "$n has no VRP 198.51.100.0/24 AS65010. Check 'show rpki cache-connection' on $n; restore the baseline: ./rpki/service/scenario.sh restore" >&2; exit 1; }
    echo "  $n: baseline VRP present"
  done
}

reset_state() { # known start state: no OVS experiment, repo policy (CUST-IN) everywhere, no attack
  "$OVS" disable >/dev/null 2>&1 || true
  "$MA" disable  >/dev/null 2>&1 || true
  "$A" policy-on >/dev/null
  "$A" clear     >/dev/null
  settle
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

record() { # record <ID> <rov-mode> <description>   -> evidence files + one summary line
  { echo "scenario: $1"; echo "mode: $2"; echo "description: $3"; echo "date: $(date -Is)"
    echo "active VRP scenario: $(./rpki/service/scenario.sh current 2>&1 | tail -1)"; } > "$D/metadata.txt"
  SCENARIO="$1" ROV_MODE="$2" ./attacks/verify-rov.sh "$D/vtysh" >/dev/null
  vt T-A -c "show bgp ipv4 unicast $ATTACK"            > "$D/T-A-attack-prefix-detail.txt" 2>&1 || true
  vt T-A -c "show bgp ipv4 unicast $ATTACK json"       > "$D/T-A-attack-prefix.json" 2>&1 || true
  vt T-V -c "show bgp ipv4 unicast 198.51.100.0/24 json" > "$D/T-V-victim-prefix.json" 2>&1 || true
  vt T-A -c "show bgp ipv4 unicast 198.51.100.0/24"    > "$D/T-A-victim-prefix-detail.txt" 2>&1 || true
  vt T-V -c "show bgp ipv4 unicast 198.51.100.0/24"    > "$D/T-V-victim-prefix-detail.txt" 2>&1 || true
  vt T-A -c "show route-map ROV-IN"                    > "$D/T-A-routemap-ROV-IN.txt" 2>&1 || true
  vt T-A -c "show running-config"                      > "$D/T-A-running-config.txt" 2>&1 || true
  vt T-C -c "show route-map OVS-FROM-TA"               > "$D/T-C-routemap-OVS-FROM-TA.txt" 2>&1 || true
  vt T-C -c "show bgp ipv4 unicast 198.51.100.0/24"    > "$D/T-C-victim-prefix.txt" 2>&1 || true
  vt T-C -c "show ip route 198.51.100.10"              > "$D/T-C-fib-198.51.100.10.txt" 2>&1 || true
  vt C-R -c "show bgp ipv4 unicast"                    > "$D/C-R-bgp-table.txt" 2>&1 || true
  ./attacks/measure.sh 198.51.100.10                   > "$D/measure.txt" 2>&1 || true
  docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}" | grep -E 'NAME|projet-bgp|rpki' > "$D/cpu-ram.txt" 2>&1 || true
  RCV=$(in_adj T-A $AR_IP received-routes); ACC=$(in_adj T-A $AR_IP routes)
  TCT=$(in_table T-C); TCR=$(in_adj T-C $TA_LO received-routes)
  echo "$1,$2,rcv_TA=$RCV,acc_TA=$ACC,in_table_TC=$TCT,rcv_TC_from_TA=$TCR,H-A=$HA,H-V=$HV,$(date -Is)" >> "$OUT/run$RUN/summary.csv"
}

begin() { D="$OUT/run$RUN/$1"; mkdir -p "$D"; : > "$D/checks.txt"; say "$1 - $2"; }

t0() { begin T0 "Baseline: ROV active, only the legitimate /24"
  reset_state; "$MA" enable >/dev/null; settle; probe
  record T0 "A: ROV-IN on T-A" "no attack"
  check "T-V classifies the victim /24 as valid" "$(state_of "$D/T-V-victim-prefix-detail.txt" "$D/T-V-victim-prefix.json")" valid
  check "no attack /25 in T-A table" "$(in_table T-A)" no
  check "client reaches the victim host" "$([ "$HV" -ge 8 ] && echo yes || echo no)" yes; }

t1() { begin T1 "Unprotected: no ROV policy, A-R announces the /25"
  reset_state; "$A" policy-off >/dev/null; "$A" subprefix >/dev/null; settle; probe
  record T1 "none: policy-off" "A-R announces $ATTACK"
  check "T-A receives the /25 from A-R (prerequisite for T2)" "$(in_adj T-A $AR_IP received-routes)" yes
  check "T-A accepts the /25 (no protection)" "$(in_adj T-A $AR_IP routes)" yes
  check "T-A classifies the /25 as invalid even if accepted" "$(state_of "$D/T-A-attack-prefix-detail.txt" "$D/T-A-attack-prefix.json")" invalid
  check "traffic reaches the attacker H-A" "$([ "$HA" -ge 8 ] && echo yes || echo no)" yes; }

t2() { begin T2 "Mode A: T-A rejects the Invalid /25 at ingress"
  reset_state; "$A" subprefix >/dev/null; "$MA" enable >/dev/null; settle; probe
  record T2 "A: ROV-IN on T-A" "A-R announces $ATTACK, ROV-IN only (no prefix/AS-path filter)"
  check "T-A RECEIVED the /25 from A-R" "$(in_adj T-A $AR_IP received-routes)" yes
  check "T-A did NOT accept it (rejected by ROV-IN)" "$(in_adj T-A $AR_IP routes)" no
  check "the /25 is not in T-A table" "$(in_table T-A)" no
  check "the /25 never reaches T-C" "$(in_table T-C)" no
  check "client stays on the victim" "$([ "$HV" -ge 8 ] && echo yes || echo no)" yes; }

t3() { begin T3 "Mode B: T-A permits Invalid + OVS, T-C rejects (separate experiment)"
  reset_state; "$A" subprefix >/dev/null; settle
  "$OVS" enable; settle; probe
  record T3 "B: OVS downstream (T-A permit + send-community extended rpki, T-C OVS-FROM-TA)" "A-R announces $ATTACK"
  check "T-A accepts the Invalid /25 on purpose (T3 only)" "$(in_adj T-A $AR_IP routes)" yes
  check "T-C RECEIVED the /25 from T-A" "$(in_adj T-C $TA_LO received-routes)" yes
  check "T-C did NOT keep it (OVS-FROM-TA rejected it)" "$(in_table T-C)" no
  check "client stays on the victim" "$([ "$HV" -ge 8 ] && echo yes || echo no)" yes
  echo "  NOTE  T3 is conclusive only if T-C really received the OVS: see $D/T-C-routemap-OVS-FROM-TA.txt (deny 5 'Invoked' > 0) and capture BGP T-A-T-C." ; }

t4() { begin T4 "Recovery: A-R withdraws the /25, protection stays on"
  reset_state; "$A" subprefix >/dev/null; "$MA" enable >/dev/null; settle
  "$A" clear >/dev/null; settle; probe
  record T4 "A: ROV-IN on T-A" "A-R withdrew $ATTACK"
  check "T-A no longer receives the /25" "$(in_adj T-A $AR_IP received-routes)" no
  check "ROV-IN still attached on T-A" "$(grep -q "neighbor $AR_IP route-map ROV-IN in" "$D/T-A-running-config.txt" && echo yes || echo no)" yes
  check "client back on the victim" "$([ "$HV" -ge 8 ] && echo yes || echo no)" yes; }

restore() { # always leave the lab on the repo policy, even if a test aborted half-way
  trap - EXIT
  say "Restoring the repo policy on all routers"
  "$OVS" disable >/dev/null 2>&1 || true; "$MA" disable >/dev/null 2>&1 || true
  "$A" policy-on >/dev/null 2>&1 || true; "$A" clear >/dev/null 2>&1 || true
}
trap restore EXIT

TESTS=("$@"); [ ${#TESTS[@]} -eq 0 ] && TESTS=(T0 T1 T2 T3 T4)
precheck
for RUN in $(seq 1 "$REPS"); do
  mkdir -p "$OUT/run$RUN"; : > "$OUT/run$RUN/summary.csv"
  for t in "${TESTS[@]}"; do
    case "$t" in T0) t0;; T1) t1;; T2) t2;; T3) t3;; T4) t4;; *) echo "unknown test $t" >&2; exit 2;; esac
  done
done
restore
echo; echo "Evidence: $OUT   (checks failed: $FAILS)"
[ "$FAILS" -eq 0 ]
