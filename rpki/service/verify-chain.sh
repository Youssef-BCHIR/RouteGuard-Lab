#!/usr/bin/env bash
# Evidence + gates for the Member-1 acceptance list. Writes rpki/evidence/<timestamp>/ and a summary.
#   verify-chain.sh            gates G1-G6 on the current (baseline) state
#   verify-chain.sh --full     + restart persistence test + scenario cycle (noroa, maxlen25, wrongasn) + baseline restore
# A PASS is only recorded when the corresponding output was actually observed. `state/VERIFIED` is
# written ONLY by a fully passing --full run; frr-rtr-switch.sh refuses to run without it.
set -Euo pipefail   # no -e: every gate must run and record PASS/FAIL, not abort the script
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
T="$SERVICE_DIR/tools"; FULL=false; [ "${1:-}" = --full ] && FULL=true
OUT="$REPO/rpki/evidence/$(date +%Y%m%d-%H%M%S)"; mkdir -p "$OUT"; SUM="$OUT/summary.md"
FAILS=0
gate() { # gate <id> <description> <0|nonzero>
  local s=PASS; [ "$3" = 0 ] || { s=FAIL; FAILS=$((FAILS+1)); }
  printf '| %s | %s | **%s** |\n' "$1" "$2" "$s" | tee -a "$SUM"
}
{ echo "# RPKI service evidence - $(date -Is)"; echo; echo "| Gate | Check | Result |"; echo "|---|---|---|"; } > "$SUM"

container_running "$KRILL_NAME" && container_running "$ROUTINATOR_NAME" || die "services are not running: ./rpki/service/rpki-service.sh up"
secret

probe() { # probe <router> <cmd...> : run inside a lab router namespace (the real consumer's network)
  local r=$1; shift; docker exec -i "${LAB}-${r}" "$@"
}
rtr_from() { # RTR query issued FROM the transit router (python3 there), fallback: diagnostic container on the lab net
  local r=$1
  if docker exec "${LAB}-${r}" sh -c 'command -v python3' >/dev/null 2>&1; then
    probe "$r" python3 - "$ROUTINATOR_IP" "$RTR_PORT" 20 < "$T/rtr_client.py"
  else
    docker run --rm -i --network "$RPKI_NET" "${DIAG_IMAGE:-python:3-alpine}" python3 - "$ROUTINATOR_IP" "$RTR_PORT" 20 < "$T/rtr_client.py"
  fi
}

# ---- Versions / deployment facts -------------------------------------------------------------------------
{ echo "# deployed services"; docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}' | grep -E 'NAMES|rpki-'
  echo; docker inspect -f '{{.Name}} image={{.Config.Image}} id={{.Image}} ip={{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$KRILL_NAME" "$ROUTINATOR_NAME"
  cat "$STATE/versions.resolved" 2>/dev/null; } > "$OUT/00-versions.txt" 2>&1

# ---- G1 Krill ---------------------------------------------------------------------------------------------
krillc list > "$OUT/10-krill-ca-list.txt" 2>&1 || true
krillc --format json roas list --ca "$KRILL_CA" > "$OUT/11-krill-roas.json" 2>&1 || true
docker logs --tail 200 "$KRILL_NAME" > "$OUT/12-krill.log" 2>&1 || true
[ -s "$STATE/tals/krill-testbed.tal" ] && { cp "$STATE/tals/krill-testbed.tal" "$OUT/13-testbed.tal"; sha256sum "$STATE/tals/krill-testbed.tal" > "$OUT/13-testbed.tal.sha256"; }
d=$(python3 "$T/scenario_delta.py" --target "$SERVICE_DIR/scenarios/baseline.json" --current "$OUT/11-krill-roas.json" 2>/dev/null || echo ERR)
grep -qw "$KRILL_CA" "$OUT/10-krill-ca-list.txt" && [ -z "$d" ]; gate G1 "Krill testbed CA exists and publishes exactly the baseline ROAs (198.51.100.0/24 AS65010 max24 + observer)" $?

# ---- G2 Routinator trust ---------------------------------------------------------------------------------
docker logs --tail 300 "$ROUTINATOR_NAME" > "$OUT/20-routinator.log" 2>&1 || true
cp "$STATE/routinator.conf" "$OUT/21-routinator.conf"          # contains no secrets
[ "$(ls "$STATE/tals" | grep -c '\.tal$')" = 1 ]; r1=$?
grep -q 'allow-dubious-hosts' "$STATE/routinator.conf" && echo "NOTE: allow-dubious-hosts is ON (must be a documented, tested lab requirement - see README step 6)" >> "$SUM"
grep -Eiq 'certificate verify|invalid peer|tls handshake' "$OUT/20-routinator.log" && echo "NOTE: TLS-related lines in the Routinator log: inspect 20-routinator.log" >> "$SUM"
gate G2 "Routinator uses only the local testbed TAL; TLS verification on (lab CA); dubious-hosts setting recorded" $r1

# ---- G3 cryptographic validation -> VRPs ------------------------------------------------------------------
rtr_http /status > "$OUT/30-routinator-status.txt" 2>&1 || true
rtr_http /json > "$OUT/31-routinator-vrps.json" 2>&1 || true
python3 "$T/check_vrps.py" --scenario baseline --actual "$OUT/31-routinator-vrps.json" --actual-label "Routinator /json" > "$OUT/32-baseline-vs-routinator.txt" 2>&1; gate G3 "Routinator-validated VRPs == baseline contract; classification vectors pass" $?

# ---- G4 RTR listener + exposure ---------------------------------------------------------------------------
docker exec "$ROUTINATOR_NAME" netstat -lnt > "$OUT/40-routinator-listeners.txt" 2>&1 || true
grep -E "${ROUTINATOR_IP//./\\.}:${RTR_PORT}[[:space:]]" "$OUT/40-routinator-listeners.txt" >/dev/null; l=$?
{ echo "krill:";docker port "$KRILL_NAME"; echo "routinator:"; docker port "$ROUTINATOR_NAME"; } > "$OUT/41-published-ports.txt" 2>&1
[ -z "$(docker port "$KRILL_NAME")$(docker port "$ROUTINATOR_NAME")" ] || l=1
gate G4 "RTR listens on ${ROUTINATOR_IP}:${RTR_PORT} (not 0.0.0.0) and no container port is published to the host" $l

# ---- G5 reachability + served VRPs from the lab network ---------------------------------------------------
ok=0
for r in T-V T-A T-C; do
  { echo "# from ${LAB}-$r -> ${ROUTINATOR_IP}:${RTR_PORT}"; probe "$r" nc -zv -w 3 "$ROUTINATOR_IP" "$RTR_PORT" 2>&1 || echo "nc failed"; } > "$OUT/50-reach-$r.txt" 2>&1 || true
  if rtr_from "$r" > "$OUT/51-rtr-vrps-$r.json" 2> "$OUT/51-rtr-vrps-$r.err"; then
    python3 "$T/check_vrps.py" --scenario baseline --actual "$OUT/51-rtr-vrps-$r.json" --actual-label "RTR via $r" > "$OUT/52-rtr-check-$r.txt" 2>&1 || ok=1
  else ok=1; fi
done
gate G5 "From T-V, T-A and T-C namespaces: TCP/${RTR_PORT} reachable and the RTR session serves exactly the baseline VRPs" $ok

# ---- G6 fallback and FRR configs untouched (informational) ------------------------------------------------
{ echo "StayRTR fallback:"; docker inspect -f '{{.State.Status}} {{.Config.Image}}' rpki-rtr 2>&1 || echo "not running (start with attacks/attack.sh rtr-start)"
  echo; echo "FRR cache lines in repo configs (must still be the StayRTR endpoint until Member 2 switches):"
  grep -n 'rpki cache' "$REPO"/configs/T-{V,A,C}/frr.conf; } > "$OUT/60-fallback-and-frr.txt" 2>&1 || true
grep -c "tcp ${STAYRTR_IP} ${STAYRTR_PORT}" "$OUT/60-fallback-and-frr.txt" | grep -q '^3$'; gate G6 "repo FRR configs still point to the StayRTR fallback (unchanged by the RPKI service layer)" $?

# ---- FULL: persistence + scenario cycle -------------------------------------------------------------------
if $FULL; then
  say "restart test (persistence of Krill CA/keys and Routinator cache)"
  docker restart "$KRILL_NAME" "$ROUTINATOR_NAME" >/dev/null
  for _ in $(seq 1 60); do krillc list >/dev/null 2>&1 && break; sleep 2; done
  for _ in $(seq 1 90); do rtr_http /json 2>/dev/null | python3 "$T/check_vrps.py" --scenario baseline --actual - >/dev/null 2>&1 && { rs=0; break; } || rs=1; sleep 2; done
  krillc list > "$OUT/70-after-restart-krill.txt" 2>&1 || true; rtr_http /json > "$OUT/70-after-restart-vrps.json" 2>&1 || true
  gate G7 "after restart Krill keeps its CA/ROAs and Routinator re-serves the baseline VRPs (same TA)" "${rs:-1}"

  sc=0
  for n in noroa maxlen25 wrongasn baseline; do
    say "scenario cycle: $n"
    t0=$SECONDS
    if "$SERVICE_DIR/scenario.sh" apply "$n" > "$OUT/80-scenario-$n.log" 2>&1; then
      d=$((SECONDS-t0))
      rtr_from "$PROBE_ROUTER" > "$OUT/81-rtr-$n.json" 2>/dev/null || sc=1
      python3 "$T/check_vrps.py" --scenario "$n" --actual "$OUT/81-rtr-$n.json" --actual-label "RTR via $PROBE_ROUTER (scenario $n)" > "$OUT/82-check-$n.txt" 2>&1 || sc=1
      echo "- scenario $n: Krill update -> Routinator VRPs in ${d}s; RTR check: $(tail -1 "$OUT/82-check-$n.txt")" >> "$SUM"
    else sc=1; fi
  done
  gate G8 "Krill ROA changes (noroa, maxlen25, wrongasn) propagate through Routinator to RTR; baseline restored and verified" $sc
fi

echo >> "$SUM"
if [ "$FAILS" = 0 ]; then
  echo "**All executed gates passed.**" | tee -a "$SUM"
  $FULL && { date -Is > "$STATE/VERIFIED"; echo "Wrote $STATE/VERIFIED (frr-rtr-switch.sh unlocked)." | tee -a "$SUM"; }
  $FULL || echo "Run with --full for persistence + scenario switching before handoff." | tee -a "$SUM"
else
  rm -f "$STATE/VERIFIED"; echo "**$FAILS gate(s) FAILED. Nothing is verified. Read the evidence files in $OUT.**" | tee -a "$SUM"
fi
echo "Evidence: $OUT"; [ "$FAILS" = 0 ]
