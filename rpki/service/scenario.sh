#!/usr/bin/env bash
# Switch the ROA state IN KRILL (signed objects), then wait for Routinator to publish the matching VRPs.
#   scenario.sh list | current | apply <baseline|maxlen25|noroa|wrongasn> [--no-wait] | restore
# Scenario data: rpki/service/scenarios/*.json (same VRPs as rpki/roas.json and results/roa-variants/).
set -Eeuo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
T="$SERVICE_DIR/tools"

current_json() { krillc --format json roas list --ca "$KRILL_CA"; }

apply() {
  local n=$1 nowait=${2:-}; local f="$SERVICE_DIR/scenarios/$n.json"
  [ -f "$f" ] || die "unknown scenario '$n' (try: $0 list)"
  local cur delta; cur=$(current_json) || die "krillc roas list failed (is $KRILL_NAME up and is '$KRILL_CA' initialised?)"
  delta=$(printf '%s' "$cur" | python3 "$T/scenario_delta.py" --target "$f")
  if [ -z "$delta" ]; then say "Krill already holds scenario '$n'"; else
    say "Krill ROA delta for '$n':"; echo "$delta" | sed 's/^/    /'
    printf '%s\n' "$delta" | docker exec -i "$KRILL_NAME" sh -c 'cat > /tmp/roa.delta'
    krillc roas update --ca "$KRILL_CA" --delta /tmp/roa.delta
  fi
  [ "$nowait" = --no-wait ] && return 0
  local t0=$SECONDS; say "waiting for Routinator to reflect '$n' (refresh=${ROUTINATOR_REFRESH}s)"
  docker kill -s USR1 "$ROUTINATOR_NAME" >/dev/null 2>&1 || true
  for _ in $(seq 1 90); do
    if rtr_http /json 2>/dev/null | python3 "$T/check_vrps.py" --scenario "$n" --actual - >/dev/null 2>&1; then
      mkdir -p "$STATE"; printf '%s\t%s\t%ss\n' "$(date -Is)" "$n" "$((SECONDS-t0))" >> "$STATE/scenario-log.tsv"
      say "Routinator VRPs match '$n' after $((SECONDS-t0)) s"; return 0; fi
    sleep 2
  done
  rtr_http /json || true; die "Routinator VRPs did not converge to '$n' within 180 s"
}

case "${1:-}" in
  list) ls "$SERVICE_DIR/scenarios" | sed 's/\.json$//' ;;
  current) current_json ;;
  apply) apply "${2:?scenario name}" "${3:-}" ;;
  restore) apply baseline ;;
  *) sed -n '2,4p' "$0"; exit 2 ;;
esac
