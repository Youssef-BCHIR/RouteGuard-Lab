#!/bin/bash
# Measures hijack impact for one target IP (default: the victim service).
# For every router: which prefix/AS path does it use to reach the target?
# -> counts routers and ASes "touched" (attacker AS present in the best path).
# Uses longest-prefix match, so a /25 hijack is detected when probing an IP inside it.
# Probe 198.51.100.10 for /25 attacks, 198.51.100.200 for /24-only attacks.
# Usage: ./measure.sh [target_ip] [attacker_asn]
T=${1:-198.51.100.10}
ATT=${2:-65030}
L=clab-projet-bgp
declare -A AS_OF=([V-R]=65010 [T-V]=65020 [T-A]=65020 [T-C]=65020 [A-R]=65030 [C-R]=65040)
hit=0; total=0; declare -A as_hit; declare -A as_seen

printf "%-5s %-7s %-18s %-22s %s\n" ROUTER AS PREFIX "AS_PATH" "ORIGIN"
for r in V-R T-V T-A T-C C-R; do      # A-R excluded: it is the attacker
  j=$(docker exec $L-$r vtysh -c "show bgp ipv4 unicast $T json" 2>/dev/null)
  pfx=$(echo "$j" | jq -r '.prefix // "-"')
  path=$(echo "$j" | jq -r '[.paths[]? | select(.bestpath.overall==true)][0].aspath.string // ""')
  [ "$path" = "Local" ] && path=""
  origin=$(echo "$path" | awk '{print $NF}'); [ -z "$origin" ] && origin=${AS_OF[$r]}
  [ "$pfx" = "-" ] && origin="none"
  total=$((total+1)); as_seen[${AS_OF[$r]}]=1
  # hijacked = attacker AS appears anywhere in the best path
  # (origin hijack: "... 65030" ; forged-origin hijack: "65030 65010")
  flag=""; if [[ " $path " == *" $ATT "* ]]; then hit=$((hit+1)); as_hit[${AS_OF[$r]}]=1; flag="  <== HIJACKED"; fi
  printf "%-5s %-7s %-18s %-22s %s%s\n" "$r" "${AS_OF[$r]}" "$pfx" "${path:-<local>}" "$origin" "$flag"
done
echo "-----"
echo "routers hijacked : $hit / $total ($((100*hit/total))%)"
echo "ASes touched     : ${#as_hit[@]} / ${#as_seen[@]}  (${!as_hit[*]})"
