#!/usr/bin/env bash
# Krill (testbed TA/CA) -> Routinator (validator) -> RTR service for the INSAT lab.
# Run from anywhere; requires the Containerlab lab to be deployed (network "clab" must exist).
# Adds two containers (rpki-krill, rpki-routinator). Never touches topology, FRR configs or the
# StayRTR fallback (rpki-rtr @ 172.20.20.13:8282).
set -Eeuo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() { cat <<USAGE
Usage: ./rpki/service/rpki-service.sh <command>
  up        pki + start Krill (testbed) + publish baseline ROAs + fetch TAL + start Routinator + wait for VRPs
  down      stop and remove both containers (named volumes, i.e. Krill CA/keys and Routinator cache, are KEPT)
  status    containers, versions, endpoints, listeners
  logs [krill|routinator]
  refresh   ask Routinator for an immediate validation run
  tal       (re)fetch the testbed TAL from Krill into state/tals/
  pki       (re)generate nothing if present; create lab CA + Krill TLS certificate in state/pki/
  wipe      DESTROY the Krill and Routinator volumes (new trust anchor!). Requires: wipe --yes
USAGE
}

preflight() {
  need docker; need openssl; need curl; need python3
  docker network inspect "$RPKI_NET" >/dev/null 2>&1 || die "docker network '$RPKI_NET' not found: deploy the lab first (containerlab deploy -t topology/lab.clab.yml)"
  local own
  for pair in "$KRILL_IP:$KRILL_NAME" "$ROUTINATOR_IP:$ROUTINATOR_NAME"; do
    own=$(docker network inspect "$RPKI_NET" -f '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{"\n"}}{{end}}' \
          | awk -v ip="${pair%%:*}" '{split($2,a,"/"); if (a[1]==ip) print $1}')
    [ -z "$own" ] || [ "$own" = "${pair##*:}" ] || die "${pair%%:*} is already used by container '$own' on network $RPKI_NET (override in rpki/service/env)"
  done
}

cmd_pki() {
  secret; local d="$STATE/pki"; mkdir -p "$d"
  if [ -f "$d/ca.crt" ] && [ -f "$d/krill.crt" ]; then say "lab PKI already present ($d)"; return; fi
  say "creating lab CA and Krill TLS certificate for $KRILL_HOST ($KRILL_IP)"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$d/ca.key" 2>/dev/null
  openssl req -x509 -new -key "$d/ca.key" -sha256 -days 825 -subj "/CN=INSAT RPKI Lab CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$d/ca.crt"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$d/krill.key" 2>/dev/null
  openssl req -new -key "$d/krill.key" -subj "/CN=$KRILL_HOST" -out "$d/krill.csr"
  printf 'subjectAltName=DNS:%s,DNS:localhost,IP:%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$KRILL_HOST" "$KRILL_IP" > "$d/ext.cnf"
  openssl x509 -req -in "$d/krill.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial -out "$d/krill.crt" -days 825 -sha256 -extfile "$d/ext.cnf" 2>/dev/null
  # The key must be readable by the unprivileged user inside the container. It is a throw-away lab key
  # kept under state/ (git-ignored, mode 700 directory) and never published.
  chmod 644 "$d/krill.key" "$d/krill.crt" "$d/ca.crt"; chmod 600 "$d/ca.key"
}

render() { # templates -> state/
  secret
  sed -e "s|@ADMIN_TOKEN@|$KRILL_ADMIN_TOKEN|g" -e "s|@KRILL_HOST@|$KRILL_HOST|g" "$SERVICE_DIR/krill.conf.tmpl" > "$STATE/krill.conf"
  chmod 644 "$STATE/krill.conf"   # readable in-container; contains the lab admin token, lives only in git-ignored state/
  local dub=""; [ "$ALLOW_DUBIOUS_HOSTS" = true ] && dub='allow-dubious-hosts = true   # lab requirement documented in README step 6'
  sed -e "s|@ROUTINATOR_IP@|$ROUTINATOR_IP|g" -e "s|@RTR_PORT@|$RTR_PORT|g" -e "s|@REFRESH@|$ROUTINATOR_REFRESH|g" \
      -e "s|@ALLOW_DUBIOUS_LINE@|$dub|" "$SERVICE_DIR/routinator.conf.tmpl" > "$STATE/routinator.conf"
  chmod 644 "$STATE/routinator.conf"
}

krill_curl() { curl -fsS --cacert "$STATE/pki/ca.crt" --resolve "${KRILL_HOST}:${KRILL_PORT}:${KRILL_IP}" "https://${KRILL_HOST}:${KRILL_PORT}$1"; }

start_krill() {
  container_running "$KRILL_NAME" && { say "$KRILL_NAME already running"; return; }
  docker rm -f "$KRILL_NAME" >/dev/null 2>&1 || true
  say "pulling $KRILL_IMAGE"; docker pull "$KRILL_IMAGE" >/dev/null
  say "starting Krill at $KRILL_IP (alias $KRILL_HOST), data volume $KRILL_VOL"
  docker run -d --name "$KRILL_NAME" --network "$RPKI_NET" --ip "$KRILL_IP" --network-alias "$KRILL_HOST" \
    -v "$KRILL_VOL":/var/krill/data \
    -v "$STATE/krill.conf":/etc/krill-lab/krill.conf:ro \
    -v "$STATE/pki/ca.crt":/etc/krill-lab/ca.pem:ro \
    -v "$STATE/pki/krill.crt":/var/krill/data/ssl/cert.pem:ro \
    -v "$STATE/pki/krill.key":/var/krill/data/ssl/key.pem:ro \
    --entrypoint krill "$KRILL_IMAGE" -c /etc/krill-lab/krill.conf >/dev/null
  say "waiting for Krill API over verified TLS"
  for _ in $(seq 1 60); do krill_curl /stats/info >/dev/null 2>&1 && return 0; sleep 2; done
  docker logs --tail 40 "$KRILL_NAME" >&2 || true
  die "Krill did not answer on https://$KRILL_HOST:$KRILL_PORT/stats/info (see logs above; a rejected config key is named in the log -> fix krill.conf.tmpl)"
}

wait_testbed_ca() {
  say "waiting for testbed CA '$KRILL_CA' (Krill creates TA + testbed CA + embedded repository in testbed mode)"
  for _ in $(seq 1 30); do krillc list 2>/dev/null | grep -qw "$KRILL_CA" && return 0; sleep 2; done
  docker logs --tail 40 "$KRILL_NAME" >&2 || true
  die "CA '$KRILL_CA' not found. Check 'krillc list' and the Krill testbed docs for the pinned version; initialise the TA/repository per those docs, then re-run 'up'."
}

fetch_tal() {
  mkdir -p "$STATE/tals"
  krill_curl /ta/ta.tal > "$STATE/tals/krill-testbed.tal.tmp" || die "cannot fetch https://$KRILL_HOST:$KRILL_PORT/ta/ta.tal"
  grep -q '^https\?://' "$STATE/tals/krill-testbed.tal.tmp" || die "downloaded TAL has no URI line: $(head -c 200 "$STATE/tals/krill-testbed.tal.tmp")"
  mv "$STATE/tals/krill-testbed.tal.tmp" "$STATE/tals/krill-testbed.tal"; chmod 644 "$STATE/tals/krill-testbed.tal"
  say "TAL stored: $STATE/tals/krill-testbed.tal  sha256=$(sha256sum "$STATE/tals/krill-testbed.tal" | cut -d' ' -f1)"
}

start_routinator() {
  [ -s "$STATE/tals/krill-testbed.tal" ] || die "no TAL in $STATE/tals (run: $0 tal)"
  [ "$(ls "$STATE/tals" | grep -c '\.tal$')" = 1 ] || die "tal-dir must contain ONLY the Krill testbed TAL (no public RIR TALs in the lab)"
  docker rm -f "$ROUTINATOR_NAME" >/dev/null 2>&1 || true
  say "pulling $ROUTINATOR_IMAGE"; docker pull "$ROUTINATOR_IMAGE" >/dev/null
  say "starting Routinator at $ROUTINATOR_IP, RTR tcp/$RTR_PORT (no host port published), cache volume $ROUTINATOR_VOL"
  docker run -d --name "$ROUTINATOR_NAME" --network "$RPKI_NET" --ip "$ROUTINATOR_IP" \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    -v "$ROUTINATOR_VOL":/home/routinator/.rpki-cache \
    -v "$STATE/routinator.conf":/etc/routinator/routinator.conf:ro \
    -v "$STATE/tals":/etc/routinator/tals:ro \
    -v "$STATE/pki/ca.crt":/etc/routinator/lab-ca.pem:ro \
    "$ROUTINATOR_IMAGE" -c /etc/routinator/routinator.conf server >/dev/null
}

record_versions() {
  { echo "# resolved $(date -Is) - copy the two *_IMAGE lines to rpki/service/versions.lock to pin"
    for p in "KRILL:$KRILL_IMAGE:$KRILL_NAME" "ROUTINATOR:$ROUTINATOR_IMAGE:$ROUTINATOR_NAME"; do
      IFS=: read -r k img c <<<"$p"
      echo "${k}_IMAGE=$(docker image inspect -f '{{index .RepoDigests 0}}' "$img" 2>/dev/null || echo "$img")"
    done
    echo "# krill:       $(docker exec "$KRILL_NAME" krill --version 2>&1 | head -1)"
    echo "# routinator:  $(docker exec "$ROUTINATOR_NAME" routinator --version 2>&1 | head -1)"; } > "$STATE/versions.resolved"
  cat "$STATE/versions.resolved"
}

wait_vrps() {
  say "waiting for Routinator to validate and serve VRPs (up to 180 s)"
  for _ in $(seq 1 90); do
    if container_running "$ROUTINATOR_NAME" && rtr_http /json 2>/dev/null | python3 "$SERVICE_DIR/tools/check_vrps.py" --scenario baseline --actual - >/dev/null 2>&1; then
      say "Routinator serves the baseline VRP set"; return 0; fi
    sleep 2
  done
  docker logs --tail 60 "$ROUTINATOR_NAME" >&2 || true
  die "Routinator did not produce the baseline VRPs. Read the log above: TLS/'dubious host' (README step 6), TAL mismatch, or unpublished ROA."
}

cmd_up() {
  preflight; cmd_pki; render
  start_krill; wait_testbed_ca
  "$SERVICE_DIR/scenario.sh" apply baseline --no-wait
  fetch_tal; render; start_routinator
  wait_vrps; record_versions
  echo; say "RTR endpoint: ${ROUTINATOR_IP}:${RTR_PORT}/tcp on docker network '$RPKI_NET'. Next: ./rpki/service/verify-chain.sh --full"
}

cmd_status() {
  for c in "$KRILL_NAME" "$ROUTINATOR_NAME" rpki-rtr; do
    printf '%-18s ' "$c"; docker inspect -f '{{.State.Status}}  {{.Config.Image}}  {{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$c" 2>/dev/null || echo "absent"
  done
  echo "RTR (new):      ${ROUTINATOR_IP}:${RTR_PORT}   | fallback StayRTR: ${STAYRTR_IP}:${STAYRTR_PORT} (managed by attacks/attack.sh)"
  echo "volumes:        $KRILL_VOL, $ROUTINATOR_VOL"; [ -f "$STATE/versions.resolved" ] && cat "$STATE/versions.resolved" || true
  container_running "$ROUTINATOR_NAME" && docker exec "$ROUTINATOR_NAME" netstat -lnt 2>/dev/null | grep -E ":${RTR_PORT}\b" || true
}

case "${1:-}" in
  up) cmd_up ;;
  down) docker rm -f "$ROUTINATOR_NAME" "$KRILL_NAME" >/dev/null 2>&1 || true; say "containers removed; volumes kept" ;;
  status) cmd_status ;;
  logs) docker logs --tail 100 "$( [ "${2:-routinator}" = krill ] && echo "$KRILL_NAME" || echo "$ROUTINATOR_NAME")" ;;
  refresh) docker kill -s USR1 "$ROUTINATOR_NAME" >/dev/null && say "validation run requested" ;;
  tal) preflight; fetch_tal ;;
  pki) cmd_pki ;;
  wipe) [ "${2:-}" = --yes ] || die "this destroys the trust anchor and all published ROAs; re-run with: wipe --yes"
        docker rm -f "$ROUTINATOR_NAME" "$KRILL_NAME" >/dev/null 2>&1 || true
        docker volume rm "$KRILL_VOL" "$ROUTINATOR_VOL" >/dev/null 2>&1 || true; rm -rf "$STATE/tals" "$STATE/VERIFIED"
        say "wiped. A new 'up' creates a NEW trust anchor and a NEW TAL." ;;
  *) usage; exit 2 ;;
esac
