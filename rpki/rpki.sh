#!/usr/bin/env bash
# RPKI service of the lab (started by "../lab.sh secure", can also be used alone).
#
#   Krill       the RPKI authority: a test trust anchor + CA that SIGNS the ROAs of roas.json
#   Routinator  the validator: downloads Krill's signed objects, checks them, and gives the
#               resulting VRPs to the routers over RTR at 172.20.20.15:323
#
#   ./rpki/rpki.sh up       start both and publish roas.json (safe to run again)
#   ./rpki/rpki.sh status   containers + VRPs served by Routinator
#   ./rpki/rpki.sh down     remove the containers (Krill's CA and keys stay in a Docker volume)
set -Eeuo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="$DIR/state"   # generated, git-ignored: lab TLS certificates, admin token, TAL, configs

NET=clab                                  # Docker network created by containerlab
KRILL=rpki-krill
KRILL_IP=172.20.20.14
KRILL_HOST=krill.lab.test
KRILL_PORT=3000
KRILL_VOL=rpki-krill-data
ROUTINATOR=rpki-routinator
ROUTINATOR_IP=172.20.20.15
RTR_PORT=323
ROUTINATOR_VOL=rpki-routinator-cache
CA=testbed                                # Krill testbed CA that holds the ROAs
KRILL_IMAGE=nlnetlabs/krill@sha256:758a34fa6117f192797078c60bd22192950d4c694dca9a02cbdbadeb4ee47f04            # 0.16.2
ROUTINATOR_IMAGE=nlnetlabs/routinator@sha256:425f5a6fce8e57960b89d28b7a8387b0677f789823922687686042f7ae369961  # 0.16.2

say()     { printf '\033[1m==> %s\033[0m\n' "$*"; }
die()     { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }
token()   { cat "$STATE/token"; }
krillc()  {
  docker exec -i -e KRILL_CLI_SERVER="https://$KRILL_HOST:$KRILL_PORT/" -e KRILL_CLI_TOKEN="$(token)" \
    -e KRILL_HTTPS_ROOT_CERTS=/etc/krill-lab/ca.pem "$KRILL" krillc "$@"
}
krill_get() { curl -fsS --cacert "$STATE/pki/ca.crt" --resolve "$KRILL_HOST:$KRILL_PORT:$KRILL_IP" "https://$KRILL_HOST:$KRILL_PORT$1"; }
vrps()    { docker exec "$ROUTINATOR" wget -qO- http://127.0.0.1:9556/json; }   # Routinator API, inside its container only

prepare() { # lab CA + Krill TLS certificate, admin token, config files
  for c in docker openssl curl python3; do command -v $c >/dev/null || die "missing command: $c"; done
  docker network inspect "$NET" >/dev/null 2>&1 || die "network '$NET' not found: deploy the lab first (./lab.sh deploy)"
  mkdir -p "$STATE/pki" "$STATE/tals"
  [ -s "$STATE/token" ] || openssl rand -hex 16 > "$STATE/token"
  local d="$STATE/pki"
  if [ ! -f "$d/krill.crt" ]; then
    say "creating the lab CA and Krill's TLS certificate"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$d/ca.key" 2>/dev/null
    openssl req -x509 -new -key "$d/ca.key" -sha256 -days 825 -subj "/CN=RPKI Lab CA" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$d/ca.crt"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$d/krill.key" 2>/dev/null
    openssl req -new -key "$d/krill.key" -subj "/CN=$KRILL_HOST" -out "$d/krill.csr"
    printf 'subjectAltName=DNS:%s,DNS:localhost,IP:%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' \
      "$KRILL_HOST" "$KRILL_IP" > "$d/ext.cnf"
    openssl x509 -req -in "$d/krill.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial -out "$d/krill.crt" \
      -days 825 -sha256 -extfile "$d/ext.cnf" 2>/dev/null
    chmod 644 "$d/krill.key" "$d/krill.crt" "$d/ca.crt"   # throw-away lab key, readable by the container user
  fi

  cat > "$STATE/krill.conf" <<EOF
ip = "0.0.0.0"
port = $KRILL_PORT
data_dir = "/var/krill/data/"
log_type = "stderr"
log_level = "info"
admin_token = "$(token)"
service_uri = "https://$KRILL_HOST:$KRILL_PORT/"
https_mode = "existing"

# local test trust anchor + testbed CA + repository, all inside this Krill
[testbed]
rrdp_base_uri = "https://$KRILL_HOST:$KRILL_PORT/rrdp/"
rsync_jail = "rsync://$KRILL_HOST/repo/"
ta_uri = "https://$KRILL_HOST:$KRILL_PORT/ta/ta.cer"
ta_aia = "rsync://$KRILL_HOST/ta/ta.cer"
EOF

  cat > "$STATE/routinator.conf" <<EOF
repository-dir = "/home/routinator/.rpki-cache/repository"
no-rir-tals = true                        # trust ONLY the lab TAL, not the real Internet RPKI
extra-tals-dir = "/etc/routinator/tals"
rtr-listen = ["$ROUTINATOR_IP:$RTR_PORT"]
http-listen = ["127.0.0.1:9556"]
disable-rsync = true                      # Krill publishes over RRDP (HTTPS)
rrdp-root-certs = ["/etc/routinator/lab-ca.pem"]
allow-dubious-hosts = true                # needed: krill.lab.test is a private name
refresh = 20                              # re-validate every 20 s (lab only)
retry = 30
log-level = "info"
EOF
  chmod 644 "$STATE/krill.conf" "$STATE/routinator.conf"
}

start_krill() {
  running "$KRILL" && { say "Krill already running"; return; }
  docker rm -f "$KRILL" >/dev/null 2>&1 || true
  say "starting Krill at $KRILL_IP ($KRILL_HOST)"
  docker run -d --name "$KRILL" --network "$NET" --ip "$KRILL_IP" --network-alias "$KRILL_HOST" \
    -v "$KRILL_VOL":/var/krill/data \
    -v "$STATE/krill.conf":/etc/krill-lab/krill.conf:ro \
    -v "$STATE/pki/ca.crt":/etc/krill-lab/ca.pem:ro \
    -v "$STATE/pki/krill.crt":/var/krill/data/ssl/cert.pem:ro \
    -v "$STATE/pki/krill.key":/var/krill/data/ssl/key.pem:ro \
    --entrypoint krill "$KRILL_IMAGE" -c /etc/krill-lab/krill.conf >/dev/null
  for _ in $(seq 1 60); do krill_get /stats/info >/dev/null 2>&1 && break; sleep 2; done
  krill_get /stats/info >/dev/null 2>&1 || { docker logs --tail 30 "$KRILL" >&2; die "Krill does not answer"; }
  say "waiting for Krill's testbed CA"
  for _ in $(seq 1 30); do krillc list 2>/dev/null | grep -w "$CA" >/dev/null && return; sleep 2; done
  die "Krill CA '$CA' not found (docker logs $KRILL)"
}

publish_roas() {
  local delta
  delta=$(krillc --format json roas list --ca "$CA" | python3 "$DIR/roas.py" delta "$DIR/roas.json") \
    || die "cannot read the ROAs from Krill"
  [ -z "$delta" ] && { say "Krill already signs the ROAs of roas.json"; return; }
  say "Krill signs these ROA changes:"; echo "$delta" | sed 's/^/      /'
  printf '%s\n' "$delta" | docker exec -i "$KRILL" sh -c 'cat > /tmp/roa.delta'
  krillc roas update --ca "$CA" --delta /tmp/roa.delta
}

start_routinator() {
  krill_get /ta/ta.tal > "$STATE/tals/krill-testbed.tal" || die "cannot download the TAL from Krill"
  chmod 644 "$STATE/tals/krill-testbed.tal"
  running "$ROUTINATOR" && { say "Routinator already running"; docker kill -s USR1 "$ROUTINATOR" >/dev/null || true; return; }
  docker rm -f "$ROUTINATOR" >/dev/null 2>&1 || true
  say "starting Routinator, RTR at $ROUTINATOR_IP:$RTR_PORT"
  docker run -d --name "$ROUTINATOR" --network "$NET" --ip "$ROUTINATOR_IP" \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    -v "$ROUTINATOR_VOL":/home/routinator/.rpki-cache \
    -v "$STATE/routinator.conf":/etc/routinator/routinator.conf:ro \
    -v "$STATE/tals":/etc/routinator/tals:ro \
    -v "$STATE/pki/ca.crt":/etc/routinator/lab-ca.pem:ro \
    "$ROUTINATOR_IMAGE" -c /etc/routinator/routinator.conf server >/dev/null
}

wait_vrps() {
  say "waiting for Routinator to validate the ROAs (up to 3 min)"
  for _ in $(seq 1 90); do
    vrps 2>/dev/null | python3 "$DIR/roas.py" check "$DIR/roas.json" >/dev/null 2>&1 && { status; return; }
    sleep 2
  done
  docker logs --tail 30 "$ROUTINATOR" >&2 || true
  die "Routinator does not serve the ROAs of roas.json"
}

status() {
  for c in "$KRILL" "$ROUTINATOR"; do
    printf '  %-16s %s\n' "$c" "$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null || echo absent)"
  done
  running "$ROUTINATOR" && { echo "  VRPs served on $ROUTINATOR_IP:$RTR_PORT:"; vrps | python3 "$DIR/roas.py" show; } || true
}

case "${1:-}" in
  up)     prepare; start_krill; publish_roas; start_routinator; wait_vrps ;;
  status) status ;;
  down)   docker rm -f "$ROUTINATOR" "$KRILL" >/dev/null 2>&1 || true; say "RPKI containers removed" ;;
  *)      sed -n '2,10p' "$0"; exit 1 ;;
esac
