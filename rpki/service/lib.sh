#!/usr/bin/env bash
# Shared settings for the Krill -> Routinator -> RTR service layer.
# Sourced by the other scripts. Nothing here touches topology, FRR configs or StayRTR.
SERVICE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SERVICE_DIR/../.." && pwd)"
STATE="$SERVICE_DIR/state"

[ -f "$SERVICE_DIR/env" ] && . "$SERVICE_DIR/env"
[ -f "$SERVICE_DIR/versions.lock" ] && . "$SERVICE_DIR/versions.lock"

LAB=${LAB:-clab-projet-bgp}
RPKI_NET=${RPKI_NET:-clab}
KRILL_NAME=rpki-krill
ROUTINATOR_NAME=rpki-routinator
KRILL_IP=${KRILL_IP:-172.20.20.14}
ROUTINATOR_IP=${ROUTINATOR_IP:-172.20.20.15}
KRILL_HOST=${KRILL_HOST:-krill.lab.test}
KRILL_PORT=3000
RTR_PORT=${RTR_PORT:-323}
ROUTINATOR_REFRESH=${ROUTINATOR_REFRESH:-20}
ALLOW_DUBIOUS_HOSTS=${ALLOW_DUBIOUS_HOSTS:-false}
PROBE_ROUTER=${PROBE_ROUTER:-T-V}
KRILL_CA=testbed                     # CA handle that holds the ROAs (testbed CA, child of the local TA)
KRILL_VOL=rpki-krill-data            # persistent Krill data (CA, keys, repository)
ROUTINATOR_VOL=rpki-routinator-cache # persistent Routinator RPKI cache
STAYRTR_IP=172.20.20.13              # existing fallback (attack.sh rtr-start) - never modified here
STAYRTR_PORT=8282
# Images: pinned by versions.lock when present; otherwise `latest` for the FIRST run only,
# and the resolved digests are recorded in state/versions.resolved.
KRILL_IMAGE=${KRILL_IMAGE:-nlnetlabs/krill:latest}
ROUTINATOR_IMAGE=${ROUTINATOR_IMAGE:-nlnetlabs/routinator:latest}

say()  { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33mWARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"; }

secret() { # admin token, generated once, kept in state/ (never committed)
  mkdir -p "$STATE"; chmod 700 "$STATE"
  [ -f "$STATE/secrets.env" ] || { echo "KRILL_ADMIN_TOKEN=$(openssl rand -hex 16)" > "$STATE/secrets.env"; chmod 600 "$STATE/secrets.env"; }
  . "$STATE/secrets.env"
}

krillc() { # run krillc inside the Krill container, talking to the local API over verified TLS
  secret
  docker exec -i \
    -e KRILL_CLI_SERVER="https://${KRILL_HOST}:${KRILL_PORT}/" \
    -e KRILL_CLI_TOKEN="$KRILL_ADMIN_TOKEN" \
    -e KRILL_HTTPS_ROOT_CERTS=/etc/krill-lab/ca.pem \
    "$KRILL_NAME" krillc "$@"
}

rtr_http() { # Routinator HTTP is bound to 127.0.0.1 INSIDE its container only; read it via exec
  docker exec "$ROUTINATOR_NAME" wget -qO- "http://127.0.0.1:9556$1"
}

container_running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }
