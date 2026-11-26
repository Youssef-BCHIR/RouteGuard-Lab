#!/bin/bash
# Launch the Projet-BGP control GUI. Run from anywhere; it finds the project itself.
#   ./gui/run.sh            (creates gui/.venv on first run, then starts Streamlit)
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

if ! command -v docker >/dev/null 2>&1; then
  echo "WARNING: docker not found in PATH. The GUI will start but cannot control the lab." >&2
fi
if ! command -v containerlab >/dev/null 2>&1; then
  echo "WARNING: containerlab not found in PATH. Deploy/destroy will be disabled." >&2
fi

if [ ! -d .venv ]; then
  echo "Creating virtualenv in gui/.venv ..."
  python3 -m venv .venv
  ./.venv/bin/pip install --quiet --upgrade pip
  ./.venv/bin/pip install --quiet -r requirements.txt
fi

exec ./.venv/bin/streamlit run app.py "$@"
