#!/bin/bash
# Start the GUI (Linux / WSL), then open http://localhost:8501
# Uses Streamlit if it is already installed, otherwise installs it in gui/.venv.
set -e
cd "$(dirname "$0")"

if python3 -c "import streamlit" 2>/dev/null; then
  exec python3 -m streamlit run app.py "$@"
fi

if [ ! -x .venv/bin/streamlit ]; then
  rm -rf .venv
  if ! python3 -m venv .venv 2>/dev/null; then
    rm -rf .venv
    echo "Streamlit is not installed. Install it with ONE of:" >&2
    echo "  sudo apt install python3-venv     (then run ./gui/run.sh again)" >&2
    echo "  pip install --user streamlit" >&2
    exit 1
  fi
  ./.venv/bin/pip install --quiet -r requirements.txt
fi
exec ./.venv/bin/streamlit run app.py "$@"
