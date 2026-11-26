"""Projet-BGP control GUI — Streamlit front end.

Run from the project root (the folder that contains this gui/ directory):

    cd ~/Projet-BGP
    python3 -m venv gui/.venv && . gui/.venv/bin/activate
    pip install -r gui/requirements.txt
    streamlit run gui/app.py

Every control here drives the EXISTING project (topology/lab.clab.yml, configs/,
attacks/*.sh, rpki/). Nothing is simulated; every status comes from a real check.
"""
from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))  # make `backend`/`ui` importable

from backend import config, logstore  # noqa: E402
from ui import common as C  # noqa: E402
from ui.pages import (attack_page, bgp_page, dashboard_page, experiments_page, logs_page, results_page,  # noqa: E402
                      rpki_page, topology_page)

st.set_page_config(page_title="Projet-BGP Control", page_icon="🛰️", layout="wide",
                   initial_sidebar_state="expanded")

PAGES = {
    "Dashboard": ("🏠", dashboard_page.render),
    "Network Topology": ("🕸️", topology_page.render),
    "BGP Monitoring": ("📡", bgp_page.render),
    "Attack Scenarios": ("🎯", attack_page.render),
    "RPKI / ROV": ("🔐", rpki_page.render),
    "Experiments": ("🧪", experiments_page.render),
    "Results & Reports": ("📊", results_page.render),
    "Logs & System": ("📜", logs_page.render),
}


def main():
    if "booted" not in st.session_state:
        logstore.log("INFO", "app", f"GUI started; project root = {config.PROJECT_ROOT}")
        st.session_state.booted = True

    with st.sidebar:
        st.markdown("### 🛰️ Projet-BGP")
        st.caption("BGP hijacking · RPKI / ROV lab control")
        choice = st.radio("Navigation", list(PAGES), format_func=lambda p: f"{PAGES[p][0]}  {p}",
                          label_visibility="collapsed")
        st.divider()
        _sidebar_status()
        st.divider()
        st.caption(f"Project: `{config.PROJECT_ROOT.name}`")
        if config.on_windows_mount():
            st.caption("⚠️ on a Windows mount — see Logs & System")

    st.title(f"{PAGES[choice][0]} {choice}")
    C.busy_banner()
    try:
        PAGES[choice][1]()
    except Exception as e:  # noqa: BLE001 - never crash the whole GUI
        st.error(f"Page error: {type(e).__name__}: {e}")
        logstore.log("ERROR", "app", f"page '{choice}' crashed: {e}")
        with st.expander("Traceback"):
            import traceback
            st.code(traceback.format_exc())


def _sidebar_status():
    from backend import docker_mgr
    d = docker_mgr.docker_status()
    st.markdown("**Environment**")
    st.markdown(C.chip("ok" if d["daemon"] else "fail", "Docker") + " "
                + C.chip("ok" if config.is_wsl() or sys.platform != "win32" else "fail", "Linux/WSL"),
                unsafe_allow_html=True)
    try:
        tid = st.session_state.get("topo_id", config.default_topology()["id"])
        dep = C.cached_deployment(tid)
        st.markdown("**Lab**  " + C.chip(dep["state"]), unsafe_allow_html=True)
    except Exception:
        pass


if __name__ == "__main__":
    main()
