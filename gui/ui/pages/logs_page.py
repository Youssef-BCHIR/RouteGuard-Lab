"""Logs & System: persistent application log, container logs, and project/system info."""
from __future__ import annotations

import streamlit as st

from backend import clab, config, docker_mgr, health, lab, logstore, maintenance
from backend.config import rel
from ui import common as C


def render():
    tabs = st.tabs(["Application log", "Container logs", "System & consistency"])
    with tabs[0]:
        _app_log()
    with tabs[1]:
        _container_logs()
    with tabs[2]:
        _system()


def _app_log():
    st.caption(f"Persistent log at `{rel(logstore.LOG_FILE)}` (survives restarts, rotated at ~10 MB).")
    c = st.columns(5)
    comp = c[0].multiselect("Component", logstore.known_values("component"))
    lvl = c[1].selectbox("Min level", logstore.LEVELS, index=0)
    router = c[2].selectbox("Router", ["(any)"] + logstore.known_values("router"))
    exp = c[3].selectbox("Experiment", ["(any)"] + logstore.known_values("experiment"))
    txt = c[4].text_input("Search text")
    rotated = st.checkbox("Include rotated files", value=False)

    entries = logstore.read(limit=3000, components=comp or None, min_level=lvl,
                            router=None if router == "(any)" else router,
                            experiment=None if exp == "(any)" else exp,
                            text=txt or None, include_rotated=rotated)
    st.caption(f"{len(entries)} entries (newest first)")
    st.dataframe([{"time": e["ts"], "level": e["level"], "component": e.get("component"),
                   "router": e.get("router"), "exp": e.get("experiment"), "message": e.get("message")}
                  for e in entries], use_container_width=True, hide_index=True, height=460)
    sel = st.selectbox("Inspect entry", ["—"] + [f"{e['ts']} {e.get('message','')[:60]}" for e in entries[:200]])
    if sel != "—":
        st.json(entries[[f"{e['ts']} {e.get('message','')[:60]}" for e in entries[:200]].index(sel)])


def _container_logs():
    tid = st.session_state.get("topo_id", config.default_topology()["id"])
    topo = lab.topology(tid)
    dep = lab.deployment(topo)
    if dep.state in ("absent", "docker-unavailable"):
        st.info("No containers to read logs from (lab not deployed / docker unavailable).")
        return
    names = [info.get("name") for info in dep.containers.values() if info.get("name")]
    rtr = config.profile()["rpki"]["container"]
    if docker_mgr.container(rtr):
        names.append(rtr)
    if not names:
        st.info("No containers found.")
        return
    c1, c2 = st.columns([3, 1])
    pick = c1.selectbox("Container", names)
    tail = c2.number_input("Tail lines", 50, 2000, 300, step=50)
    if st.button("Fetch logs"):
        r = docker_mgr.logs(pick, int(tail))
        st.code(r.output or "(no output)", language="text")


def _system():
    st.subheader("Dependencies")
    for c in health.preflight():
        st.markdown(C.chip(c.status, c.name) + f" &nbsp; {c.detail}"
                    + (f"  \n&nbsp;&nbsp;*fix:* {c.fix}" if c.fix and c.status != 'ok' else ""),
                    unsafe_allow_html=True)

    st.subheader("Profile ↔ project consistency")
    st.caption("lab_profile.yaml is cross-checked against the real topology and FRR configs.")
    for c in health.profile_consistency(st.session_state.get("topo_id")):
        st.markdown(C.chip(c.status, c.name) + f" &nbsp; {c.detail}", unsafe_allow_html=True)

    st.subheader("Environment")
    cl = clab.containerlab_status()
    d = docker_mgr.docker_status()
    st.json({"project_root": str(config.PROJECT_ROOT), "is_wsl": config.is_wsl(),
             "on_windows_mount": config.on_windows_mount(),
             "docker": {k: d[k] for k in ("daemon", "server_version", "client_version")},
             "containerlab": {k: cl[k] for k in ("installed", "version", "path")},
             "docker_images_present": docker_mgr.images()})

    _crlf_tool()

    st.subheader("Known limitations")
    st.markdown(
        "- The **filters-only** experiments need the `Projet-BGP-main/` secured variant, which is not in this "
        "folder; those stages are marked unavailable rather than faked.\n"
        "- The `configs/` here implement the full **CUST-IN** policy (filters **and** ROV). `policy-off/on` "
        "therefore toggles *filters+ROV*, not ROV alone.\n"
        "- Several FRR config files use **CRLF** line endings (see the CRLF check above); the GUI does not modify "
        "them — convert to LF before deploying if FRR misbehaves.\n"
        "- `measure.sh` requires **jq** on the host.\n"
        "- Route-leak and IPv6 attacks are listed as 'still to do' in the project and are not offered.")


def _crlf_tool():
    files = maintenance.preview()
    if not files:
        return
    st.subheader("⚠️ CRLF line endings detected")
    st.markdown("The project's README calls CRLF the #1 pitfall: FRR fails to start its daemons when config "
                "files have Windows line endings (symptom: `bgpd is not running`, no BGP sessions). "
                "These files currently have CRLF:")
    st.dataframe(files, use_container_width=True, hide_index=True)
    st.caption("This is an **opt-in** fix. It changes only line endings (CRLF→LF) and backs up every file first "
               "under `gui/data/backups/`. Original configs are never modified silently.")
    if st.button("Convert these files to LF (with backup)"):
        st.session_state["confirm_crlf"] = True
    if st.session_state.get("confirm_crlf"):
        st.warning(f"Convert {len(files)} file(s) to LF? A timestamped backup is written first. "
                   "Redeploy the lab afterwards for it to take effect.")
        c1, c2 = st.columns(2)
        if c1.button("Confirm conversion", type="primary"):
            st.session_state.pop("confirm_crlf")
            res = maintenance.normalize_crlf()
            C.clear_caches()
            st.success(f"Converted {len(res['converted'])} file(s). Backup: `{res['backup_dir']}`. "
                       "Redeploy the lab to apply.")
            if res["skipped"]:
                st.caption(f"Skipped: {res['skipped']}")
        if c2.button("Cancel", key="crlf_cancel"):
            st.session_state.pop("confirm_crlf")
            st.rerun()
