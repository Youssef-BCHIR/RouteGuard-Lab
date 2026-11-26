"""RPKI / ROV: StayRTR cache control, ROA datasets, VRPs and live validation states."""
from __future__ import annotations

import streamlit as st

from backend import lab, rpki
from ui import common as C


def render():
    tid = C.topo_selector()
    topo = lab.topology(tid)
    running = C.require_running(topo, warn=False)
    busy = C.busy_banner()

    st.info("This project validates with **StayRTR** serving static ROA datasets over RTR to FRR. "
            "No Krill or Routinator is used here; the backend is modular so one could be added later.")

    rtr = rpki.rtr_container_status()
    c = st.columns(4)
    c[0].markdown("**RTR cache**  \n" + C.chip("ok" if rtr["running"] else "na", rtr["status"]),
                  unsafe_allow_html=True)
    c[1].markdown(f"**Endpoint**  \n`{rtr['endpoint']}`")
    c[2].markdown(f"**Image**  \n`{rtr.get('image') or rpki.profile()['rpki']['image']}`")
    if rtr.get("cache_arg"):
        c[3].markdown(f"**Serving**  \n`{rtr['cache_arg']}`")

    _dataset_controls(topo, running, busy, rtr)
    _task_panel()

    st.divider()
    _datasets_view()

    if running:
        st.divider()
        _live_view(topo)


def _dataset_controls(topo, running, busy, rtr):
    st.subheader("RTR cache control")
    ds = rpki.datasets()
    labels = {d["id"]: f"{d['name']}  ({len(d['vrps'])} ROAs)" + ("  ★ default" if d["is_default"] else "")
              for d in ds}
    sel = st.selectbox("ROA dataset to serve", [d["id"] for d in ds],
                       format_func=lambda i: labels[i],
                       index=next((i for i, d in enumerate(ds) if d["is_default"]), 0))
    seld = next(d for d in ds if d["id"] == sel)
    if seld.get("note"):
        st.caption("⚠️ " + seld["note"])

    c1, c2, c3 = st.columns(3)
    disabled = busy or not running
    if c1.button("▶️ Start / reload RTR", type="primary", use_container_width=True, disabled=disabled,
                 help="Runs attacks/attack.sh rtr-start <dataset> and forces the routers to reconnect."):
        C.start_task("rtr", f"Start RTR with {seld['name']}",
                     lambda log: rpki.rtr_start(seld["id"]))
        st.session_state["show_rtr"] = True
        st.rerun()
    if c2.button("⏹️ Stop RTR", use_container_width=True, disabled=busy or not rtr["running"]):
        C.start_task("rtr", "Stop RTR cache", lambda log: rpki.rtr_stop())
        st.session_state["show_rtr"] = True
        st.rerun()
    if c3.button("🔄 Soft refresh routers", use_container_width=True, disabled=disabled,
                 help="clear bgp ipv4 unicast * soft in on the transit routers"):
        C.start_task("rtr", "Soft refresh", lambda log: rpki.rtr_reset(topo))
        st.session_state["show_rtr"] = True
        st.rerun()
    if not running:
        st.caption("Deploy the lab first to start the RTR cache.")


def _task_panel():
    if not st.session_state.get("show_rtr"):
        return
    task = C.render_task("rtr")
    if task and task.done:
        C.clear_caches()
        if task.error:
            st.error(task.error)
        else:
            r = task.result or {}
            st.success("Done.") if r.get("ok") else st.warning("Completed with issues — see Logs.")
            if r.get("output"):
                st.code(r["output"], language="text")
        if st.button("Dismiss", key="dismiss_rtr"):
            st.session_state.pop("show_rtr", None)
            st.rerun()


def _datasets_view():
    st.subheader("ROA datasets in the project")
    for d in rpki.datasets():
        with st.expander(f"{d['id']}" + ("  ★ default" if d["is_default"] else ""),
                         expanded=d["is_default"]):
            if d["error"]:
                st.error(d["error"])
                continue
            if d.get("note"):
                st.caption("⚠️ " + d["note"])
            st.dataframe([{"prefix": v.prefix, "maxLength": v.max_length, "asn": v.asn} for v in d["vrps"]],
                         use_container_width=True, hide_index=True)


def _live_view(topo):
    st.subheader("Live RPKI state (per transit router)")
    ov = rpki.status_overview(topo)
    cols = st.columns(len(ov["routers"]) or 1)
    for col, (r, info) in zip(cols, ov["routers"].items()):
        col.markdown(f"**{r}**  \n" + C.bool_chip(info["connected"], "connected", "not connected") +
                     f" · {info['vrp_count']} VRPs", unsafe_allow_html=True)

    st.markdown("**Router-side validation of routes received from the attacker**")
    up = rpki.profile()["attacker"]["upstream"]
    st.caption(f"Cross-check on {up}: the ROV state the router computes vs whether the route was accepted.")
    try:
        rows = rpki.rov_validation_table(topo, up)
    except Exception as e:  # noqa: BLE001
        st.error(f"Could not read routes: {e}")
        return
    if rows:
        st.dataframe(rows, use_container_width=True, hide_index=True,
                     column_config={"accepted": st.column_config.CheckboxColumn("accepted")})
        st.caption("Valid / Invalid / NotFound computed from the active ROA dataset (RFC 6811). "
                   "An Invalid route that is still accepted would indicate policy is off.")
    else:
        st.caption("No routes received from the attacker (A-R is clear, or soft-reconfiguration is off).")
