"""Dashboard: the main lab controls (RUN / STOP / REDEPLOY / CHECK HEALTH) + live status."""
from __future__ import annotations

import streamlit as st

from backend import health, lab, lifecycle
from ui import common as C


def render():
    tid = C.topo_selector()
    topo = lab.topology(tid)
    busy = C.busy_banner()

    pre = health.preflight()
    blocking = [c for c in pre if c.status == "fail"]
    if blocking:
        st.error("Some prerequisites are missing — the lab cannot run until these are fixed:")
        for c in blocking:
            st.markdown(f"- {C.chip(c.status, c.name)} {c.detail}  \n  *fix:* {c.fix}", unsafe_allow_html=True)

    c1, c2, c3, c4 = st.columns(4)
    disabled = busy or bool(blocking)
    with c1:
        if st.button("▶️ RUN LAB", type="primary", use_container_width=True, disabled=disabled):
            _start("deploy", f"Deploy {topo.name}",
                   lambda log: lifecycle.run_lab(topo, progress=log))
    with c2:
        if st.button("⏹️ STOP LAB", use_container_width=True, disabled=busy):
            st.session_state["confirm_stop"] = True
    with c3:
        if st.button("🔄 REDEPLOY", use_container_width=True, disabled=disabled):
            st.session_state["confirm_redeploy"] = True
    with c4:
        if st.button("🩺 CHECK HEALTH", use_container_width=True, disabled=busy):
            C.clear_caches()
            st.rerun()

    _confirm_stop(topo)
    _confirm_redeploy(topo)
    _render_active_task()

    st.divider()
    _status_panel(topo, tid)


def _start(key, name, fn):
    C.start_task(key, name, fn)
    st.session_state["active_task"] = key
    st.rerun()


def _render_active_task():
    key = st.session_state.get("active_task")
    if not key:
        return
    task = C.get_task(key)
    if not task:
        return
    st.subheader(f"⚙️ {task.name}")
    task = C.render_task(key)
    if task and task.done:
        C.clear_caches()
        if task.error:
            st.error(task.error)
        else:
            res = task.result or {}
            if res.get("ok"):
                st.success("Completed successfully — all verified checks passed.")
            else:
                st.warning("Completed with warnings/failures — see the steps below and the Logs page.")
            _render_steps(res)
        if st.button("Dismiss"):
            st.session_state.pop("active_task", None)
            st.rerun()


def _render_steps(res: dict):
    steps = res.get("steps", [])
    for s in steps:
        st.markdown(C.bool_chip(s["ok"], "ok", "failed") + f" **{s['name']}** — {s.get('detail','')}",
                    unsafe_allow_html=True)


def _confirm_stop(topo):
    if not st.session_state.get("confirm_stop"):
        return
    st.warning(f"Stop and destroy lab **{topo.name}**? Running containers will be removed "
               "(configs and results are preserved).")
    c1, c2 = st.columns(2)
    if c1.button("Confirm STOP", type="primary"):
        st.session_state.pop("confirm_stop")
        _start("stop", f"Destroy {topo.name}", lambda log: lifecycle.stop_lab(topo, progress=log))
    if c2.button("Cancel"):
        st.session_state.pop("confirm_stop")
        st.rerun()


def _confirm_redeploy(topo):
    if not st.session_state.get("confirm_redeploy"):
        return
    st.warning(f"Redeploy lab **{topo.name}**? This destroys the current lab and deploys it again.")
    c1, c2 = st.columns(2)
    if c1.button("Confirm REDEPLOY", type="primary"):
        st.session_state.pop("confirm_redeploy")
        _start("redeploy", f"Redeploy {topo.name}", lambda log: lifecycle.redeploy_lab(topo, progress=log))
    if c2.button("Cancel "):
        st.session_state.pop("confirm_redeploy")
        st.rerun()


def _status_panel(topo, tid):
    st.subheader("Lab status")
    try:
        h = C.cached_health(tid)
    except Exception as e:  # noqa: BLE001
        st.error(f"Could not read lab health: {e}")
        return
    dep = h["deployment"]
    cols = st.columns(5)
    cols[0].markdown("**Deployment**  \n" + C.chip(dep["state"]), unsafe_allow_html=True)
    if h.get("summary") != "running":
        if dep["state"] == "docker-unavailable":
            st.error(f"Docker unavailable: {dep.get('detail')}")
        else:
            st.info(f"Lab is **{dep['state']}**. Press RUN LAB to deploy "
                    f"`{h['topo_file']}`.")
        if h.get("deployed_from") and h["deployed_from"] != h["topo_file"]:
            st.caption(f"Note: running containers were deployed from `{h['deployed_from']}`.")
        return

    bgp = h.get("bgp", {})
    cols[1].markdown(f"**BGP sessions**  \n"
                     + C.chip("ok" if bgp.get("established") == bgp.get("total") else "warn",
                              f"{bgp.get('established')}/{bgp.get('total')} up"), unsafe_allow_html=True)
    atk = h.get("attack", {})
    cols[2].markdown("**Attacker (A-R)**  \n"
                     + C.chip("warn" if atk.get("state") not in ("clear", "unknown") else "ok",
                              atk.get("state", "?")), unsafe_allow_html=True)
    pol = h.get("policy", {})
    cols[3].markdown("**Inbound policy**  \n"
                     + C.chip({"on": "ok", "off": "warn", "mixed": "warn"}.get(pol.get("mode"), "na"),
                              pol.get("mode", "?")), unsafe_allow_html=True)
    rtr = h.get("rpki", {})
    cols[4].markdown("**RPKI RTR**  \n"
                     + C.chip("ok" if rtr.get("running") else "na",
                              rtr.get("status", "stopped")), unsafe_allow_html=True)

    if h.get("deployed_from") and h["deployed_from"] != h["topo_file"]:
        st.caption(f"⚠️ Running lab was deployed from `{h['deployed_from']}`, "
                   f"but the selected topology is `{h['topo_file']}`.")

    with st.expander("Containers", expanded=False):
        rows = []
        for name, info in dep["containers"].items():
            node = topo.nodes.get(name)
            rows.append({"node": name, "role": node.role if node else "?",
                         "container": info.get("name"), "state": info.get("state"),
                         "status": info.get("status"), "image": info.get("image")})
        st.dataframe(rows, use_container_width=True, hide_index=True)

    stats = h.get("stats", {})
    if stats:
        with st.expander("CPU / RAM (routers)"):
            st.dataframe([{"container": k, "cpu": v["cpu"], "mem": v["mem"]} for k, v in stats.items()],
                         use_container_width=True, hide_index=True)

    st.caption("Status reflects live checks (docker inspect, vtysh, measure). "
               "Press CHECK HEALTH to refresh.")
