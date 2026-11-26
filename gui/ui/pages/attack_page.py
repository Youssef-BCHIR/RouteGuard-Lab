"""Attack Scenarios: launch the project's existing attack.sh scenarios + verify the real result."""
from __future__ import annotations

import streamlit as st

from backend import attacks, lab
from ui import common as C

GRADE = {
    "hijack-succeeded": ("fail", "Hijack succeeded — attacker AS is in the best path on real routers"),
    "accepted-not-propagated": ("warn", "Accepted after policy, but not selected as best path"),
    "announced-blocked": ("ok", "Announced by A-R but blocked by inbound policy (not accepted)"),
    "no-effect": ("ok", "No effect — nothing accepted or propagated"),
    "script-failed": ("fail", "The attack script did not run cleanly"),
}


def render():
    tid = C.topo_selector()
    topo = lab.topology(tid)
    running = C.require_running(topo, warn=False)
    busy = C.busy_banner()

    atk = lab.active_attack(topo) if running else {"state": "n/a"}
    st.markdown("Current A-R announcement: " + C.chip(
        "warn" if atk.get("state") not in ("clear", "n/a", "unknown") else "ok", atk.get("state", "?")),
        unsafe_allow_html=True)
    if running and atk.get("detail"):
        st.caption(atk["detail"])
    if not running:
        st.info("The lab is not running. Deploy it from the Dashboard to launch scenarios.")

    st.divider()
    for a in attacks.catalog():
        _scenario_card(topo, a, running, busy)

    st.divider()
    _recovery_controls(topo, running, busy)
    _result_panel()


def _scenario_card(topo, a, running, busy):
    with st.container(border=True):
        c1, c2 = st.columns([3, 1])
        with c1:
            st.markdown(f"#### {a['name']}  " +
                        ("" if a["available"] else "🚫 *(not implemented in attack.sh)*"))
            st.markdown(a["description"])
            st.caption(f"Attacker: **{a['attacker']}** (AS{a['attacker_asn']}) · "
                       f"Announces: `{a['announce']}`" +
                       (f" · Probe IP: `{a['probe_ip']}`" if a['probe_ip'] else ""))
            with st.expander("Expected behaviour & prerequisites"):
                st.markdown(f"**Expected:** {a['expected']}")
                st.markdown("**Prerequisites:** " + "; ".join(a["prerequisites"]))
        with c2:
            flood_n = 1000
            if a["id"] == "flood":
                flood_n = st.number_input("N prefixes", 1, 5000, 1000, key="flood_n")
            st.write("")
            if st.button("🚀 LAUNCH", key=f"launch_{a['id']}", type="primary",
                         use_container_width=True, disabled=not (running and a["available"]) or busy):
                st.session_state["confirm_attack"] = (a["id"], int(flood_n))
                st.rerun()
    _confirm(topo, a)


def _confirm(topo, a):
    ca = st.session_state.get("confirm_attack")
    if not ca or ca[0] != a["id"]:
        return
    aid, flood_n = ca
    st.warning(f"Launch **{a['name']}** from {a['attacker']}? This changes live BGP state in the lab "
               "(reversible with Withdraw).")
    c1, c2 = st.columns(2)
    if c1.button("Confirm launch", type="primary", key=f"cl_{aid}"):
        st.session_state.pop("confirm_attack")
        C.start_task("attack_run", f"Launch {a['name']}",
                     lambda log: attacks.launch(topo, aid, flood_n=flood_n, progress=log))
        st.session_state["show_attack_result"] = True
        st.rerun()
    if c2.button("Cancel", key=f"cx_{aid}"):
        st.session_state.pop("confirm_attack")
        st.rerun()


def _recovery_controls(topo, running, busy):
    st.subheader("Recovery")
    c1, c2 = st.columns(2)
    if c1.button("↩️ Withdraw (attack.sh clear)", use_container_width=True, disabled=not running or busy):
        C.start_task("attack_run", "Withdraw all announcements",
                     lambda log: {"ok": attacks.withdraw(topo)["ok"], "steps": [], "withdraw": True})
        st.session_state["show_attack_result"] = True
        st.rerun()
    if c2.button("🔌 Reset attacker session (after flood)", use_container_width=True,
                 disabled=not running or busy,
                 help="After a max-prefix shutdown the session stays Idle (PfxCt). This clears it on the upstream."):
        C.start_task("attack_run", "Reset attacker BGP session",
                     lambda log: {"ok": attacks.reset_attacker_session(topo)["ok"], "steps": [], "reset": True})
        st.session_state["show_attack_result"] = True
        st.rerun()


def _result_panel():
    if not st.session_state.get("show_attack_result"):
        return
    st.divider()
    st.subheader("Scenario result")
    task = C.render_task("attack_run")
    if not (task and task.done):
        return
    C.clear_caches()
    if task.error:
        st.error(task.error)
    else:
        res = task.result or {}
        if res.get("withdraw") or res.get("reset"):
            st.success("Done." if res.get("ok") else "Completed with issues — see Logs.")
        else:
            _render_evaluation(res)
    if st.button("Dismiss result"):
        st.session_state.pop("show_attack_result", None)
        st.rerun()


def _render_evaluation(ev: dict):
    grade = attacks._grade(ev)
    status, text = GRADE.get(grade, ("na", grade))
    st.markdown("### Verdict: " + C.chip(status, text), unsafe_allow_html=True)
    st.caption("A clean script run is not the same as a successful hijack — each level below is checked live.")

    levels = ev.get("levels", {})
    sc = ev.get("script", {})
    cols = st.columns(4)
    cols[0].markdown("**1. Script ran**  \n" + C.bool_chip(sc.get("ok")), unsafe_allow_html=True)
    cols[1].markdown("**2. Announced**  \n" + C.bool_chip(levels.get("announced", {}).get("ok")),
                     unsafe_allow_html=True)
    cols[2].markdown("**3. Accepted**  \n" + C.bool_chip(levels.get("accepted", {}).get("ok")),
                     unsafe_allow_html=True)
    cols[3].markdown("**4. Propagated**  \n" + C.bool_chip(levels.get("propagated", {}).get("ok")),
                     unsafe_allow_html=True)
    for k in ("announced", "accepted", "propagated"):
        if levels.get(k, {}).get("detail"):
            st.caption(f"{k}: {levels[k]['detail']}")

    m = ev.get("measurement", {})
    if m.get("ok"):
        st.markdown(f"**Impact:** {m['routers_hijacked']}/{m['routers_total']} routers, "
                    f"{m['ases_touched']}/{m['ases_total']} ASes have the attacker in their best path.")
        if m.get("rows"):
            st.dataframe(m["rows"], use_container_width=True, hide_index=True)
    elif m.get("error"):
        st.warning(f"measure.sh: {m['error']}")

    if ev.get("rpki_states"):
        st.markdown("**RPKI validation state (upstream view):**")
        st.json(ev["rpki_states"])

    c1, c2 = st.columns(2)
    c1.metric("Routes received from A-R", ev.get("received_count"))
    c2.metric("Routes accepted after policy", ev.get("accepted_count"))
    if ev.get("soft_reconfiguration_note"):
        st.caption("ℹ️ " + ev["soft_reconfiguration_note"])
    with st.expander("Script output"):
        st.code(sc.get("output", ""), language="text")
