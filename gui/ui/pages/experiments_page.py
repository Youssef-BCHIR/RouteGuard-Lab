"""Experiments: run the 4 repeatable workflows, store timestamped results, compare runs."""
from __future__ import annotations

import streamlit as st

from backend import attacks, experiments, lab
from ui import common as C

STEP_CHIP = {"ok": ("ok", "ok"), "failed": ("fail", "failed"), "skipped": ("na", "skipped"),
             "running": ("warn", "running")}


def render():
    tid = C.topo_selector()
    topo = lab.topology(tid)
    running = C.require_running(topo, warn=False)
    busy = C.busy_banner()

    defs = experiments.definitions()
    st.subheader("Run an experiment")
    if not running:
        st.info("Deploy the lab from the Dashboard first. Experiments assume the lab is running.")

    attack_ids = [a["id"] for a in attacks.catalog() if a["available"] and a["id"] != "flood"]
    c1, c2 = st.columns([2, 1])
    exp = c1.selectbox("Experiment", list(defs),
                       format_func=lambda k: defs[k]["title"] + ("" if defs[k]["available"] else "  (unavailable)"))
    aid = c2.selectbox("Attack to use", attack_ids,
                       index=attack_ids.index("subprefix") if "subprefix" in attack_ids else 0,
                       disabled=exp == "baseline")
    st.caption(defs[exp]["desc"])
    if not defs[exp]["available"]:
        st.warning("Unavailable: missing " + ", ".join(defs[exp]["missing"]))

    if st.button("▶️ Run experiment", type="primary", disabled=busy or not running or not defs[exp]["available"]):
        C.start_task("experiment", defs[exp]["title"],
                     lambda log: experiments.run_experiment(topo, exp, attack_id=aid, progress=log).__dict__)
        st.session_state["show_exp"] = True
        st.rerun()

    _run_panel()
    st.divider()
    _history_and_compare()


def _run_panel():
    if not st.session_state.get("show_exp"):
        return
    st.subheader("Live run")
    task = C.render_task("experiment", height=200)
    if task and task.done:
        C.clear_caches()
        if task.error:
            st.error(task.error)
        else:
            _render_run(task.result or {})
        if st.button("Dismiss", key="dismiss_exp"):
            st.session_state.pop("show_exp", None)
            st.rerun()


def _render_run(run: dict):
    status = {"success": "ok", "failed": "fail", "aborted": "warn"}.get(run.get("status"), "na")
    st.markdown(f"### {run.get('title','')} — " + C.chip(status, run.get("status", "?")),
                unsafe_allow_html=True)
    st.caption(f"ID {run.get('id')} · started {run.get('started')} · finished {run.get('finished','')}")
    for s in run.get("steps", []):
        cs, lbl = STEP_CHIP.get(s["status"], ("na", s["status"]))
        st.markdown(C.chip(cs, lbl) + f" **{s['name']}** — {s.get('detail','')}", unsafe_allow_html=True)
    if run.get("metrics"):
        st.markdown("**Metrics**")
        st.json(run["metrics"])


def _history_and_compare():
    st.subheader("Past runs")
    runs = experiments.history()
    if not runs:
        st.caption("No experiment runs yet.")
        return
    table = [{"id": r["id"], "experiment": r["experiment"], "status": r["status"], "started": r["started"],
              "steps": f"{sum(s['status']=='ok' for s in r.get('steps',[]))} ok / "
                       f"{sum(s['status']=='failed' for s in r.get('steps',[]))} failed / "
                       f"{sum(s['status']=='skipped' for s in r.get('steps',[]))} skipped"}
             for r in runs]
    st.dataframe(table, use_container_width=True, hide_index=True)

    ids = [r["id"] for r in runs]
    sel = st.multiselect("Compare runs", ids, default=ids[:min(3, len(ids))])
    if sel:
        from backend import results
        rows = results.comparison_rows(sel)
        st.dataframe(rows, use_container_width=True, hide_index=True)
    pick = st.selectbox("Inspect a run", ["—"] + ids)
    if pick != "—":
        _render_run(experiments.load_run(pick) or {})
