"""BGP hijack lab - control panel (Streamlit).

One question drives the whole interface: when the client H-C sends traffic
to 198.51.100.10, does it reach the VICTIM or the ATTACKER?

* Lab            : start the lab, pick a protection, launch an attack, check.
* Experiments    : scenarios T0-T4, single run or repeated series (statistics).
* Classification : tests C1-C4 (Valid / Invalid / NotFound).
* Results        : every exported run, averages, downloads.

Start: ``./gui/run.sh`` in WSL / Linux, then open http://localhost:8501
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TEMPLATE = (Path(__file__).resolve().parent / "topology.html").read_text(encoding="utf-8")
RESULTS = ROOT / "results"

st.set_page_config(page_title="BGP Hijack Lab · RPKI/ROV", page_icon="🛡️", layout="wide")

if os.name == "nt":
    st.error("Run the interface inside WSL / Linux (where Docker and Containerlab run): "
             "`./gui/run.sh`")
    st.stop()

from controller import attacks as attack_mod  # noqa: E402
from controller.controller import Controller  # noqa: E402
from controller.model import RovMode  # noqa: E402
from scenarios.scenarios import (CLASS_CASES, SCENARIOS, run_classification,  # noqa: E402
                                 run_scenario, run_series)

# ------------------------------------------------------------------ vocabulary
MODES = {
    "disabled": ("None", "No RPKI validation and no filtering: routers accept every "
                         "announcement without checking who may originate what."),
    "ingress_reject": ("Mode A · ingress reject",
                       "T-A drops the Invalid route as soon as it arrives from the attacker."),
    "ovs_downstream": ("Mode B · downstream reject",
                       "T-A tags the Invalid route (OVS community) and passes it on; "
                       "T-V and T-C drop it before it reaches the client."),
}
ATTACK_LABELS = {
    "subprefix": ("Sub-prefix /25 (main attack)",
                  "The attacker announces 198.51.100.0/25, more specific than the victim's /24: "
                  "without protection, traffic goes to the attacker."),
    "exact": ("Same /24, wrong origin",
              "The attacker announces the victim's exact /24 from its own AS65030."),
    "subprefix-spoof": ("/25 with forged origin",
                        "The /25 with a forged AS_PATH \"65030 65010\". The origin looks right, "
                        "but /25 exceeds maxLength 24: still Invalid."),
    "origin-spoof": ("/24 with forged origin (ROV blind spot)",
                     "The /24 with a forged AS_PATH \"65030 65010\". ROV only checks the origin: "
                     "the route is Valid and accepted. Stopping it needs BGPsec / ASPA."),
}
SCENARIO_LABELS = {
    "T0": ("Baseline, no attack", "Legitimate /24 Valid, victim reachable"),
    "T1": ("Hijack without protection (no validation, no filtering)",
           "The /25 propagates, the client reaches the attacker"),
    "T2": ("Protection mode A (ingress reject)", "T-A drops the /25, the client stays on the victim"),
    "T3": ("Protection mode B (downstream reject)", "T-C drops the /25 on the OVS, client safe"),
    "T4": ("Withdrawal and recovery", "After withdrawal, tables stabilise, victim reachable"),
}
STATE_LABELS = {"valid": "✅ Valid", "invalid": "⛔ Invalid", "notfound": "❔ NotFound", None: "—"}
METRIC_LABELS = {
    "detection_delay_s": "Detection (s)", "filtering_delay_s": "Filtering (s)",
    "mitigation_delay_s": "Mitigation (s)", "convergence_s": "Convergence (s)",
    "loss_pct": "Loss (%)", "rtt_avg_ms": "Mean RTT (ms)",
}

st.markdown("""
<style>
.block-container {padding-top: 1.6rem; max-width: 1400px;}
.verdict {border-radius: 14px; padding: 14px 20px; font-size: 1.25rem; font-weight: 700; margin: 4px 0 10px;}
.verdict small {display:block; font-weight: 400; font-size: .92rem; opacity: .85; margin-top: 2px;}
.v-safe {background: #e7f6ec; color: #1a7f37; border: 1px solid #a6dcb6;}
.v-bad {background: #fdecec; color: #b42318; border: 1px solid #f4b4b0;}
.v-off {background: #f2f3f5; color: #57606a; border: 1px solid #d8dbe0;}
.pills {display:flex; gap:8px; flex-wrap:wrap; margin-bottom: 4px;}
.pill {border-radius: 999px; padding: 3px 12px; font-size: .86rem; background:#f2f3f5; color:#24292f; border:1px solid #e1e4e8;}
.step {font-weight: 700; font-size: 1.05rem; margin-bottom: 2px;}
</style>
""", unsafe_allow_html=True)


# ------------------------------------------------------------------ backend
@st.cache_resource
def controller() -> Controller:
    return Controller()


CTRL = controller()
SS = st.session_state


def safe(fn, default=None):
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001 - show lab errors, never crash the page
        SS["last_error"] = f"{type(exc).__name__}: {exc}"
        return default


def lab_state() -> dict:
    return safe(CTRL.state, {"lab": "down", "attack": "off", "protection": "off",
                             "rov_mode": "disabled", "rpki": "down"})


def flash(kind: str, text: str) -> None:
    SS.setdefault("flash", []).append((kind, text))


# ------------------------------------------------------------------ actions
# Buttons only *queue* an action (callbacks); it is executed at the top of the next
# run, before the state is read, so the page always shows the state after the action.
def queue(action: str, arg=None) -> None:
    SS["pending"] = (action, arg)


def on_mode_change() -> None:
    val = SS.get("mode_ctl")
    if val:
        queue("mode", val)


def do_action(action: str, arg) -> None:
    if action == "deploy":
        with st.status("Starting the lab (up to 3 minutes)…", expanded=True) as s:
            st.write("Containerlab deploys the 6 routers and 3 hosts, then BGP converges.")
            res = safe(CTRL.deploy_lab, {"ok": False})
            ok = bool(res and res.get("ok"))
            s.update(label="Lab started" if ok else "Start failed",
                     state="complete" if ok else "error")
        SS["event"] = "deploy"
        if not ok:
            flash("error", "Deployment failed: see \"Last error\" at the bottom of the page.")
            SS["last_error"] = (res or {}).get("output", "")
    elif action == "destroy":
        with st.spinner("Stopping the lab and the RPKI containers…"):
            safe(CTRL.destroy_lab)
        flash("info", "Lab stopped.")
    elif action == "mode":
        mode = RovMode(arg)
        with st.status(f"Protection: {MODES[mode.value][0]}…", expanded=True) as s:
            if mode is RovMode.DISABLED:
                st.write("Removing the ROV filters and turning RPKI validation (RTR) off "
                         "on T-V, T-A, T-C…")
                safe(CTRL.unsecure)
                time.sleep(3)
                s.update(label="Protection off: no validation, no filtering",
                         state="complete")
                flash("info", f"Protection: **None** — {MODES['disabled'][1]}")
                return
            if not safe(CTRL.rpki_secured, False):
                st.write("Starting RPKI: Krill signs the ROA, Routinator validates it "
                         "and serves the VRPs to the routers (1-2 minutes the first time)…")
                res = safe(CTRL.secure, {"ok": False})
                if not res or not res.get("ok"):
                    s.update(label="RPKI did not start", state="error")
                    SS["last_error"] = json.dumps(res, indent=2, default=str)
                    return
                SS["event"] = "secure"
            st.write("Applying the route-maps on T-V, T-A, T-C…")
            safe(lambda: CTRL.set_rov_mode(mode))
            time.sleep(3)
            s.update(label=f"Protection active: {MODES[mode.value][0]}", state="complete")
        flash("success", f"Protection: **{MODES[mode.value][0]}** — {MODES[mode.value][1]}")
    elif action == "attack":
        with st.spinner(f"The attacker announces {attack_mod.ATTACKS[arg].prefix}… "
                        "(waiting for BGP propagation)"):
            safe(lambda: CTRL.announce_prefix(arg))
            time.sleep(8)
        SS["event"] = "attack"
        SS["check"] = run_check()
    elif action == "withdraw":
        with st.spinner("Withdrawing the attack…"):
            safe(lambda: CTRL.withdraw_prefix())
            time.sleep(5)
        SS["event"] = "clear"
        SS.pop("check", None)
        flash("info", "Attack withdrawn.")
    elif action == "check":
        with st.spinner("The client sends 5 pings and one HTTP request to 198.51.100.10…"):
            SS["check"] = run_check()
    elif action == "preconditions":
        with st.spinner("Checking preconditions…"):
            SS["pre"] = safe(lambda: CTRL.check_preconditions(require_rpki=True).to_dict())


def run_check() -> dict | None:
    p = safe(lambda: CTRL.run_probe())
    if p is None:
        return None
    http = safe(lambda: CTRL.lab.http_get(), "")
    SS["pings"] = {"H-V": p.received if p.reached == "victim" else 0,
                   "H-A": p.received if p.reached == "attacker" else 0}
    return {"reached": p.reached, "sent": p.sent, "received": p.received,
            "loss": p.loss_pct, "rtt": p.rtt_avg_ms, "http": http}


# ------------------------------------------------------------------ widgets
def show_topology(s: dict, height: int = 520) -> None:
    data = dict(s, event=SS.pop("event", None), pings=SS.get("pings", {}))
    html = TEMPLATE.replace("__DATA__", json.dumps(data))
    if hasattr(st, "iframe"):
        try:
            st.iframe(srcdoc=html, height=height)
            return
        except TypeError:
            pass
    components.html(html, height=height)


def verdict_banner(s: dict) -> None:
    if s.get("lab") != "up":
        cls, txt, sub = "v-off", "⏸ The lab is stopped", "Start it to begin."
    else:
        end = (s.get("path") or "").split()[-1:] or [""]
        if end[0] == "H-A":
            cls, txt = "v-bad", "🚨 HIJACKED: the client's traffic reaches the attacker"
            sub = "Routing follows AS65030's announcement. Turn on a protection (step ①)."
        elif end[0] == "H-V":
            cls, txt = "v-safe", "✅ SAFE: the client's traffic reaches the real victim"
            sub = ("An attack is running but it is blocked."
                   if s.get("attack") != "off" else "No attack running.")
        else:
            cls, txt, sub = "v-off", "⚠️ The client's traffic reaches nobody", \
                "The network may still be converging: click \"Refresh\"."
    st.markdown(f'<div class="verdict {cls}">{txt}<small>{sub}</small></div>',
                unsafe_allow_html=True)


def status_pills(s: dict) -> None:
    up = s.get("lab") == "up"
    atk = s.get("attack", "off")
    pills = [
        f"Lab: {'🟢 running' if up else '⚪ stopped'}",
        f"RPKI validation: {'🟢 on' if s.get('validation') == 'on' else '⚪ off'}",
        f"Protection: {MODES.get(s.get('rov_mode', 'disabled'), ('?',))[0]}",
        f"Attack: {'none' if atk == 'off' else ATTACK_LABELS.get(atk, (atk,))[0]}",
    ]
    st.markdown('<div class="pills">' + "".join(f'<span class="pill">{p}</span>' for p in pills)
                + "</div>", unsafe_allow_html=True)


def checklist(pre: dict) -> None:
    for c in pre.get("checks", []):
        st.markdown(f"{'✅' if c['ok'] else '❌'} **{c['name']}** — {c['detail']}")


def verdict_box(rec: dict) -> None:
    v, ok = rec.get("verdict", ""), rec.get("passed")
    title = f"**{rec['scenario']} · {SCENARIO_LABELS[rec['scenario']][0]} — {v}**"
    if ok is None:
        st.warning(f"{title}  \nInconclusive: a precondition failed, the run is not counted.")
    elif ok:
        st.success(f"{title}  \nResult as expected: {SCENARIO_LABELS[rec['scenario']][1]}.")
    else:
        st.error(f"{title}  \nResult differs from the expectation: {SCENARIO_LABELS[rec['scenario']][1]}.")


def run_details(rec: dict, ctx: str = "x") -> None:
    m = rec.get("metrics", {})
    shown = [(METRIC_LABELS[k], m.get(k)) for k in METRIC_LABELS if m.get(k) is not None]
    if shown:
        cols = st.columns(len(shown))
        for c, (label, val) in zip(cols, shown):
            c.metric(label, val)
    cfg = rec.get("config", {})
    with st.expander("Detailed evidence for this run"):
        t1, t2, t3, t4 = st.tabs(["Preconditions", "Routes & RPKI", "Data plane", "Files"])
        with t1:
            checklist(cfg.get("preconditions", {}))
            for a in rec.get("anomalies", []):
                st.warning(a)
        with t2:
            atk = cfg.get("attacker_route_at_T-A")
            if atk:
                st.markdown(f"Attacker route received by T-A: `{atk['prefix']}` "
                            f"AS_PATH `{atk['as_path']}` → {STATE_LABELS.get(atk['rpki_state'])} "
                            f"({atk.get('rpki_state_source', '')}) · "
                            f"{'accepted' if atk.get('accepted_into_rib') else 'rejected'} by T-A")
            if "ovs_received_at_T-C" in cfg:
                st.markdown(f"OVS community received by T-C: `{cfg['ovs_received_at_T-C']}`")
            if "attack_route_received_by_T-C" in cfg:
                st.markdown("Did the /25 reach T-C over iBGP? "
                            f"**{'yes' if cfg['attack_route_received_by_T-C'] else 'no'}**")
            st.markdown("Best route of each router to 198.51.100.10:")
            st.dataframe(routes_table(rec.get("routes", {})), hide_index=True)
        with t3:
            for p in rec.get("probes", []):
                st.markdown(f"Ping {p['source']} → {p['destination']}: {p['received']}/{p['sent']} "
                            f"received, loss {p['loss_pct']} %, RTT {p.get('rtt_avg_ms')} ms, "
                            f"reached: **{p.get('reached') or 'nobody'}**")
            if cfg.get("http_answer"):
                st.markdown(f"HTTP answer: `{cfg['http_answer']}`")
            if cfg.get("traceroute"):
                st.code(cfg["traceroute"], language=None)
            res = m.get("resources")
            if res:
                st.markdown("CPU / memory during the run:")
                st.dataframe([{"container": k, **v} for k, v in res.items()], hide_index=True)
        with t4:
            st.caption(f"Configuration revision: `{cfg.get('config_revision', '?')}`")
            downloads(rec, ctx)


def routes_table(routes: dict) -> list[dict]:
    rows = []
    for r, lst in routes.items():
        x = lst[0] if lst else {}
        rows.append({"router": r, "prefix": x.get("prefix", "no route"),
                     "AS_PATH": x.get("as_path", ""), "RPKI": STATE_LABELS.get(x.get("rpki_state")),
                     "to attacker": "⚠️ yes" if x.get("to_attacker") else ""})
    return rows


def downloads(rec: dict, ctx: str = "x") -> None:
    rid = rec["run_id"]
    files = [RESULTS / f"{rid}.json", RESULTS / f"{rid}-probes.csv", RESULTS / f"{rid}-resources.csv"]
    files += [ROOT / p for p in rec.get("config", {}).get("captures", []) or []]
    cols = st.columns(3)
    i = 0
    for f in files:
        if f.exists():
            cols[i % 3].download_button(f"⬇ {f.name}", f.read_bytes(), file_name=f.name,
                                        key=f"dl-{ctx}-{f.name}", width="stretch")
            i += 1
    if i == 0:
        st.caption("No files.")


# ================================================================== page
pending = SS.pop("pending", None)
if pending:
    do_action(*pending)

s = lab_state()
if SS.get("mode_ctl") != s.get("rov_mode") and not pending:
    SS["mode_ctl"] = s.get("rov_mode", "disabled")

st.markdown("## 🛡️ BGP prefix hijacking & RPKI / ROV protection")
st.caption("The attacker **AS65030** tries to attract the traffic meant for the victim's server "
           "**198.51.100.10** (prefix 198.51.100.0/24 of AS65010). "
           "The question: does the client reach the **victim** or the **attacker**?")
status_pills(s)
verdict_banner(s)
for kind, text in SS.pop("flash", []):
    getattr(st, kind)(text)

tab_lab, tab_exp, tab_cls, tab_res = st.tabs(
    ["🎮 Lab", "🧪 Experiments T0–T4", "✅ Classification C1–C4", "📊 Results"])

# ================================================================== lab
with tab_lab:
    if s.get("lab") != "up":
        c = st.columns([1, 2, 1])[1]
        with c.container(border=True):
            st.markdown("### The lab is stopped")
            st.write("It contains 4 autonomous systems: the **victim** (AS65010), the **transit** "
                     "(AS65020, 3 routers), the **attacker** (AS65030) and the **client** (AS65040).")
            st.button("▶ Start the lab", type="primary", width="stretch",
                      on_click=queue, args=("deploy",))
        show_topology(s, height=460)
    else:
        left, right = st.columns([3, 2], gap="large")
        with right:
            # ① protection
            with st.container(border=True):
                st.markdown('<div class="step">① Transit protection</div>', unsafe_allow_html=True)
                st.segmented_control(
                    "ROV policy", options=list(MODES), key="mode_ctl",
                    format_func=lambda k: MODES[k][0], on_change=on_mode_change,
                    label_visibility="collapsed")
                st.caption(MODES[s.get("rov_mode", "disabled")][1])

            # ② attack
            with st.container(border=True):
                st.markdown('<div class="step">② Attack</div>', unsafe_allow_html=True)
                akey = st.selectbox("Attack type", list(attack_mod.ATTACKS),
                                    format_func=lambda k: ATTACK_LABELS[k][0],
                                    label_visibility="collapsed")
                atk = attack_mod.ATTACKS[akey]
                st.caption(ATTACK_LABELS[akey][1] + "  \n"
                           f"Prefix `{atk.prefix}` · expected RPKI state: {STATE_LABELS[atk.expected_state]} · "
                           f"Stopped by ROV: {'yes' if atk.rov_stops else '**no**'}")
                b1, b2 = st.columns(2)
                b1.button("⚔️ Launch attack", type="primary", width="stretch",
                          on_click=queue, args=("attack", akey))
                b2.button("✋ Stop attack", width="stretch",
                          disabled=s.get("attack") == "off", on_click=queue, args=("withdraw",))

            # ③ check
            with st.container(border=True):
                st.markdown('<div class="step">③ Check the client traffic</div>',
                            unsafe_allow_html=True)
                st.button("🔍 Test (5 pings + HTTP)", width="stretch",
                          on_click=queue, args=("check",))
                chk = SS.get("check")
                if chk:
                    who = {"victim": "the **victim** (H-V)", "attacker": "the **attacker** (H-A)"}.get(
                        chk["reached"], "**nobody**")
                    msg = (f"{chk['received']}/{chk['sent']} pings received by {who} · "
                           f"RTT {chk['rtt']} ms  \nHTTP answer: `{chk['http']}`")
                    (st.error if chk["reached"] == "attacker" else
                     st.success if chk["reached"] == "victim" else st.warning)(msg)

        with left:
            show_topology(s)
            st.button("🔄 Refresh", on_click=lambda: None)

        with st.expander("🔎 Technical details: live routes and RPKI state"):
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("**Best route of each router to 198.51.100.10**")
                st.dataframe(routes_table(safe(CTRL.route_snapshot, {})), hide_index=True)
            with c2:
                st.markdown("**What T-A thinks of the attacker's announcement**")
                if s.get("attack") != "off":
                    rs = safe(lambda: CTRL.read_route_state("T-A", s["attack_prefix"]), {}) or {}
                    st.markdown(
                        f"- Prefix: `{rs.get('prefix')}` · AS_PATH `{rs.get('as_path')}`\n"
                        f"- RPKI state: {STATE_LABELS.get(rs.get('rpki_state'))} "
                        f"(computed by {rs.get('rpki_state_source', '?')})\n"
                        f"- Decision: **{'accepted' if rs.get('accepted_into_rib') else 'rejected'}**")
                else:
                    st.caption("No attack running.")
                vrps = safe(lambda: CTRL.lab.vrp_table("T-A"), []) or []
                st.markdown("**VRPs received by T-A (who may originate what)**")
                if vrps:
                    st.dataframe([{"prefix": v.prefix, "maxLength": v.max_length, "authorised AS": v.asn}
                                  for v in vrps], hide_index=True)
                else:
                    st.caption("No VRP: RPKI validation is off "
                               "(pick mode A or B to turn it on).")

        with st.expander("⚙️ Advanced"):
            a1, a2 = st.columns(2)
            a1.button("Check preconditions", width="stretch",
                      on_click=queue, args=("preconditions",))
            a2.button("⏹ Stop the lab", width="stretch",
                      on_click=queue, args=("destroy",))
            if SS.get("pre"):
                checklist(SS["pre"])

# ================================================================== experiments
with tab_exp:
    st.markdown("Every experiment follows the same protocol: cleanup, ROV policy, "
                "**preconditions** (if one fails, the run is *inconclusive* and not counted), "
                "PCAP captures and CPU/RAM sampling, attack, evidence, export to `results/`.")
    st.dataframe([{"": k, "Scenario": v[0], "Expected result": v[1]} for k, v in SCENARIO_LABELS.items()],
                 hide_index=True, width="stretch")

    with st.container(border=True):
        c1, c2, c3 = st.columns([3, 2, 2], vertical_alignment="bottom")
        choice = c1.pills("Scenario", list(SCENARIOS) + ["All"], default="T2", key="scn_pick")
        reps = c2.number_input("Repetitions", 1, 20, 1,
                               help="1 = a single run. More than 1 = one warm-up run, "
                                    "then N runs and their statistics (mean, median, standard deviation).")
        go = c3.button("▶ Run", type="primary", width="stretch",
                       disabled=s.get("lab") != "up" or not choice)
        with st.expander("Options"):
            o1, o2 = st.columns(2)
            cap = o1.toggle("PCAP captures", True)
            cpu = o2.toggle("CPU / memory sampling", True)
        if s.get("lab") != "up":
            st.caption("Start the lab first (Lab tab).")

    if go:
        keys = list(SCENARIOS) if choice == "All" else [choice]
        records, series = [], []
        with st.status("Experiment running…", expanded=True) as status:
            log = st.empty()
            for k in keys:
                if reps > 1:
                    summ = safe(lambda: run_series(
                        CTRL, k, n=int(reps), log=lambda m: log.write(m),
                        on_run=lambda r, i, n: records.append(r.to_dict())))
                    if summ:
                        series.append(summ)
                else:
                    rec = safe(lambda: run_scenario(CTRL, k, capture=cap, sample_cpu=cpu,
                                                    log=lambda m: log.write(f"{k} · {m}")))
                    if rec:
                        records.append(rec.to_dict())
            status.update(label="Experiment finished", state="complete")
        SS["exp_records"], SS["exp_series"] = records, series
        st.rerun()

    for summ in SS.get("exp_series", []):
        st.markdown(f"#### Series {summ['scenario']} · {SCENARIO_LABELS[summ['scenario']][0]}")
        st.markdown(f"{summ['n_passed']}/{summ['n_conclusive']} runs as expected · "
                    f"{summ['n_inconclusive']} inconclusive · warm-up excluded")
        st.dataframe([{"metric": METRIC_LABELS.get(m, m), **v} for m, v in summ["stats"].items()
                      if v["n"]], hide_index=True)
    recs = [r for r in SS.get("exp_records", []) if not r.get("config", {}).get("warmup")]
    for rec in recs[-6:]:
        verdict_box(rec)
        run_details(rec, "exp")

# ================================================================== classification
with tab_cls:
    st.markdown("These four cases test the two conditions of a VRP **separately** "
                "(origin AS and maximum length), with the ROA `198.51.100.0/24 → AS65010, maxLength 24`.")
    st.dataframe([{"case": c.key, "situation": c.title, "route": f"{c.prefix} origin AS{c.origin}",
                   "expected": STATE_LABELS[c.expected]} for c in CLASS_CASES], hide_index=True)
    c1, c2 = st.columns([2, 1], vertical_alignment="center")
    live = c1.toggle("Real announcements in the lab (state read from FRR)", True,
                     help="Off: only the reference algorithm is applied to the router's VRPs.")
    if c2.button("▶ Run C1–C4", type="primary", width="stretch", disabled=s.get("lab") != "up"):
        with st.status("Classification running…", expanded=True) as status:
            log = st.empty()
            SS["class_res"] = safe(lambda: run_classification(CTRL, live=live,
                                                              log=lambda m: log.write(m)), [])
            status.update(label="Classification finished", state="complete")
    res = SS.get("class_res")
    if res:
        allok = all(r["pass"] for r in res)
        (st.success if allok else st.error)(
            "All 4 cases give the expected state ✅" if allok else "At least one case does not give the expected state ❌")
        st.dataframe([{"case": r["case"], "route": f"{r['prefix']} ({r['origin']})",
                       "AS_PATH received": r.get("as_path", ""), "expected": STATE_LABELS[r["expected"]],
                       "FRR state": STATE_LABELS.get(r.get("frr_state")),
                       "algorithm": STATE_LABELS.get(r.get("reference_state")),
                       "": "✅" if r["pass"] else "❌"} for r in res], hide_index=True)
        with st.expander("Why?"):
            for r in res:
                st.markdown(f"**{r['case']}** — {r['reason']}")

# ================================================================== results
with tab_res:
    runs = []
    for f in sorted(RESULTS.glob("T*.json"), reverse=True) if RESULTS.exists() else []:
        try:
            runs.append(json.loads(f.read_text()))
        except Exception:  # noqa: BLE001
            continue
    if not runs:
        st.info("No runs yet: launch an experiment.")
    else:
        st.markdown("#### Averages per scenario")
        st.caption("Only conclusive runs (warm-up excluded) are counted.")
        agg_rows = []
        for k in SCENARIOS:
            ok_runs = [r for r in runs if r.get("scenario") == k and r.get("passed") is not None
                       and not r.get("config", {}).get("warmup")]
            if not ok_runs:
                continue
            row = {"scenario": k, "runs": len(ok_runs),
                   "as expected": sum(1 for r in ok_runs if r.get("passed"))}
            for m in ("detection_delay_s", "filtering_delay_s", "mitigation_delay_s", "loss_pct"):
                vals = [r["metrics"][m] for r in ok_runs
                        if isinstance(r.get("metrics", {}).get(m), (int, float))]
                row[METRIC_LABELS[m]] = round(sum(vals) / len(vals), 3) if vals else None
            agg_rows.append(row)
        st.dataframe(agg_rows, hide_index=True)

        series_files = sorted(RESULTS.glob("series-*.json"), reverse=True)
        if series_files:
            st.markdown("#### Repeated series")
            rows = []
            for f in series_files[:20]:
                d = json.loads(f.read_text())
                for m, v in d["stats"].items():
                    if v["n"]:
                        rows.append({"series": d["series_id"], "metric": METRIC_LABELS.get(m, m), **v})
            st.dataframe(rows, hide_index=True)

        st.markdown("#### All runs")
        filt = st.pills("Filter", list(SCENARIOS), selection_mode="multi", key="res_filter")
        shown = [r for r in runs if not filt or r.get("scenario") in filt]
        st.dataframe([{
            "run": r["run_id"], "scenario": r["scenario"], "verdict": r.get("verdict"),
            "as expected": {True: "✅", False: "❌", None: "inconclusive"}[r.get("passed")],
            "warm-up": "yes" if r.get("config", {}).get("warmup") else "",
            **{METRIC_LABELS[m]: r.get("metrics", {}).get(m) for m in
               ("detection_delay_s", "filtering_delay_s", "mitigation_delay_s", "loss_pct")},
        } for r in shown[:200]], hide_index=True)
        pick = st.selectbox("Show the details of a run", [r["run_id"] for r in shown[:200]])
        if pick:
            rec = next(r for r in shown if r["run_id"] == pick)
            verdict_box(rec)
            run_details(rec, "res")

if SS.get("last_error"):
    with st.expander("⚠️ Last error"):
        st.code(SS["last_error"])
        st.button("Clear", on_click=lambda: SS.pop("last_error", None))
