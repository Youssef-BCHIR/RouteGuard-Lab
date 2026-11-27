"""Projet-BGP GUI - the 4-step demo on one page.

Every button runs ../lab.sh, exactly like the command line. Start it with ./gui/run.sh (Linux / WSL).
The topology (topology.html) is animated from live data: `./lab.sh state` follows the routers'
real forwarding tables, so the packets drawn are the path the traffic really takes.
"""
import json
import os
import re
import subprocess
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
LAB = str(ROOT / "lab.sh")
TEMPLATE = (Path(__file__).resolve().parent / "topology.html").read_text(encoding="utf-8")
ANSI = re.compile(r"\x1b\[[0-9;]*m")

st.set_page_config(page_title="Projet-BGP", page_icon="🛡️", layout="wide")


def lab_state() -> dict:
    try:
        out = subprocess.run(["bash", LAB, "state"], cwd=ROOT, capture_output=True, text=True, timeout=40).stdout
    except (OSError, subprocess.TimeoutExpired):
        out = ""
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def run(args, box) -> str:
    """Run ./lab.sh <args> and stream its output into `box`."""
    lines = []
    proc = subprocess.Popen(["bash", LAB, *args], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1, env=dict(os.environ, TERM="dumb"))
    for line in proc.stdout:
        lines.append(ANSI.sub("", line.rstrip()))
        box.code("\n".join(lines[-80:]), language="text")
    proc.wait()
    return "\n".join(lines)


def last_pings() -> dict:
    out = st.session_state.get("output") or ""
    pings = {}
    for host, who in (("H-V", "victim"), ("H-A", "attacker")):
        m = re.findall(rf"received by the {who}\s+{host} : (\d+)", out)
        if m:
            pings[host] = int(m[-1])
    return pings


def show_topology(s: dict, event: str | None):
    data = dict(s, event=event, running=bool(event), pings=last_pings())
    html = TEMPLATE.replace("__DATA__", json.dumps(data))
    if hasattr(st, "iframe"):
        st.iframe(html, height=520)
    else:                                   # older Streamlit
        import streamlit.components.v1 as components
        components.html(html, height=520)


def show_status(s: dict):
    c = st.columns(4)
    c[0].metric("Lab", "running" if s.get("lab") == "up" else "stopped")
    c[1].metric("Attack", "active" if s.get("attack") == "on" else "none")
    c[2].metric("Protection (ROV)", "on" if s.get("protection") == "on" else "off")
    c[3].metric("RPKI validator", "up" if s.get("rpki") == "up" else "down")


def show_result(text: str):
    m = re.search(r"RESULT: (\w[\w ]*) - (.*)", text or "")
    if m:
        kind, msg = m.group(1), m.group(2)
        {"HIJACKED": st.error, "SAFE": st.success}.get(kind, st.warning)(f"**{kind}** — {msg}")


@st.fragment(run_every=5)
def live_view():
    """Status + animated topology, refreshed every 5 s from the real lab."""
    s = lab_state()
    show_status(s)
    show_topology(s, None)


def queue(args):          # button callback: remember the action, it runs on this rerun
    st.session_state["pending"] = args


# ------------------------------------------------------------------ page
st.title("🛡️ BGP hijacking and RPKI / ROV")
st.caption("A-R (AS65030) tries to steal the traffic of the victim 198.51.100.0/24 (AS65010). "
           "Run the 4 steps in order and watch where the client's traffic goes.")

if os.name == "nt":
    st.error("Run this GUI inside WSL / Linux (where docker and containerlab are installed): `./gui/run.sh`")
    st.stop()

pending = st.session_state.get("pending")
s = lab_state()
up = s.get("lab") == "up"

left, right = st.columns([3, 2], gap="large")
with left:
    if pending:                       # an action is running: play its animation (no auto-refresh meanwhile)
        show_status(s)
        show_topology(s, pending[0])
    else:
        live_view()
    show_result(st.session_state.get("output"))

with right:
    st.subheader("Steps")
    steps = [
        ("1 · Deploy the BGP topology", "4 ASes, plain BGP, no protection.", "▶ Deploy", ["deploy"], False),
        ("2 · Attack", "A-R announces 198.51.100.0/25. Expected: **hijacked**.", "⚔ Launch the attack", ["attack"], not up),
        ("3 · Secure the network", "Krill signs a ROA, Routinator validates it, routers drop RPKI-invalid routes.",
         "🔐 Enable RPKI + ROV", ["secure"], not up),
        ("4 · Attack again", "Same announcement. Expected: **rejected**, traffic stays with the victim.",
         "⚔ Launch the attack again", ["attack"], not up),
    ]
    for i, (title, text, label, args, disabled) in enumerate(steps):
        with st.container(border=True):
            st.markdown(f"**{title}**  \n{text}")
            st.button(label, key=f"step{i}", disabled=disabled or bool(pending), type="primary", width="stretch",
                      on_click=queue, args=(args,))

    with st.expander("Other actions"):
        t = st.columns(2)
        for i, (label, args) in enumerate([("🔍 Check traffic", ["check"]), ("✋ Stop the attack", ["clear"]),
                                           ("🔓 Turn protection off", ["unsecure"]), ("⏹ Destroy the lab", ["destroy"])]):
            t[i % 2].button(label, key=f"other{i}", width="stretch", on_click=queue, args=(args,),
                            disabled=bool(pending) or (not up and args[0] != "destroy"))

st.subheader("Output")
box = st.empty()
if pending:
    with st.spinner(f"./lab.sh {' '.join(pending)} …"):
        st.session_state["output"] = run(pending, box)
    del st.session_state["pending"]
    st.rerun()
elif st.session_state.get("output"):
    box.code(st.session_state["output"], language="text")
else:
    box.info("Press **1 · Deploy** to start.")
