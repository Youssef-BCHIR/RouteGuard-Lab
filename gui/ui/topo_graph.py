"""Plotly network diagram built from the real Containerlab topology."""
from __future__ import annotations

import math

import plotly.graph_objects as go

from backend.topology import Topology

ROLE_STYLE = {
    "victim": ("#1f77b4", "Victim"),
    "victim-host": ("#aec7e8", "Victim host"),
    "transit": ("#2ca02c", "Transit"),
    "attacker": ("#d62728", "Attacker"),
    "attacker-host": ("#ff9896", "Attacker host"),
    "observer": ("#9467bd", "Observer"),
    "observer-host": ("#c5b0d5", "Observer host"),
    "unknown": ("#7f7f7f", "Other"),
}

# Hand layout matching the README diagram (victim left, transit middle, attacker/observer right).
LAYOUT = {
    "H-V": (-3.4, 0.0), "V-R": (-2.4, 0.0),
    "T-V": (-1.2, 0.0), "T-A": (0.2, 0.9), "T-C": (0.2, -0.9),
    "A-R": (1.8, 0.9), "H-A": (2.9, 0.9),
    "C-R": (1.8, -0.9), "H-C": (2.9, -0.9),
}


def _positions(topo: Topology) -> dict[str, tuple[float, float]]:
    pos = {n: LAYOUT[n] for n in topo.nodes if n in LAYOUT}
    missing = [n for n in topo.nodes if n not in pos]
    for i, n in enumerate(missing):  # fallback ring for any unexpected node
        ang = 2 * math.pi * i / max(1, len(missing))
        pos[n] = (4 * math.cos(ang), 4 * math.sin(ang))
    return pos


def figure(topo: Topology, status: dict[str, str] | None = None, selected: str | None = None) -> go.Figure:
    status = status or {}
    pos = _positions(topo)
    fig = go.Figure()

    for lk in topo.links:
        if lk.a in pos and lk.b in pos:
            x0, y0 = pos[lk.a]
            x1, y1 = pos[lk.b]
            mx, my = (x0 + x1) / 2, (y0 + y1) / 2
            fig.add_trace(go.Scatter(x=[x0, x1], y=[y0, y1], mode="lines",
                                     line=dict(width=1.4, color="#b0b0b0"), hoverinfo="skip", showlegend=False))
            fig.add_trace(go.Scatter(x=[mx], y=[my], mode="text", text=[f"{lk.a_if}·{lk.b_if}"],
                                     textfont=dict(size=8, color="#8a8a8a"), hoverinfo="skip", showlegend=False))

    by_role: dict[str, list] = {}
    for name, node in topo.nodes.items():
        by_role.setdefault(node.role, []).append(name)

    for role, names in by_role.items():
        color, label = ROLE_STYLE.get(role, ROLE_STYLE["unknown"])
        xs, ys, texts, hovers, sizes, lines = [], [], [], [], [], []
        for name in names:
            node = topo.nodes[name]
            x, y = pos[name]
            xs.append(x)
            ys.append(y)
            texts.append(f"<b>{name}</b>" + (f"<br>AS{node.asn}" if node.asn else ""))
            st = status.get(name)
            dot = {"running": "🟢", "exited": "🔴", "stopped": "⚪"}.get(st, "")
            ips = []
            if node.frr:
                for ifn, info in node.frr.interfaces.items():
                    if info["ips"]:
                        ips.append(f"{ifn}: {', '.join(info['ips'])}")
            for ifn, iplist in node.host_ips.items():
                ips.append(f"{ifn}: {', '.join(iplist)}")
            hovers.append(f"<b>{name}</b> ({label})<br>container: {node.container}<br>"
                          + (f"AS {node.asn}<br>" if node.asn else "")
                          + (f"state: {st}<br>" if st else "")
                          + ("<br>".join(ips) if ips else "no configured IPs"))
            sizes.append(46 if name == selected else 38)
            lines.append(4 if name == selected else (2 if node.is_router else 1))
        fig.add_trace(go.Scatter(
            x=xs, y=ys, mode="markers+text", text=texts, textposition="middle center",
            textfont=dict(size=9, color="white"), name=label, hovertext=hovers, hoverinfo="text",
            marker=dict(size=sizes, color=color, line=dict(width=lines, color="#222"),
                        symbol=["circle" if topo.nodes[n].is_router else "square" for n in names])))

    fig.update_layout(showlegend=True, legend=dict(orientation="h", y=-0.08, font=dict(size=10)),
                      margin=dict(l=10, r=10, t=10, b=10), height=440, hovermode="closest",
                      xaxis=dict(visible=False, range=[-4, 3.6]), yaxis=dict(visible=False, range=[-2, 2]),
                      plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)")
    return fig
