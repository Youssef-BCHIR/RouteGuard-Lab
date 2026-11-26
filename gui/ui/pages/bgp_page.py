"""BGP monitoring: live FRR state per router via allowlisted vtysh show commands."""
from __future__ import annotations

import streamlit as st

from backend import frr, lab
from ui import common as C


def render():
    tid = C.topo_selector()
    topo = lab.topology(tid)
    if not C.require_running(topo):
        return

    routers = [n.name for n in topo.routers()]
    top = st.columns([3, 1])
    sel = top[0].multiselect("Routers", routers, default=routers, key="bgp_routers")
    if top[1].button("🔄 Refresh", use_container_width=True):
        C.clear_caches()
        st.rerun()

    st.subheader("Session matrix")
    matrix = lab.bgp_session_matrix(topo)
    rows = []
    for r in routers:
        m = matrix.get(r, {})
        if m.get("error"):
            rows.append({"router": r, "status": "error", "detail": m["error"]})
            continue
        for ip in m["expected"]:
            p = m["peers"].get(ip, {})
            rows.append({"router": r, "neighbor": ip, "remote_as": p.get("remote_as"),
                         "state": p.get("state", "—"), "pfx_rcvd": p.get("pfx_received"),
                         "established": p.get("state") == "Established"})
    st.dataframe(rows, use_container_width=True, hide_index=True,
                 column_config={"established": st.column_config.CheckboxColumn("up")})

    st.divider()
    for r in sel:
        _router_block(topo, r)


def _router_block(topo, r):
    node = topo.nodes[r]
    with st.expander(f"📡 {r}  (AS{node.asn}, {node.role})", expanded=len(st.session_state.get("bgp_routers", [])) <= 2):
        tabs = st.tabs(["Summary", "BGP table", "Installed routes", "Per-neighbor", "OSPF"])
        with tabs[0]:
            _t(lambda: frr.bgp_summary(topo, r), "No neighbours.")
        with tabs[1]:
            _bgp_table(topo, r)
        with tabs[2]:
            _t(lambda: frr.ip_routes(topo, r), "No routes.")
        with tabs[3]:
            _neighbor(topo, r, node)
        with tabs[4]:
            if r in lab.profile()["transit_routers"]:
                _t(lambda: frr.ospf_neighbors(topo, r), "No OSPF neighbours.")
            else:
                st.caption("This router does not run OSPF.")


def _bgp_table(topo, r):
    try:
        rows = frr.bgp_table(topo, r)
    except frr.VtyshError as e:
        st.error(str(e))
        return
    if not rows:
        st.caption("Empty BGP table.")
        return
    st.dataframe(rows, use_container_width=True, hide_index=True,
                 column_config={"best": st.column_config.CheckboxColumn("best"),
                                "valid": st.column_config.CheckboxColumn("valid")})


def _neighbor(topo, r, node):
    ebgp = [ip for ip, n in node.frr.neighbors.items() if n["remote_as"] not in (node.frr.asn, None)]
    nbrs = list(node.frr.neighbors)
    if not nbrs:
        st.caption("No neighbours.")
        return
    ip = st.selectbox("Neighbour", nbrs, key=f"nb_{r}",
                      format_func=lambda x: f"{x} (AS{node.frr.neighbors[x]['remote_as']})")
    kind = st.radio("View", ["received-routes", "routes", "advertised-routes"], horizontal=True, key=f"kind_{r}",
                    help="received = before inbound policy (needs soft-reconfiguration inbound); "
                         "routes = accepted after policy; advertised = sent to the neighbour")
    rows, res = frr.neighbor_routes(topo, r, ip, kind)
    if not res.ok:
        st.error(res.output or res.summary())
    if rows:
        st.caption(f"{len(rows)} prefixes")
        st.dataframe(rows, use_container_width=True, hide_index=True)
    elif res.ok:
        st.caption("None. (For received-routes, the session needs 'soft-reconfiguration inbound'.)")


def _t(fn, empty):
    try:
        data = fn()
    except frr.VtyshError as e:
        st.error(str(e))
        return
    st.dataframe(data, use_container_width=True, hide_index=True) if data else st.caption(empty)
