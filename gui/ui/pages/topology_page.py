"""Network topology: visual graph from the real topology + per-router drill-down."""
from __future__ import annotations

import streamlit as st

from backend import docker_mgr, frr, lab, rpki
from backend.config import rel
from ui import common as C
from ui.topo_graph import figure


def render():
    tid = C.topo_selector()
    topo = lab.topology(tid)
    dep = lab.deployment(topo)
    status = {n: info.get("state") for n, info in dep.containers.items()}

    left, right = st.columns([3, 2])
    with left:
        st.plotly_chart(figure(topo, status, st.session_state.get("sel_router")),
                        use_container_width=True, config={"displModeBar": False})
        st.caption(f"Source: `{rel(topo.file)}` — "
                   f"{len(topo.routers())} routers, {len(topo.hosts())} hosts, {len(topo.links)} links. "
                   "Circles = routers, squares = hosts. Colours = roles.")
    with right:
        names = list(topo.nodes)
        sel = st.selectbox("Inspect node", names,
                           index=names.index(st.session_state.get("sel_router", "V-R"))
                           if st.session_state.get("sel_router", "V-R") in names else 0)
        st.session_state["sel_router"] = sel
        _node_panel(topo, sel, dep)


def _node_panel(topo, name, dep):
    node = topo.nodes[name]
    st.markdown(f"### {name}  ·  {node.role}")
    cstate = dep.containers.get(name, {}).get("state")
    st.markdown("Container: " + C.chip("running" if cstate == "running" else "stopped",
                f"{node.container} ({cstate or 'absent'})"), unsafe_allow_html=True)
    if node.asn:
        st.markdown(f"**AS:** {node.asn}")

    st.markdown("**Interfaces & links (from topology + configs)**")
    rows = []
    for lif, peer, pif in topo.links_of(name):
        rows.append({"interface": lif, "ips": ", ".join(topo.interface_ips(name, lif)) or "—",
                     "peer": f"{peer}:{pif}"})
    extra = set((node.frr.interfaces if node.frr else {})) | set(node.host_ips)
    for ifn in sorted(extra - {r["interface"] for r in rows}):
        rows.append({"interface": ifn, "ips": ", ".join(topo.interface_ips(name, ifn)) or "—", "peer": "—"})
    st.dataframe(rows, use_container_width=True, hide_index=True)

    if cstate != "running":
        st.info("Deploy the lab to see live interfaces, BGP neighbours and routes.")
        return
    if not node.is_router:
        _host_live(topo, node)
        return

    tabs = st.tabs(["Live interfaces", "BGP neighbours", "BGP routes", "RPKI"])
    with tabs[0]:
        r = docker_mgr.dexec(node.container, "ip", "-4", "addr", "show", router=name)
        if r.ok:
            st.dataframe([{"interface": k, "state": v["state"], "ips": ", ".join(v["ips"])}
                          for k, v in docker_mgr.parse_ip_addr(r.stdout).items()],
                         use_container_width=True, hide_index=True)
        else:
            st.error(r.output or r.summary())
    with tabs[1]:
        _safe_table(lambda: frr.bgp_summary(topo, name), "No BGP neighbours / not a BGP speaker.")
    with tabs[2]:
        _safe_table(lambda: frr.bgp_table(topo, name), "No BGP routes.")
    with tabs[3]:
        if name in lab.profile()["transit_routers"]:
            state = rpki.router_rtr_state(topo, name)
            st.markdown("RTR session: " + C.bool_chip(state["connected"], "connected", "not connected"),
                        unsafe_allow_html=True)
            st.code(state["raw"] or "(no output)", language="text")
            tbl = rpki.prefix_table(topo, name)
            if tbl:
                st.caption(f"{len(tbl)} VRPs held")
                st.dataframe(tbl, use_container_width=True, hide_index=True)
        else:
            st.caption("This router does not run RPKI (only the transit routers do).")


def _host_live(topo, node):
    st.markdown("**Live interfaces**")
    r = docker_mgr.dexec(node.container, "ip", "-4", "addr", "show", router=node.name)
    if r.ok:
        st.dataframe([{"interface": k, "state": v["state"], "ips": ", ".join(v["ips"])}
                      for k, v in docker_mgr.parse_ip_addr(r.stdout).items()],
                     use_container_width=True, hide_index=True)
    else:
        st.error(r.output or r.summary())
    st.caption("Hosts get their data-plane IPs from attacks/setup-hosts.sh.")


def _safe_table(fn, empty_msg):
    try:
        data = fn()
    except frr.VtyshError as e:
        st.error(f"vtysh error: {e}")
        return
    if data:
        st.dataframe(data, use_container_width=True, hide_index=True)
    else:
        st.caption(empty_msg)
