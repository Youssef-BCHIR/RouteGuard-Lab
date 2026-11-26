"""FRR inspection through `docker exec <router> vtysh -c ...` (allowlisted show commands).

JSON output is used where FRR provides it; every parser falls back to raw text
so a format difference is shown as such instead of being hidden.
"""
from __future__ import annotations

import ipaddress
import json
import re
from concurrent.futures import ThreadPoolExecutor

from .docker_mgr import dexec
from .runner import CmdResult
from .topology import FrrConfig, Topology, parse_frr_text

ROUTE_LINE = re.compile(r"[0-9.]+/[0-9]+ ")  # same heuristic as run-scenarios.sh (grep -cE)


class VtyshError(Exception):
    def __init__(self, res: CmdResult):
        self.res = res
        super().__init__(res.output or res.summary())


def vtysh(topo: Topology, router: str, *commands: str, timeout: float = 20,
          experiment: str | None = None) -> CmdResult:
    node = topo.nodes[router]  # KeyError for unknown routers: validated by caller
    args = []
    for c in commands:
        args += ["-c", c]
    return dexec(node.container, "vtysh", *args, timeout=timeout, component="frr", router=router,
                 experiment=experiment)


def vtysh_json(topo: Topology, router: str, command: str, timeout: float = 20):
    r = vtysh(topo, router, command, timeout=timeout)
    if not r.ok:
        raise VtyshError(r)
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError as e:
        raise VtyshError(CmdResult(r.argv, r.rc, r.stdout, f"invalid JSON from FRR: {e}", r.duration))


def parallel(fn, items, max_workers: int = 8):
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        return dict(zip(items, ex.map(fn, items)))


# --------------------------------------------------------------------------- BGP
def bgp_summary(topo: Topology, router: str) -> list[dict]:
    d = vtysh_json(topo, router, "show bgp ipv4 unicast summary json")
    af = d.get("ipv4Unicast", d)
    peers = []
    for ip, p in (af.get("peers") or {}).items():
        peers.append({
            "neighbor": ip,
            "remote_as": p.get("remoteAs"),
            "state": p.get("state"),
            "uptime": p.get("peerUptime"),
            "pfx_received": p.get("pfxRcd"),
            "pfx_sent": p.get("pfxSnt"),
            "msg_rcvd": p.get("msgRcvd"),
            "msg_sent": p.get("msgSent"),
            "description": p.get("desc") or p.get("description"),
            "idle_reason": p.get("lastResetDueTo") or p.get("idleReason"),
        })
    return peers


def _aspath(p: dict) -> str:
    a = p.get("aspath")
    if isinstance(a, dict):
        return a.get("string", "")
    return p.get("path", p.get("asPath", "")) or ""


def _nexthop(p: dict) -> str:
    nh = p.get("nexthops") or []
    if nh and isinstance(nh, list):
        return ", ".join(str(n.get("ip") or n.get("hostname") or "") for n in nh)
    return p.get("nextHop", "") or ""


def _is_best(p: dict) -> bool:
    b = p.get("bestpath")
    if isinstance(b, dict):
        return bool(b.get("overall"))
    return bool(b)


def bgp_table(topo: Topology, router: str) -> list[dict]:
    d = vtysh_json(topo, router, "show bgp ipv4 unicast json", timeout=40)
    rows = []
    for pfx, paths in (d.get("routes") or {}).items():
        if isinstance(paths, dict):
            paths = [paths]
        for p in paths:
            rows.append({
                "prefix": pfx,
                "best": _is_best(p),
                "valid": bool(p.get("valid")),
                "as_path": _aspath(p) or "<local>",
                "origin_as": origin_as(_aspath(p)),
                "next_hop": _nexthop(p),
                "from": p.get("peerId"),
                "path_from": p.get("pathFrom"),
                "local_pref": p.get("locPrf", p.get("localpref")),
                "metric": p.get("metric", p.get("med")),
                "weight": p.get("weight"),
                "origin": p.get("origin"),
            })
    return rows


def origin_as(path: str) -> int | None:
    toks = [t for t in (path or "").replace("{", " ").replace("}", " ").split() if t.isdigit()]
    return int(toks[-1]) if toks else None


def bgp_prefix(topo: Topology, router: str, target: str) -> dict:
    """Detail of the longest-prefix match for an IP or prefix, including best-path and RPKI state."""
    _validate_target(target)
    d = vtysh_json(topo, router, f"show bgp ipv4 unicast {target} json")
    paths = []
    for p in d.get("paths") or []:
        b = p.get("bestpath") or {}
        paths.append({
            "best": bool(b.get("overall")) if isinstance(b, dict) else bool(b),
            "selection_reason": b.get("selectionReason") if isinstance(b, dict) else None,
            "as_path": _aspath(p) or "<local>",
            "origin_as": origin_as(_aspath(p)),
            "next_hop": _nexthop(p),
            "peer": (p.get("peer") or {}).get("peerId"),
            "local_pref": p.get("locPrf", p.get("localpref")),
            "origin": p.get("origin"),
            "valid": p.get("valid"),
            "rpki": p.get("rpkiValidationState"),
            "communities": (p.get("community") or {}).get("string") if isinstance(p.get("community"), dict) else None,
            "path_from": "external" if (p.get("peer") or {}).get("type") == "external" else
                         (p.get("peer") or {}).get("type"),
        })
    return {"prefix": d.get("prefix"), "paths": paths, "raw": d}


def neighbor_routes(topo: Topology, router: str, neighbor: str, kind: str) -> tuple[list[dict], CmdResult]:
    """kind: received-routes (pre-policy, needs soft-reconfiguration inbound), routes (accepted), advertised-routes."""
    if kind not in {"received-routes", "routes", "advertised-routes"}:
        raise ValueError(kind)
    ipaddress.ip_address(neighbor)
    r = vtysh(topo, router, f"show bgp ipv4 unicast neighbors {neighbor} {kind} json", timeout=40)
    rows: list[dict] = []
    if r.ok:
        try:
            d = json.loads(r.stdout)
        except json.JSONDecodeError:
            d = None
        if isinstance(d, dict):
            table = d.get("receivedRoutes") or d.get("advertisedRoutes") or d.get("routes") or {}
            for pfx, v in table.items():
                for p in (v if isinstance(v, list) else [v]):
                    rows.append({"prefix": pfx, "as_path": _aspath(p) or "<local>",
                                 "origin_as": origin_as(_aspath(p)), "next_hop": _nexthop(p),
                                 "best": _is_best(p) if "bestpath" in p else None,
                                 "local_pref": p.get("locPrf"), "metric": p.get("metric")})
            return rows, r
    # text fallback
    rt = vtysh(topo, router, f"show bgp ipv4 unicast neighbors {neighbor} {kind}", timeout=40)
    for line in rt.stdout.splitlines():
        m = re.search(r"([0-9.]+/[0-9]+)\s+(\S+)\s+.*?\s((?:\d+\s)*)[ie?]\s*$", line)
        if m:
            path = m.group(3).strip()
            rows.append({"prefix": m.group(1), "as_path": path, "origin_as": origin_as(path),
                         "next_hop": m.group(2), "best": "*>" in line})
    return rows, rt


def ip_routes(topo: Topology, router: str) -> list[dict]:
    d = vtysh_json(topo, router, "show ip route json", timeout=30)
    rows = []
    for pfx, entries in d.items():
        for e in entries:
            rows.append({
                "prefix": pfx, "protocol": e.get("protocol"), "selected": e.get("selected", False),
                "installed": e.get("installed", False), "distance": e.get("distance"), "metric": e.get("metric"),
                "next_hops": ", ".join(
                    (n.get("ip") or ("directly connected" if n.get("directlyConnected") else "")) +
                    (f" ({n.get('interfaceName')})" if n.get("interfaceName") else "")
                    for n in e.get("nexthops") or []),
                "uptime": e.get("uptime"),
            })
    return rows


def ospf_neighbors(topo: Topology, router: str) -> list[dict]:
    d = vtysh_json(topo, router, "show ip ospf neighbor json")
    rows = []
    for nid, lst in (d.get("neighbors") or {}).items():
        for n in (lst if isinstance(lst, list) else [lst]):
            rows.append({"neighbor_id": nid, "state": n.get("nbrState") or n.get("state"),
                         "address": n.get("ifaceAddress") or n.get("address"),
                         "interface": n.get("ifaceName") or n.get("interfaceName"),
                         "uptime": n.get("upTime") or n.get("upTimeInMsec")})
    return rows


def running_config(topo: Topology, router: str) -> tuple[FrrConfig | None, CmdResult]:
    r = vtysh(topo, router, "show running-config")
    return (parse_frr_text(r.stdout) if r.ok else None), r


def frr_version(topo: Topology, router: str) -> str | None:
    r = vtysh(topo, router, "show version")
    m = re.search(r"FRRouting (\S+)", r.stdout)
    return m.group(1) if m else None


def count_route_lines(text: str) -> int:
    return sum(1 for line in text.splitlines() if ROUTE_LINE.search(line))


def _validate_target(t: str) -> None:
    if "/" in t:
        ipaddress.ip_network(t, strict=False)
    else:
        ipaddress.ip_address(t)
