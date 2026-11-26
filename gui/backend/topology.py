"""Parse the real Containerlab topology and FRR configs of the project.

Nothing here is hardcoded: nodes, links, interfaces, IPs, ASNs, neighbours,
route-maps and RPKI caches all come from topology/lab.clab.yml and the
configs/<router>/frr.conf files it bind-mounts.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from .config import profile, script


@dataclass
class FrrConfig:
    path: Path | None = None
    hostname: str | None = None
    asn: int | None = None
    router_id: str | None = None
    interfaces: dict[str, dict] = field(default_factory=dict)
    neighbors: dict[str, dict] = field(default_factory=dict)
    networks: list[str] = field(default_factory=list)
    redistribute: list[str] = field(default_factory=list)
    static_routes: list[str] = field(default_factory=list)
    route_maps: dict[str, list[dict]] = field(default_factory=dict)
    prefix_lists: dict[str, list[str]] = field(default_factory=dict)
    aspath_lists: dict[str, list[str]] = field(default_factory=dict)
    rpki_caches: list[dict] = field(default_factory=list)
    ospf: bool = False
    crlf: bool = False
    rpki_module: bool | None = None  # from the daemons file (-M rpki)


def parse_frr_text(text: str, path: Path | None = None) -> FrrConfig:
    cfg = FrrConfig(path=path, crlf="\r\n" in text)
    ctx = None          # "iface", "bgp", "ospf", "rmap", "rpki"
    af = False
    cur_if = cur_rm = None
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        s = line.strip()
        if not s or s.startswith("!"):
            continue
        t = s.split()
        if s == "exit-address-family":
            af = False
            continue
        if s == "exit" and not line.startswith(" "):
            ctx, af, cur_if, cur_rm = None, False, None, None
            continue
        if not line.startswith(" "):
            ctx, af = None, False
            if t[0] == "hostname" and len(t) > 1:
                cfg.hostname = t[1]
            elif t[0] == "interface" and len(t) > 1:
                ctx, cur_if = "iface", t[1]
                cfg.interfaces.setdefault(cur_if, {"ips": [], "ospf_area": None, "ospf_p2p": False})
            elif t[:2] == ["router", "bgp"] and len(t) > 2:
                ctx, cfg.asn = "bgp", int(t[2])
            elif t[:2] == ["router", "ospf"]:
                ctx, cfg.ospf = "ospf", True
            elif t[0] == "route-map" and len(t) >= 4:
                ctx, cur_rm = "rmap", {"name": t[1], "action": t[2], "seq": int(t[3]), "lines": []}
                cfg.route_maps.setdefault(t[1], []).append(cur_rm)
            elif t[0] == "rpki" and len(t) == 1:
                ctx = "rpki"
            elif t[:2] == ["ip", "route"] and len(t) >= 4:
                cfg.static_routes.append(f"{t[2]} {t[3]}")
            elif t[:2] == ["ip", "prefix-list"] and len(t) > 2:
                cfg.prefix_lists.setdefault(t[2], []).append(" ".join(t[3:]))
            elif t[:3] == ["bgp", "as-path", "access-list"] and len(t) > 3:
                cfg.aspath_lists.setdefault(t[3], []).append(" ".join(t[4:]))
            continue
        # indented line
        if ctx == "iface":
            if t[:2] == ["ip", "address"] and len(t) > 2:
                cfg.interfaces[cur_if]["ips"].append(t[2])
            elif t[:3] == ["ip", "ospf", "area"] and len(t) > 3:
                cfg.interfaces[cur_if]["ospf_area"] = t[3]
            elif t[:3] == ["ip", "ospf", "network"]:
                cfg.interfaces[cur_if]["ospf_p2p"] = "point-to-point" in t
        elif ctx == "bgp":
            if t[:2] == ["address-family", "ipv4"]:
                af = True
            elif t[:2] == ["bgp", "router-id"] and len(t) > 2:
                cfg.router_id = t[2]
            elif t[0] == "neighbor" and len(t) >= 3:
                n = cfg.neighbors.setdefault(t[1], {"ip": t[1], "remote_as": None, "update_source": None,
                                                    "route_map_in": None, "route_map_out": None,
                                                    "max_prefix": None, "soft_reconf": False,
                                                    "next_hop_self": False})
                if t[2] == "remote-as" and len(t) > 3:
                    n["remote_as"] = int(t[3]) if t[3].isdigit() else t[3]
                elif t[2] == "update-source" and len(t) > 3:
                    n["update_source"] = t[3]
                elif t[2] == "route-map" and len(t) > 4:
                    n["route_map_in" if t[4] == "in" else "route_map_out"] = t[3]
                elif t[2] == "maximum-prefix" and len(t) > 3:
                    n["max_prefix"] = int(t[3])
                elif t[2:4] == ["soft-reconfiguration", "inbound"]:
                    n["soft_reconf"] = True
                elif t[2] == "next-hop-self":
                    n["next_hop_self"] = True
            elif t[0] == "network" and len(t) > 1:
                cfg.networks.append(t[1])
            elif t[0] == "redistribute" and len(t) > 1:
                cfg.redistribute.append(t[1])
        elif ctx == "ospf":
            pass
        elif ctx == "rmap":
            cur_rm["lines"].append(s)
        elif ctx == "rpki":
            if t[:3] == ["rpki", "cache", "tcp"] and len(t) >= 5:
                cfg.rpki_caches.append({"host": t[3], "port": int(t[4]),
                                        "preference": int(t[6]) if len(t) > 6 else None})
    return cfg


def parse_frr(path: Path) -> FrrConfig:
    cfg = parse_frr_text(path.read_bytes().decode("utf-8", errors="replace"), path)
    daemons = path.parent / "daemons"
    if daemons.exists():
        txt = daemons.read_text(errors="replace")
        m = re.search(r'^bgpd_options="([^"]*)"', txt, re.M)
        cfg.rpki_module = bool(m and "-M rpki" in m.group(1))
    return cfg


@dataclass
class Node:
    name: str
    kind: str
    image: str
    container: str
    role: str = "unknown"
    binds: list[str] = field(default_factory=list)
    config_dir: Path | None = None
    frr: FrrConfig | None = None
    asn: int | None = None
    host_ips: dict[str, list[str]] = field(default_factory=dict)  # from setup-hosts.sh

    @property
    def is_router(self) -> bool:
        return self.frr is not None


@dataclass
class Link:
    a: str
    a_if: str
    b: str
    b_if: str


@dataclass
class Topology:
    name: str
    file: Path
    prefix: str
    mgmt: dict
    nodes: dict[str, Node]
    links: list[Link]
    warnings: list[str] = field(default_factory=list)
    crlf_files: list[Path] = field(default_factory=list)

    def routers(self) -> list[Node]:
        return [n for n in self.nodes.values() if n.is_router]

    def hosts(self) -> list[Node]:
        return [n for n in self.nodes.values() if not n.is_router]

    def node_by_container(self, cname: str) -> Node | None:
        for n in self.nodes.values():
            if n.container == cname:
                return n
        return None

    def links_of(self, node: str) -> list[tuple[str, str, str]]:
        """(local_if, peer_node, peer_if) for every link of node."""
        out = []
        for lk in self.links:
            if lk.a == node:
                out.append((lk.a_if, lk.b, lk.b_if))
            elif lk.b == node:
                out.append((lk.b_if, lk.a, lk.a_if))
        return out

    def interface_ips(self, node: str, ifname: str) -> list[str]:
        n = self.nodes[node]
        ips = []
        if n.frr and ifname in n.frr.interfaces:
            ips += n.frr.interfaces[ifname]["ips"]
        ips += n.host_ips.get(ifname, [])
        return ips


def _container_name(lab: str, prefix: str | None, node: str) -> str:
    # containerlab naming rules: default prefix "clab"; "" -> bare node; "__lab-name" -> lab-node
    if prefix is None:
        prefix = "clab"
    if prefix == "":
        return node
    if prefix == "__lab-name":
        return f"{lab}-{node}"
    return f"{prefix}-{lab}-{node}"


def parse_setup_hosts() -> dict[str, dict[str, list[str]]]:
    """Runtime addresses assigned by attacks/setup-hosts.sh (hosts and A-R eth2)."""
    out: dict[str, dict[str, list[str]]] = {}
    try:
        txt = script("setup_hosts").read_text(errors="replace")
    except (OSError, KeyError):
        return out
    for m in re.finditer(r"\$L-(\S+?) sh -c \"ip addr add (\S+) dev (\S+)", txt):
        out.setdefault(m.group(1), {}).setdefault(m.group(3), []).append(m.group(2))
    for m in re.finditer(r"\$L-(\S+?) vtysh .*?interface (\S+?)\".*?ip address (\S+?)\"", txt):
        out.setdefault(m.group(1), {}).setdefault(m.group(2), []).append(m.group(3))
    return out


def _has_crlf(path: Path) -> bool:
    try:
        return b"\r\n" in path.read_bytes()
    except OSError:
        return False


def _mtime_key(path: Path) -> float:
    try:
        mt = path.stat().st_mtime
        cfgs = path.parent.parent / "configs"
        if cfgs.is_dir():
            mt = max([mt] + [p.stat().st_mtime for p in cfgs.glob("*/*") if p.is_file()])
        return mt
    except OSError:
        return 0.0


def load_topology(path: Path) -> Topology:
    return _load_topology_cached(str(Path(path).resolve()), _mtime_key(Path(path)))


@lru_cache(maxsize=8)
def _load_topology_cached(path_s: str, _mt: float) -> Topology:
    path = Path(path_s)
    raw = path.read_bytes().decode("utf-8", errors="replace")
    doc = yaml.safe_load(raw)
    lab = doc["name"]
    prefix = doc.get("prefix")
    roles = profile().get("roles", {})
    topo_nodes = (doc.get("topology") or {}).get("nodes") or {}
    defaults = (doc.get("topology") or {}).get("defaults") or {}
    host_ips = parse_setup_hosts()
    nodes: dict[str, Node] = {}
    warnings: list[str] = []
    crlf: list[Path] = [path] if "\r\n" in raw else []
    for name, spec in topo_nodes.items():
        spec = spec or {}
        binds = spec.get("binds", defaults.get("binds", [])) or []
        n = Node(name=name, kind=spec.get("kind", defaults.get("kind", "")),
                 image=spec.get("image", defaults.get("image", "")),
                 container=_container_name(lab, prefix, name), role=roles.get(name, "unknown"), binds=binds,
                 host_ips=host_ips.get(name, {}))
        for b in binds:
            src, _, dst = b.partition(":")
            if dst.split(":")[0] == "/etc/frr":
                cdir = (path.parent / src).resolve()
                n.config_dir = cdir
                conf = cdir / "frr.conf"
                if conf.is_file():
                    n.frr = parse_frr(conf)
                    n.asn = n.frr.asn
                else:
                    warnings.append(f"{name}: bind {src} has no frr.conf")
                # CRLF in ANY bind-mounted FRR file breaks the container: the `daemons`
                # file with `bgpd=yes\r` stops bgpd from starting (no BGP sessions).
                if cdir.is_dir():
                    for fp in sorted(cdir.iterdir()):
                        if fp.is_file() and fp.suffix != ".sav" and _has_crlf(fp):
                            crlf.append(fp)
        # setup-hosts may also give a router an extra interface (A-R eth2)
        if n.frr:
            for ifname, ips in host_ips.get(name, {}).items():
                n.frr.interfaces.setdefault(ifname, {"ips": [], "ospf_area": None, "ospf_p2p": False})
            n.host_ips = {k: v for k, v in host_ips.get(name, {}).items()
                          if not (n.frr and n.frr.interfaces.get(k, {}).get("ips"))}
        nodes[name] = n
    links = []
    for lk in (doc.get("topology") or {}).get("links") or []:
        eps = lk.get("endpoints") or []
        if len(eps) == 2:
            (a, ai), (b, bi) = (e.split(":", 1) for e in eps)
            links.append(Link(a, ai, b, bi))
    # hosts take the ASN of the router they hang off
    for n in nodes.values():
        if n.asn is None:
            for lk in links:
                peer = lk.b if lk.a == n.name else lk.a if lk.b == n.name else None
                if peer and nodes.get(peer) and nodes[peer].asn:
                    n.asn = nodes[peer].asn
                    break
    for name in roles:
        if name not in nodes:
            warnings.append(f"lab_profile.yaml role for '{name}' but no such node in {path.name}")
    return Topology(lab, path, prefix if prefix is not None else "clab", doc.get("mgmt") or {}, nodes, links,
                    warnings, crlf)


def validate_profile(topo: Topology) -> list[tuple[str, bool, str]]:
    """Cross-check lab_profile.yaml against the real files. Returns (check, ok, detail)."""
    p = profile()
    out = []
    v = p["victim"]
    vr = topo.nodes.get(v["router"])
    out.append(("victim router exists", vr is not None and vr.is_router, v["router"]))
    if vr and vr.frr:
        out.append(("victim ASN matches frr.conf", vr.frr.asn == v["asn"], f"frr.conf: {vr.frr.asn}"))
        out.append(("victim announces its prefix", v["prefix"] in vr.frr.networks,
                    f"networks: {vr.frr.networks}"))
    a = p["attacker"]
    ar = topo.nodes.get(a["router"])
    out.append(("attacker router exists", ar is not None and ar.is_router, a["router"]))
    if ar and ar.frr:
        out.append(("attacker ASN matches frr.conf", ar.frr.asn == a["asn"], f"frr.conf: {ar.frr.asn}"))
    up = topo.nodes.get(a["upstream"])
    if up and up.frr:
        out.append((f"{a['upstream']} peers with attacker {a['session_ip']}", a["session_ip"] in up.frr.neighbors,
                    f"neighbors: {list(up.frr.neighbors)}"))
    o = p["observer"]
    cr = topo.nodes.get(o["router"])
    if cr and cr.frr:
        out.append(("observer ASN matches frr.conf", cr.frr.asn == o["asn"], f"frr.conf: {cr.frr.asn}"))
        out.append(("observer announces its prefix", o["prefix"] in cr.frr.networks, f"{cr.frr.networks}"))
    rp = p["rpki"]
    for r in p["transit_routers"]:
        n = topo.nodes.get(r)
        if not (n and n.frr):
            out.append((f"transit router {r} exists", False, "missing"))
            continue
        hosts = [(c["host"], c["port"]) for c in n.frr.rpki_caches]
        out.append((f"{r} RPKI cache = {rp['host']}:{rp['port']}", (rp["host"], rp["port"]) in hosts, f"{hosts}"))
        out.append((f"{r} bgpd loads the RPKI module (-M rpki)", bool(n.frr.rpki_module), "daemons file"))
    # attack.sh's EBGP map must match the configs
    try:
        txt = script("attack").read_text(errors="replace")
        m = re.search(r"declare -A EBGP=\(([^)]*)\)", txt)
        if m:
            for rr, ip in re.findall(r"\[(\S+?)\]=(\S+)", m.group(1)):
                n = topo.nodes.get(rr)
                ok = bool(n and n.frr and ip in n.frr.neighbors)
                out.append((f"attack.sh EBGP[{rr}]={ip} is a neighbor in frr.conf", ok, ""))
    except OSError:
        out.append(("attack.sh readable", False, ""))
    return out


def prefix_contains(outer: str, inner: str) -> bool:
    try:
        o = ipaddress.ip_network(outer, strict=False)
        i = ipaddress.ip_network(inner, strict=False)
        return i.version == o.version and i.subnet_of(o)
    except ValueError:
        return False
