"""Lab-level state and the project's own scripts (attack.sh, measure.sh, setup-hosts.sh)."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from . import clab, docker_mgr, frr, logstore
from .config import default_topology, profile, rel, script, topologies
from .runner import CmdResult, run
from .topology import Topology, load_topology


def topology(tid: str | None = None) -> Topology:
    t = next((x for x in topologies() if x["id"] == tid), None) if tid else None
    t = t or default_topology()
    return load_topology(t["path"])


# --------------------------------------------------------------------------- deployment state
@dataclass
class Deployment:
    state: str                     # running | partial | stopped | absent | docker-unavailable
    expected: list[str]
    containers: dict[str, dict]
    topo_file: str | None = None   # topology file the running lab was deployed from (container label)
    detail: str = ""
    running: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)


def deployment(topo: Topology) -> Deployment:
    d = docker_mgr.docker_status()
    expected = list(topo.nodes)
    if not d["daemon"]:
        return Deployment("docker-unavailable", expected, {}, detail=d.get("error") or "")
    cont = docker_mgr.lab_containers(topo.name)
    running = [n for n in expected if cont.get(n, {}).get("state") == "running"]
    missing = [n for n in expected if n not in cont]
    files = {c["labels"].get("clab-topo-file") for c in cont.values() if c["labels"].get("clab-topo-file")}
    topo_file = rel(files.pop()) if len(files) == 1 else (", ".join(sorted(files)) if files else None)
    if not cont:
        state = "absent"
    elif len(running) == len(expected):
        state = "running"
    elif not running:
        state = "stopped"
    else:
        state = "partial"
    return Deployment(state, expected, cont, topo_file, running=running, missing=missing)


# --------------------------------------------------------------------------- project scripts
def run_script(name: str, *args: str, timeout: float = 180, experiment: str | None = None,
               component: str = "attack") -> CmdResult:
    return run(["bash", str(script(name)), *args], timeout=timeout, component=component, mutating=True,
               experiment=experiment)


def attack_sh(cmd: str, *args: str, experiment: str | None = None, timeout: float = 180) -> CmdResult:
    return run_script("attack", cmd, *args, experiment=experiment, timeout=timeout,
                      component="rpki" if cmd.startswith("rtr") else "attack")


def setup_hosts(experiment: str | None = None) -> CmdResult:
    return run_script("setup_hosts", timeout=300, experiment=experiment, component="lab")


# --------------------------------------------------------------------------- measure.sh
@dataclass
class Measurement:
    target: str
    rows: list[dict]
    routers_hijacked: int | None
    routers_total: int | None
    ases_touched: int | None
    ases_total: int | None
    ases_list: str
    raw: str
    ok: bool
    error: str | None = None

    def as_dict(self) -> dict:
        return {k: getattr(self, k) for k in ("target", "rows", "routers_hijacked", "routers_total",
                                              "ases_touched", "ases_total", "ases_list", "ok", "error", "raw")}


def measure(target: str | None = None, attacker_asn: int | None = None,
            experiment: str | None = None) -> Measurement:
    """Runs the project's attacks/measure.sh and parses its table."""
    p = profile()
    target = target or p["victim"]["service_ip"]
    asn = str(attacker_asn or p["attacker"]["asn"])
    r = run(["bash", str(script("measure")), target, asn], timeout=90, component="measure",
            experiment=experiment)
    rows = []
    rh = rt = ah = at = None
    ases = ""
    for line in r.stdout.splitlines():
        if line.startswith("ROUTER") or line.startswith("-----") or not line.strip():
            continue
        m = re.match(r"routers hijacked\s*:\s*(\d+)\s*/\s*(\d+)", line)
        if m:
            rh, rt = int(m.group(1)), int(m.group(2))
            continue
        m = re.match(r"ASes touched\s*:\s*(\d+)\s*/\s*(\d+)\s*\(([^)]*)\)", line)
        if m:
            ah, at, ases = int(m.group(1)), int(m.group(2)), m.group(3).strip()
            continue
        hij = "HIJACKED" in line
        toks = line.replace("<== HIJACKED", "").split()
        if len(toks) >= 4:
            rows.append({"router": toks[0], "as": toks[1], "prefix": toks[2], "as_path": " ".join(toks[3:-1]),
                         "origin": toks[-1], "hijacked": hij})
    ok = r.ok and rh is not None
    err = None if ok else (r.output or r.summary())
    if not ok and "jq" in (r.stderr or ""):
        err = "measure.sh needs 'jq' on the host (sudo apt install jq). " + err
    return Measurement(target, rows, rh, rt, ah, at, ases, r.stdout, ok, err)


# --------------------------------------------------------------------------- traffic test
def traffic_test(topo: Topology, count: int = 10, target: str | None = None,
                 experiment: str | None = None) -> dict:
    """Same procedure as traffic() in attacks/run-scenarios.sh: capture ICMP echo requests on H-A and
    H-V while H-C pings the victim service IP, then count who actually received them."""
    p = profile()
    target = target or p["victim"]["service_ip"]
    count = max(1, min(int(count), 100))
    hv, ha, hc = (topo.nodes[p["victim"]["host"]], topo.nodes[p["attacker"]["host"]],
                  topo.nodes[p["observer"]["host"]])
    cap_secs = int(count * 0.5 + 6)
    res: dict = {"target": target, "count": count, "ok": False, "error": None}
    for h in (ha, hv):
        w = docker_mgr.dexec(h.container, "which", "tcpdump", component="traffic", experiment=experiment)
        if not w.ok:
            res["error"] = f"tcpdump missing on {h.name}: run setup-hosts.sh (it installs tcpdump)"
            return res
    for h in (ha, hv):
        docker_mgr.dexec(h.container, "sh", "-c",
                         f"timeout {cap_secs} tcpdump -lni eth1 'icmp[icmptype]=8' > /tmp/bgpgui_cap.txt 2>/dev/null",
                         detach=True, component="traffic", experiment=experiment)
    time.sleep(1.5)
    pr = docker_mgr.dexec(hc.container, "ping", "-c", str(count), "-i", "0.5", "-W", "1", target,
                          timeout=count + 15, component="traffic", experiment=experiment)
    time.sleep(max(1.0, cap_secs - count * 0.5 - 1.0))
    counts = {}
    for h in (ha, hv):
        c = docker_mgr.dexec(h.container, "sh", "-c", "grep -c 'echo request' /tmp/bgpgui_cap.txt || true",
                             component="traffic", experiment=experiment)
        try:
            counts[h.name] = int(c.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            counts[h.name] = None
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", pr.stdout)
    loss = re.search(r"([\d.]+)% packet loss", pr.stdout)
    rtt = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)", pr.stdout)
    res.update({
        "transmitted": int(m.group(1)) if m else None,
        "received": int(m.group(2)) if m else 0 if pr.rc == 1 else None,
        "loss_pct": float(loss.group(1)) if loss else None,
        "rtt_min": float(rtt.group(1)) if rtt else None,
        "rtt_avg": float(rtt.group(2)) if rtt else None,
        "rtt_max": float(rtt.group(3)) if rtt else None,
        "to_attacker": counts.get(ha.name),
        "to_victim": counts.get(hv.name),
        "attacker_host": ha.name,
        "victim_host": hv.name,
        "ping_output": pr.output,
        "ok": m is not None,
    })
    if not m:
        res["error"] = f"ping did not run: {pr.output or pr.summary()}"
    return res


# --------------------------------------------------------------------------- live A-R / policy state
ATTACK_SIGNATURES = {
    "subprefix": "network 198.51.100.0/25",
    "exact": "network 198.51.100.0/24",
}


def active_attack(topo: Topology) -> dict:
    """Classify what A-R is announcing, from its *running* config (not from what the GUI last did)."""
    p = profile()
    ar = p["attacker"]["router"]
    cfg, r = frr.running_config(topo, ar)
    if cfg is None:
        return {"state": "unknown", "detail": r.output or r.summary(), "ok": False}
    nets = set(cfg.networks)
    forge = "FORGE" in cfg.route_maps or any(n.get("route_map_out") == "FORGE" for n in cfg.neighbors.values())
    flood = sum(1 for s in cfg.static_routes if s.startswith("100."))
    victim = p["victim"]["prefix"]
    vnet = victim.rsplit("/", 1)[0]
    sub = f"{vnet}/25" in nets
    exact = victim in nets
    if flood and "static" in cfg.redistribute:
        state = "flood"
    elif forge and sub:
        state = "forged-sub"
    elif forge and exact:
        state = "forged"
    elif sub:
        state = "subprefix"
    elif exact:
        state = "exact"
    elif not nets and not cfg.redistribute:
        state = "clear"
    else:
        state = "other"
    return {"state": state, "networks": sorted(nets), "forged_path": forge, "flood_prefixes": flood,
            "redistribute": cfg.redistribute, "ok": True,
            "detail": f"networks={sorted(nets) or '-'}; FORGE route-map={'yes' if forge else 'no'}; "
                      f"flood statics={flood}"}


def inbound_policy(topo: Topology) -> dict[str, dict]:
    """For each transit router: inbound route-map on its eBGP session, running vs startup (like attack.sh)."""
    out = {}
    for r in profile()["transit_routers"]:
        node = topo.nodes.get(r)
        if not node or not node.frr:
            continue
        ebgp = [n for n in node.frr.neighbors.values() if n["remote_as"] not in (node.frr.asn, None)]
        running, res = frr.running_config(topo, r)
        for nb in ebgp:
            startup_map = nb["route_map_in"]
            run_map = running.neighbors.get(nb["ip"], {}).get("route_map_in") if running else None
            out[r] = {"neighbor": nb["ip"], "peer_as": nb["remote_as"], "startup_map": startup_map,
                      "running_map": run_map, "reachable": running is not None,
                      "applied": running is not None and run_map is not None and run_map == startup_map,
                      "max_prefix": nb.get("max_prefix"),
                      "error": None if running else (res.output or res.summary())}
    return out


def policy_mode(policy: dict[str, dict]) -> str:
    if not policy or not all(p["reachable"] for p in policy.values()):
        return "unknown"
    applied = [p["applied"] for p in policy.values()]
    if all(applied):
        return "on"
    if not any(p["running_map"] for p in policy.values()):
        return "off"
    return "mixed"


def wait_bgp(topo: Topology, timeout: float = 120, experiment: str | None = None,
             progress=None) -> tuple[bool, dict]:
    """Poll until every configured BGP neighbour of every router is Established."""
    t0 = time.monotonic()
    last: dict = {}
    while True:
        last = bgp_session_matrix(topo)
        total = sum(len(v["expected"]) for v in last.values())
        up = sum(v["established"] for v in last.values())
        if progress:
            progress(f"BGP sessions established: {up}/{total} ({time.monotonic() - t0:.0f}s)")
        if total and up == total:
            logstore.log("INFO", "bgp", f"all {total} BGP sessions established after "
                                        f"{time.monotonic() - t0:.0f}s", experiment=experiment)
            return True, last
        if time.monotonic() - t0 > timeout:
            logstore.log("WARNING", "bgp", f"only {up}/{total} BGP sessions established after {timeout:.0f}s",
                         experiment=experiment)
            return False, last
        time.sleep(4)


def bgp_session_matrix(topo: Topology) -> dict[str, dict]:
    def one(r):
        node = topo.nodes[r]
        expected = list(node.frr.neighbors)
        try:
            peers = {p["neighbor"]: p for p in frr.bgp_summary(topo, r)}
            err = None
        except frr.VtyshError as e:
            peers, err = {}, str(e)
        est = sum(1 for ip in expected if peers.get(ip, {}).get("state") == "Established")
        return {"expected": expected, "peers": peers, "established": est, "error": err}
    return frr.parallel(one, [n.name for n in topo.routers()])


def deploy_command(topo: Topology) -> str:
    return f"containerlab deploy -t {rel(topo.file)} --reconfigure"


__all__ = ["topology", "deployment", "attack_sh", "setup_hosts", "measure", "traffic_test", "active_attack",
           "inbound_policy", "policy_mode", "wait_bgp", "bgp_session_matrix", "clab"]
