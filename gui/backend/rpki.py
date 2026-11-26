"""RPKI / ROV integration for the project's StayRTR-based implementation.

The project serves static ROA datasets (rpki/roas.json and the variants in
results/roa-variants/) to the FRR routers over the RTR protocol, using a
StayRTR container started by `attacks/attack.sh rtr-start`. There is no Krill
or Routinator in use here, so this module reports StayRTR honestly; the backend
stays modular so a real validator could be added later.
"""
from __future__ import annotations

import ipaddress
import json
import time
from dataclasses import dataclass
from pathlib import Path

from . import docker_mgr, frr, lab, logstore
from .config import PROJECT_ROOT, profile, project_path, rel
from .runner import operation
from .topology import Topology


# --------------------------------------------------------------------------- ROA datasets
@dataclass
class Vrp:
    prefix: str
    max_length: int
    asn: str

    @property
    def asn_int(self) -> int | None:
        s = str(self.asn).upper().removeprefix("AS")
        return int(s) if s.isdigit() else None


def load_dataset(path: Path) -> list[Vrp]:
    doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    roas = doc.get("roas", doc) if isinstance(doc, dict) else doc
    out = []
    for r in roas:
        pfx = r.get("prefix")
        out.append(Vrp(pfx, int(r.get("maxLength", pfx.split("/")[1] if pfx else 0)), r.get("asn")))
    return out


def datasets() -> list[dict]:
    """Every ROA dataset shipped with the project (default + variants)."""
    p = profile()["rpki"]
    seen: set[Path] = set()
    out = []
    for d in p["dataset_dirs"]:
        base = project_path(d)
        if not base.is_dir():
            continue
        for f in sorted(base.glob("*.json")):
            rp = f.resolve()
            if rp in seen:
                continue
            seen.add(rp)
            try:
                vrps = load_dataset(f)
                err = None
            except (json.JSONDecodeError, OSError, KeyError) as e:
                vrps, err = [], str(e)
            out.append({
                "id": rel(f), "name": f.name, "dir": rel(f.parent), "path": f,
                "is_default": rp == project_path(profile()["rpki"]["default_dataset"]).resolve(),
                "vrps": vrps, "error": err,
                "note": _variant_note(f.name),
            })
    return out


def _variant_note(name: str) -> str | None:
    return {
        "maxlen25.json": "Deliberately loose: maxLength 25 lets a /25 pass ROV as Valid.",
        "wrongasn.json": "Deliberately wrong owner (AS65099): the victim's own /24 becomes Invalid.",
        "noroa.json": "Victim prefix has no ROA: sub-prefix hijack is NotFound, not Invalid.",
    }.get(name)


def default_dataset() -> dict:
    for d in datasets():
        if d["is_default"]:
            return d
    return datasets()[0]


def validate_origin(vrps: list[Vrp], prefix: str, origin_asn: int) -> str:
    """RFC 6811 route-origin validation: Valid / Invalid / NotFound."""
    try:
        net = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return "Unknown"
    covering = False
    for v in vrps:
        try:
            roa_net = ipaddress.ip_network(v.prefix, strict=False)
        except ValueError:
            continue
        if net.version != roa_net.version or not net.subnet_of(roa_net):
            continue
        covering = True
        if net.prefixlen <= v.max_length and v.asn_int == origin_asn:
            return "Valid"
    return "Invalid" if covering else "NotFound"


# --------------------------------------------------------------------------- RTR cache (StayRTR)
def rtr_container_status() -> dict:
    p = profile()["rpki"]
    name = p["container"]
    info = docker_mgr.container(name)
    out = {"container": name, "running": False, "image": None, "started": None, "endpoint": f"{p['host']}:{p['port']}",
           "dataset_mounted": None, "status": "stopped"}
    if not info:
        return out
    state = info.get("State", {})
    out["running"] = state.get("Running", False)
    out["status"] = "running" if out["running"] else state.get("Status", "stopped")
    out["started"] = state.get("StartedAt")
    out["image"] = (info.get("Config") or {}).get("Image")
    for m in info.get("Mounts", []):
        if m.get("Destination") == "/rpki":
            out["dataset_mounted"] = m.get("Source")
    args = (info.get("Args") or [])
    if "-cache" in args:
        try:
            out["cache_arg"] = args[args.index("-cache") + 1]
        except IndexError:
            pass
    return out


def router_rtr_state(topo: Topology, router: str) -> dict:
    """RPKI cache-connection state as the FRR router sees it."""
    r = frr.vtysh(topo, router, "show rpki cache-connection")
    connected = "connected" in r.stdout.lower() and "not" not in r.stdout.lower().split("connected")[0][-6:]
    return {"router": router, "connected": "(connected)" in r.stdout or "Connected" in r.stdout,
            "raw": r.output, "ok": r.ok}


def prefix_table(topo: Topology, router: str) -> list[dict]:
    """VRPs the router currently holds (show rpki prefix-table)."""
    r = frr.vtysh(topo, router, "show rpki prefix-table json")
    rows: list[dict] = []
    if r.ok:
        try:
            d = json.loads(r.stdout)
            for entry in (d.get("prefixTable") or d.get("prefixes") or []):
                rows.append({"prefix": entry.get("prefix"), "max_length": entry.get("maxLength") or entry.get("maxlen"),
                             "asn": entry.get("asn"), "source": entry.get("source")})
            if rows or isinstance(d, dict):
                return rows
        except json.JSONDecodeError:
            pass
    rt = frr.vtysh(topo, router, "show rpki prefix-table")
    for line in rt.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and "/" in parts[0]:
            maxlen = parts[1] if "-" not in parts[0] else parts[0].split("-")[-1]
            rows.append({"prefix": parts[0], "max_length": parts[1] if parts[1].isdigit() else None,
                         "asn": next((x for x in parts if x.upper().startswith("AS")), None), "raw": line.strip()})
    return rows


def rtr_start(dataset_path: str | Path | None = None, *, experiment: str | None = None) -> dict:
    """Start/refresh the StayRTR cache via attacks/attack.sh rtr-start [file]."""
    args = []
    if dataset_path:
        p = project_path(str(Path(dataset_path).relative_to(PROJECT_ROOT))) if Path(dataset_path).is_absolute() \
            else project_path(str(dataset_path))
        if not p.is_file():
            raise ValueError(f"dataset not found in project: {dataset_path}")
        args = [str(p)]
    with operation("rtr-start", experiment=experiment):
        res = lab.attack_sh("rtr-start", *args, experiment=experiment, timeout=120)
        logstore.log("INFO" if res.ok else "ERROR", "rpki", f"rtr-start {args}: {res.summary()}",
                     experiment=experiment)
        time.sleep(2)
        return {"ok": res.ok, "output": res.output, "dataset": rel(args[0]) if args else
                rel(profile()["rpki"]["default_dataset"]), "container": rtr_container_status()}


def rtr_stop(*, experiment: str | None = None) -> dict:
    with operation("rtr-stop", experiment=experiment):
        res = lab.attack_sh("rtr-stop", experiment=experiment, timeout=60)
        logstore.log("INFO" if res.ok else "ERROR", "rpki", f"rtr-stop: {res.summary()}", experiment=experiment)
        return {"ok": res.ok, "output": res.output}


def rtr_reset(topo: Topology, experiment: str | None = None) -> dict:
    """Force routers to reconnect to the RTR cache (attack.sh does this inside rtr-start)."""
    results = {}
    with operation("rpki reset", experiment=experiment):
        for r in profile()["transit_routers"]:
            res = frr.vtysh(topo, r, "clear bgp ipv4 unicast * soft in")  # soft refresh after reset
            results[r] = res.ok
    return {"ok": all(results.values()), "routers": results}


def status_overview(topo: Topology) -> dict:
    """Everything the RPKI page needs: container, per-router RTR session, VRP counts."""
    rtr = rtr_container_status()

    def one(r):
        state = router_rtr_state(topo, r)
        tbl = prefix_table(topo, r) if state["connected"] else []
        return {"connected": state["connected"], "vrp_count": len(tbl), "raw": state["raw"]}

    routers = frr.parallel(one, profile()["transit_routers"])
    return {"container": rtr, "routers": routers, "endpoint": rtr["endpoint"]}


def rov_validation_table(topo: Topology, router: str, dataset: dict | None = None) -> list[dict]:
    """Cross-check the routes the upstream received from the attacker against the active ROAs."""
    p = profile()
    sess_ip = p["attacker"]["session_ip"]
    recv, _ = frr.neighbor_routes(topo, router, sess_ip, "received-routes")
    acc_pfx = {r["prefix"] for r in frr.neighbor_routes(topo, router, sess_ip, "routes")[0]}
    vrps = dataset["vrps"] if dataset else default_dataset()["vrps"]
    rows = []
    for r in recv:
        state = validate_origin(vrps, r["prefix"], r["origin_as"]) if r.get("origin_as") else "n/a"
        rows.append({"prefix": r["prefix"], "origin_as": r.get("origin_as"), "as_path": r.get("as_path"),
                     "rov": state, "accepted": r["prefix"] in acc_pfx})
    return rows
