"""Startup dependency checks and live lab health (every status comes from a real check)."""
from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass

from . import clab, docker_mgr, frr, lab, rpki
from .config import (PROJECT_ROOT, allowed_scripts, is_wsl, on_windows_mount, profile, rel, script,
                     topologies)
from .topology import load_topology, validate_profile

GREEN, RED, ORANGE, GREY = "ok", "fail", "warn", "na"


@dataclass
class Check:
    name: str
    status: str
    detail: str = ""
    fix: str = ""


def preflight() -> list[Check]:
    """Dependencies and project files needed before the lab can run."""
    out: list[Check] = []

    out.append(Check("Python", GREEN, f"{sys.version.split()[0]}"))

    d = docker_mgr.docker_status()
    if not d["cli"]:
        out.append(Check("Docker CLI", RED, d["error"] or "not found", "Install Docker; run the GUI where docker is on PATH."))
    elif d["daemon"]:
        out.append(Check("Docker daemon", GREEN, f"server {d['server_version']}, client {d['client_version']}"))
    else:
        out.append(Check("Docker daemon", RED, d["error"] or "not reachable",
                         "Start Docker (WSL: `sudo service docker start` or Docker Desktop integration)."))

    c = clab.containerlab_status()
    if c["installed"]:
        out.append(Check("Containerlab", GREEN if not c["error"] else ORANGE,
                         f"{c['version']} ({c['path']})" + (f" - {c['error']}" if c["error"] else "")))
    else:
        out.append(Check("Containerlab", RED, c["error"], "Install from https://containerlab.dev/install/ (needs Linux/WSL)."))

    out.append(Check("jq (for measure.sh)", GREEN if shutil.which("jq") else ORANGE,
                     shutil.which("jq") or "not found",
                     "" if shutil.which("jq") else "sudo apt install jq - measure.sh parses vtysh JSON with it."))

    # project files
    missing = [rel(s) for s in allowed_scripts() if not s.exists()]
    out.append(Check("Attack / measure scripts", GREEN if not missing else RED,
                     "all present" if not missing else f"missing: {missing}"))
    for t in topologies():
        if t.get("optional") and not t["exists"]:
            out.append(Check(f"Topology: {t['label']}", GREY, f"{t['file']} not in this folder (optional variant)",
                             "Add the Projet-BGP-main/ folder to enable the 'filters only' experiments."))
        else:
            out.append(Check(f"Topology: {t['label']}", GREEN if t["exists"] else RED, rel(t["path"])))

    ds = rpki.datasets()
    out.append(Check("ROA datasets", GREEN if ds else RED,
                     f"{len(ds)} found: " + ", ".join(x["name"] for x in ds)))

    # environment warnings
    if is_wsl():
        out.append(Check("Runtime environment", GREEN, "running inside WSL (recommended)"))
    elif os.name == "nt":
        out.append(Check("Runtime environment", RED, "running on native Windows",
                         "Containerlab needs Linux. Run this GUI inside WSL/Linux where the lab lives."))
    else:
        out.append(Check("Runtime environment", GREEN, "Linux"))
    if on_windows_mount():
        out.append(Check("Project location", ORANGE, f"on a Windows mount ({PROJECT_ROOT})",
                         "The README recommends a copy in the Linux filesystem (~/Projet-BGP), not /mnt/c."))

    # CRLF check on configs (README pitfall)
    crlf = []
    for t in topologies():
        if t["exists"]:
            try:
                crlf += [rel(p) for p in load_topology(t["path"]).crlf_files]
            except Exception:
                pass
    crlf = sorted(set(crlf))
    out.append(Check("Config line endings (CRLF)", GREEN if not crlf else ORANGE,
                     "all LF" if not crlf else f"{len(crlf)} file(s) have CRLF: {crlf[:4]}{'...' if len(crlf) > 4 else ''}",
                     "" if not crlf else "FRR needs LF. Convert with dos2unix or `git config core.autocrlf false` and re-checkout."))
    return out


def profile_consistency(tid: str | None = None) -> list[Check]:
    """Cross-check lab_profile.yaml against the real topology + configs."""
    out = []
    try:
        topo = lab.topology(tid)
    except Exception as e:
        return [Check("Load topology", RED, str(e))]
    for name, ok, detail in validate_profile(topo):
        out.append(Check(name, GREEN if ok else ORANGE, detail))
    for w in topo.warnings:
        out.append(Check("Topology warning", ORANGE, w))
    return out


def lab_health(tid: str | None = None) -> dict:
    """Live health snapshot for the dashboard. Every field is a real check."""
    topo = lab.topology(tid)
    dep = lab.deployment(topo)
    health: dict = {"topology": topo.name, "topo_file": rel(topo.file), "deployment": dep.__dict__,
                    "deployed_from": dep.topo_file}
    if dep.state != "running":
        health["summary"] = dep.state
        return health
    sessions = lab.bgp_session_matrix(topo)
    total = sum(len(v["expected"]) for v in sessions.values())
    up = sum(v["established"] for v in sessions.values())
    health["bgp"] = {"sessions": sessions, "established": up, "total": total}
    try:
        health["ospf"] = {r: frr.ospf_neighbors(topo, r) for r in profile()["transit_routers"]}
    except frr.VtyshError as e:
        health["ospf_error"] = str(e)
    health["attack"] = lab.active_attack(topo)
    policy = lab.inbound_policy(topo)
    health["policy"] = {"detail": policy, "mode": lab.policy_mode(policy)}
    health["rpki"] = rpki.rtr_container_status()
    health["stats"] = docker_mgr.stats([n.container for n in topo.routers()])
    health["summary"] = "running"
    return health
