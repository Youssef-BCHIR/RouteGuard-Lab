"""Docker CLI integration (read-only except through the project scripts)."""
from __future__ import annotations

import json
import re

from .runner import CmdResult, run


def docker_status() -> dict:
    r = run(["docker", "version", "--format", "{{json .}}"], timeout=15, component="docker")
    info: dict = {"cli": r.error is None or "not found" not in (r.error or ""), "daemon": False,
                  "client_version": None, "server_version": None, "error": None}
    if r.error and "not found" in r.error:
        info["cli"] = False
        info["error"] = "docker CLI not found in PATH"
        return info
    try:
        doc = json.loads(r.stdout.strip().splitlines()[0]) if r.stdout.strip() else {}
    except (json.JSONDecodeError, IndexError):
        doc = {}
    info["client_version"] = (doc.get("Client") or {}).get("Version")
    srv = doc.get("Server") or {}
    info["server_version"] = srv.get("Version") if srv else None
    info["daemon"] = bool(r.ok and info["server_version"])
    if not info["daemon"]:
        err = r.stderr.strip() or r.summary()
        if "permission denied" in err.lower():
            err += "  -> add your user to the 'docker' group (sudo usermod -aG docker $USER), then log in again"
        info["error"] = err
    return info


def _labels(s: str) -> dict:
    out = {}
    for part in (s or "").split(","):
        k, _, v = part.partition("=")
        if k:
            out[k] = v
    return out


def lab_containers(lab_name: str) -> dict[str, dict]:
    """Containers created by containerlab for this lab, keyed by node name."""
    r = run(["docker", "ps", "-a", "--filter", f"label=containerlab={lab_name}", "--format", "{{json .}}"],
            timeout=15, component="docker")
    out: dict[str, dict] = {}
    if not r.ok:
        return out
    for line in r.stdout.splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        labels = _labels(d.get("Labels", ""))
        node = labels.get("clab-node-name") or d.get("Names")
        out[node] = {"name": d.get("Names"), "state": d.get("State"), "status": d.get("Status"),
                     "image": d.get("Image"), "id": d.get("ID"), "labels": labels}
    return out


def container(name: str) -> dict | None:
    r = run(["docker", "inspect", name], timeout=15, component="docker")
    if not r.ok:
        return None
    try:
        return json.loads(r.stdout)[0]
    except (json.JSONDecodeError, IndexError):
        return None


def stats(names: list[str] | None = None) -> dict[str, dict]:
    r = run(["docker", "stats", "--no-stream", "--format", "{{json .}}"], timeout=40, component="docker")
    out = {}
    if not r.ok:
        return out
    for line in r.stdout.splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        if names and d.get("Name") not in names:
            continue
        mem = (d.get("MemUsage") or "").split(" / ")[0]
        out[d.get("Name")] = {"cpu": d.get("CPUPerc"), "mem": mem, "mem_mib": parse_mem_mib(mem),
                              "cpu_pct": _pct(d.get("CPUPerc"))}
    return out


def _pct(s: str | None) -> float | None:
    try:
        return float((s or "").rstrip("%"))
    except ValueError:
        return None


def parse_mem_mib(s: str) -> float | None:
    m = re.match(r"([\d.]+)\s*([KMGT]i?B|B)", s or "")
    if not m:
        return None
    v, u = float(m.group(1)), m.group(2)
    f = {"B": 1 / 1048576, "KiB": 1 / 1024, "KB": 1 / 1024, "MiB": 1, "MB": 1, "GiB": 1024, "GB": 1024,
         "TiB": 1048576, "TB": 1048576}.get(u, 1)
    return round(v * f, 2)


def logs(name: str, tail: int = 300) -> CmdResult:
    return run(["docker", "logs", "--tail", str(int(tail)), "--timestamps", name], timeout=20, component="docker")


def images() -> list[str]:
    r = run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"], timeout=20, component="docker")
    return r.stdout.split() if r.ok else []


def dexec(container_name: str, *args: str, timeout: float = 20, component: str = "router",
          router: str | None = None, experiment: str | None = None, detach: bool = False) -> CmdResult:
    argv = ["docker", "exec"] + (["-d"] if detach else []) + [container_name, *args]
    return run(argv, timeout=timeout, component=component, router=router, experiment=experiment)


def parse_ip_addr(text: str) -> dict[str, dict]:
    """Parse `ip -4 addr show` (busybox or iproute2) -> {ifname: {state, ips}}."""
    out: dict[str, dict] = {}
    cur = None
    for line in text.splitlines():
        m = re.match(r"^\d+:\s+([^:@\s]+)(@\S+)?:\s+<([^>]*)>.*?(state (\S+))?", line)
        if m:
            cur = m.group(1)
            flags = m.group(3).split(",")
            out[cur] = {"flags": flags, "state": m.group(5) or ("UP" if "UP" in flags else "DOWN"), "ips": []}
            continue
        m = re.match(r"^\s+inet (\S+)", line)
        if m and cur:
            out[cur]["ips"].append(m.group(1))
    return out


def parse_ip_link(text: str) -> dict[str, dict]:
    out = {}
    for line in text.splitlines():
        m = re.match(r"^\d+:\s+([^:@\s]+)(@\S+)?:\s+<([^>]*)>.*?state (\S+)", line)
        if m:
            out[m.group(1)] = {"flags": m.group(3).split(","), "state": m.group(4)}
    return out
