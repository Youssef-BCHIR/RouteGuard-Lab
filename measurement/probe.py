"""Data-plane probes (report sections 4.4 and 5.5).

``run_probe`` sends ICMP echoes from the client H-C to the shared service
address and, at the same time, watches H-V and H-A to see *which* server
actually receives them - the lab's central question: victim or attacker?
"""
from __future__ import annotations

import re
import time

from controller.lab import VICTIM_IP, Lab
from controller.model import ProbeResult

_STATS = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received")
_RTT = re.compile(r"time[=<]([\d.]+)")


def run_probe(lab: Lab, source: str = "H-C", destination: str = VICTIM_IP,
              count: int = 5, interval: float = 0.5, detect_server: bool = True) -> ProbeResult:
    """Ping ``destination`` from ``source`` and record loss, RTT and who answered.

    *Who answered* is read from the kernel ICMP counters (``/proc/net/snmp``
    InEchos) on both candidate servers, so no capture tool is needed. If the
    counters are unavailable the real forwarding path (``fib_path``) is used.
    """
    res = ProbeResult(source=source, destination=destination, timestamp=time.time())

    before = {h: _in_echos(lab, h) for h in ("H-V", "H-A")} if detect_server else {}

    out = lab.docker_exec_sh(
        source, f"ping -c {count} -i {interval} -W 1 {destination} 2>&1 || true")
    m = _STATS.search(out)
    if m:
        res.sent, res.received = int(m.group(1)), int(m.group(2))
    else:
        res.sent = count
    res.rtts_ms = [float(x) for x in _RTT.findall(out)]

    if detect_server:
        hv = _in_echos(lab, "H-V") - before["H-V"]
        ha = _in_echos(lab, "H-A") - before["H-A"]
        if ha > 0 and ha >= hv:
            res.reached = "attacker"
        elif hv > 0:
            res.reached = "victim"
        else:                                   # counters unreadable -> use the forwarding path
            path = lab.fib_path(destination)
            res.reached = ("attacker" if path and path[-1] == "H-A"
                           else "victim" if path and path[-1] == "H-V" else "")
    return res


def _in_echos(lab: Lab, host: str) -> int:
    """ICMP 'InEchos' counter of a host (echo requests it received)."""
    out = lab.docker_exec_sh(
        host,
        "awk '/^Icmp:/{h=$0; getline v} END{split(h,H);split(v,V);"
        "for(i in H) if(H[i]==\"InEchos\") print V[i]}' /proc/net/snmp 2>/dev/null || echo 0")
    try:
        return int(out.strip().split()[-1]) if out.strip() else 0
    except (ValueError, IndexError):
        return 0


def quick_reach(lab: Lab, destination: str = VICTIM_IP) -> str:
    """Fast single-shot: does the client reach the victim or the attacker?"""
    return run_probe(lab, count=3, interval=0.3).reached


def traceroute(lab: Lab, source: str = "H-C", destination: str = VICTIM_IP, max_hops: int = 8) -> str:
    out = lab.docker_exec_sh(
        source, f"traceroute -n -m {max_hops} -w 1 {destination} 2>&1 || "
                f"tracepath -n -m {max_hops} {destination} 2>&1 || echo 'no traceroute tool'")
    return out.strip()
