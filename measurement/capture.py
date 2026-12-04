"""Timed PCAP captures on the lab links (report sections 3.4, 5.1 and 5.4).

Captures run with tcpdump inside the routers (installed with ``apk`` on first
use, no host privileges needed). They are started *before* the attack is
announced and copied out at the end of the run to ``captures/``, named with the
run id so that every PCAP can be tied to the run's JSON/CSV:

    captures/<run_id>-attacker.pcap   A-R <-> T-A   BGP of the hijack (TCP/179)
    captures/<run_id>-ibgp.pcap       T-A <-> T-C   iBGP, carries the OVS (TCP/179)
    captures/<run_id>-client.pcap     T-C <-> C-R   what is exported to the client + probes
    captures/<run_id>-rtr.pcap        T-A <-> Routinator   RTR / VRP sync (TCP/323)
"""
from __future__ import annotations

import time
from pathlib import Path

from controller.lab import LAB, Lab

ROOT = Path(__file__).resolve().parent.parent
CAPTURE_DIR = ROOT / "captures"

# name -> (router, interface, tcpdump filter)
LINKS = {
    "attacker": ("T-A", "eth1", "tcp port 179"),
    "ibgp": ("T-A", "eth3", "tcp port 179"),
    "client": ("T-C", "eth1", "tcp port 179 or icmp or tcp port 80"),
    "rtr": ("T-A", "eth0", "tcp port 323"),
}


class CaptureSet:
    """Start tcpdump on several links, then stop and collect the pcap files."""

    def __init__(self, lab: Lab, run_id: str, links: list[str] | None = None) -> None:
        self.lab = lab
        self.run_id = run_id
        self.links = links or list(LINKS)
        self.started: list[tuple[str, str, str]] = []
        self.errors: list[str] = []

    def start(self) -> bool:
        """Start every capture. Returns True when all of them are running."""
        CAPTURE_DIR.mkdir(exist_ok=True)
        routers = sorted({LINKS[n][0] for n in self.links})
        tools = self.lab.ensure_tools(routers)
        for name in self.links:
            router, iface, flt = LINKS[name]
            if not tools.get(router):
                self.errors.append(f"tcpdump unavailable on {router}")
                continue
            remote = f"/tmp/{self.run_id}-{name}.pcap"
            self.lab.docker_exec_sh(
                router, f"tcpdump -U -s 0 -ni {iface} -w {remote} '{flt}' >/dev/null 2>&1",
                detach=True)
            self.started.append((name, router, remote))
        time.sleep(1.0)       # let tcpdump open the interfaces before the attack
        return self.running()

    def running(self) -> bool:
        if not self.started:
            return False
        for _, router, remote in self.started:
            out = self.lab.docker_exec_sh(router, f"pgrep -f '[t]cpdump .*{remote}' >/dev/null && echo yes")
            if out.strip() != "yes":
                return False
        return True

    def stop_and_collect(self) -> list[str]:
        files = []
        for _, router, remote in self.started:
            self.lab.docker_exec_sh(router, f"pkill -INT -f '[t]cpdump .*{remote}' 2>/dev/null || true")
        time.sleep(0.5)
        for name, router, remote in self.started:
            local = CAPTURE_DIR / f"{self.run_id}-{name}.pcap"
            self.lab.r.run(["docker", "cp", f"{LAB}-{router}:{remote}", str(local)])
            self.lab.docker_exec_sh(router, f"rm -f {remote}")
            if local.exists():
                files.append(str(local.relative_to(ROOT)).replace("\\", "/"))
        return files
