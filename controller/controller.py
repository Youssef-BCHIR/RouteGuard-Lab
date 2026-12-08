"""Scenario controller (report section 4.4).

A light Python orchestration layer. It does not replace FRR: it drives the lab
through the documented operations, checks preconditions, collects evidence and
ties every result to a unique run id. The method names and inputs/outputs match
the "Fonction logique" table of the report.
"""
from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import time
from datetime import datetime
from pathlib import Path

from . import attacks, policy
from .lab import (ATTACKER_AS, EBGP_PEER, ROUTERS, TRANSIT, VICTIM_IP, VICTIM_PREFIX, Lab)
from .model import RouteBGP, RovMode, RpkiState, RunRecord
from .preconditions import PreconditionReport, check_preconditions
from .rov import validate
from .runner import LocalRunner

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"


class Controller:
    def __init__(self, lab: Lab | None = None) -> None:
        self.lab = lab or Lab(LocalRunner())

    # --------------------------------------------------- deploy_lab(topology)
    def deploy_lab(self) -> dict:
        """Deploy the topology with ``lab.sh deploy`` (stops RPKI first, strips CRLF,
        configures the hosts, waits for BGP), then start the HTTP test services."""
        res = self.lab.r.run(["bash", str(ROOT / "lab.sh"), "deploy"], timeout=600)
        if self.lab.up():
            self.lab.host_ip_setup()
        return {"ok": res.ok and self.lab.up(), "output": (res.stdout + res.stderr)[-3000:]}

    def destroy_lab(self) -> dict:
        res = self.lab.r.run(["bash", str(ROOT / "lab.sh"), "destroy"], timeout=300)
        return {"ok": res.ok, "output": (res.stdout + res.stderr)[-2000:]}

    # ----------------------------------------------- check_preconditions()
    def check_preconditions(self, require_rpki: bool = False) -> PreconditionReport:
        return check_preconditions(self.lab, require_rpki=require_rpki)

    # --------------------------------------------- set_rov_mode(router, mode)
    def set_rov_mode(self, mode: RovMode | str) -> RovMode:
        return policy.set_rov_mode(self.lab, RovMode(mode))

    def current_mode(self) -> RovMode:
        return policy.current_mode(self.lab)

    def start_rpki(self) -> dict:
        """Start Krill + Routinator and publish the ROAs (``rpki/rpki.sh up``)."""
        res = self.lab.r.run(["bash", str(ROOT / "rpki" / "rpki.sh"), "up"], timeout=420)
        return {"ok": res.ok, "output": (res.stdout + res.stderr)[-3000:]}

    def secure(self, wait_vrp: float = 60.0) -> dict:
        """Start RPKI if needed, load the ROV route-map library on the transit
        routers (mode A by default) and wait for the VRPs to arrive over RTR."""
        out = {"ok": True}
        if not self.lab.rpki_up():
            out["rpki"] = self.start_rpki()
            if not out["rpki"]["ok"]:
                return {"ok": False, **out}
        for r in TRANSIT:
            self.lab.load_file(r, "/etc/frr/secure.conf")
        got_vrp = self.lab.wait_for(lambda: bool(self.lab.vrp_table("T-A")),
                                    timeout=wait_vrp, interval=2.0)
        self.lab.soft_in()
        out.update(vrps_loaded=got_vrp, mode=policy.current_mode(self.lab).value)
        return out

    def unsecure(self) -> dict:
        """No protection at all: ROV filtering off AND origin validation off."""
        mode = policy.set_rov_mode(self.lab, RovMode.DISABLED)
        policy.set_validation(self.lab, False)
        return {"ok": True, "mode": mode.value, "validation": "off"}

    def set_validation(self, on: bool) -> bool:
        if on and not self.lab.rpki_up():
            self.start_rpki()
        return policy.set_validation(self.lab, on)

    def rpki_secured(self) -> bool:
        return policy.rpki_secured(self.lab)

    @staticmethod
    def config_revision() -> str:
        """Configuration revision of a run (report ENF-03): git commit + a hash of
        the router configs, topology and ROAs actually used."""
        h = hashlib.sha256()
        for f in sorted([*(ROOT / "configs").rglob("*.conf"),
                         ROOT / "topology" / "lab.clab.yml", ROOT / "rpki" / "roas.json"]):
            if f.exists():
                h.update(f.read_bytes().replace(b"\r\n", b"\n"))
        try:
            commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                                    capture_output=True, text=True, timeout=5).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            commit = ""
        return f"{commit or 'nogit'}+cfg-{h.hexdigest()[:10]}"

    # --------------------------------------- announce/withdraw_prefix(router, prefix)
    def announce_prefix(self, attack: str) -> dict:
        atk = attacks.launch(self.lab, attack)
        return {"ok": True, "prefix": atk.prefix, "attack": atk.key,
                "timestamp": time.time(), "expected_state": atk.expected_state}

    def withdraw_prefix(self, attack: str | None = None) -> dict:
        attacks.withdraw(self.lab, attack)
        return {"ok": True, "timestamp": time.time()}

    # ------------------------------------- read_route_state(router, prefix)
    def read_route_state(self, router: str, prefix: str) -> dict:
        """Report the route for ``prefix`` as *received from this router's eBGP
        neighbour* (the attacker-facing view), with its RPKI state and whether
        it was accepted into the RIB. Falls back to the table's best path."""
        peer = EBGP_PEER.get(router, (None,))[0]
        vrps = self.lab.vrp_table(router)
        received = self.lab.received_route(router, peer, prefix) if peer else None
        in_table = self.lab.table_route(router, prefix)
        route = received or in_table or RouteBGP(prefix=prefix)
        # the state FRR itself assigned (RTR-fed VRP table); reference algorithm as fallback
        frr_state = self.lab.frr_rpki_state(router, peer, prefix) if peer else None
        state = frr_state or route.rpki_state
        if frr_state is None and route.as_path and vrps:
            state = validate(route, vrps)
        accepted = bool(peer and self.lab.accepted_from(router, peer, prefix))
        return {
            "router": router, "prefix": prefix, "from_neighbor": peer,
            "origin_asn": route.origin_asn, "as_path": route.as_path_str(),
            "rpki_state": state.value,
            "rpki_state_source": "FRR" if frr_state else "reference algorithm",
            "received_from_neighbor": received is not None,
            "accepted_into_rib": accepted,
            "in_table": in_table is not None,
            "dropped_by_rov": bool(received is not None and not accepted),
        }

    # ------------------------------------------------------- run_probe(...)
    def run_probe(self, destination: str = VICTIM_IP, count: int = 5):
        from measurement.probe import run_probe
        return run_probe(self.lab, destination=destination, count=count)

    # ------------------------------------------------- sample_resources(...)
    def sample_resources(self, containers: list[str] | None = None, duration: float = 6.0):
        from measurement.resources import sample_resources
        from measurement.resources import DEFAULT_CONTAINERS
        return sample_resources(self.lab, containers or DEFAULT_CONTAINERS, duration)

    # ---------------------------------------------- route table snapshot
    def route_snapshot(self) -> dict[str, list[dict]]:
        out = {}
        for r in ROUTERS:
            route = self.lab.installed_route_to(r, VICTIM_IP)
            out[r] = [] if route is None else [{
                "prefix": route.prefix, "as_path": route.as_path_str(),
                "rpki_state": route.rpki_state.value, "to_attacker": ATTACKER_AS in route.as_path}]
        return out

    # ---------------------------------------------- export_run(run_id, records)
    def export_run(self, record: RunRecord) -> dict:
        RESULTS.mkdir(exist_ok=True)
        base = RESULTS / record.run_id
        (base.with_suffix(".json")).write_text(
            json.dumps(record.to_dict(), indent=2), encoding="utf-8")
        # a flat CSV of the probes for quick plotting
        if record.probes:
            with (base.with_name(record.run_id + "-probes.csv")).open("w", newline="") as f:
                w = csv.writer(f)
                w.writerow(["source", "destination", "sent", "received", "loss_pct",
                            "rtt_avg_ms", "reached"])
                for p in record.probes:
                    w.writerow([p["source"], p["destination"], p["sent"], p["received"],
                                p["loss_pct"], p.get("rtt_avg_ms"), p.get("reached")])
        if record.resources:
            with (base.with_name(record.run_id + "-resources.csv")).open("w", newline="") as f:
                w = csv.writer(f)
                w.writerow(["container", "timestamp", "cpu_pct", "mem_bytes"])
                for s in record.resources:
                    w.writerow([s["container"], s["timestamp"], s["cpu_pct"], s["mem_bytes"]])
        return {"ok": True, "dir": str(RESULTS), "run_id": record.run_id}

    # ----------------------------------------------------------- utilities
    @staticmethod
    def new_run_id(scenario: str) -> str:
        return f"{scenario}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"

    def state(self) -> dict:
        """Compact live state for the GUI."""
        if not self.lab.up():
            return {"lab": "down", "attack": "off", "protection": "off", "validation": "off",
                    "rov_mode": "disabled", "rpki": "up" if self.lab.rpki_up() else "down"}
        running_attack = None
        run_ar = self.lab.vtysh("A-R", "show running-config").out
        spoofed = "route-map SPOOF-OUT out" in run_ar
        for key, atk in attacks.ATTACKS.items():
            if f"network {atk.prefix}" in run_ar and (atk.spoof_origin is not None) == spoofed:
                running_attack = key
                break
        secured = policy.rpki_secured(self.lab)
        mode = policy.current_mode(self.lab) if secured else RovMode.DISABLED
        return {
            "lab": "up",
            "attack": running_attack or "off",
            "attack_prefix": attacks.ATTACKS[running_attack].prefix if running_attack else "",
            "protection": "on" if mode is not RovMode.DISABLED else "off",
            "rov_mode": mode.value,
            "rpki_loaded": secured,
            "validation": "on" if secured else "off",
            "rpki": "up" if self.lab.rpki_up() else "down",
            "path": " ".join(self.lab.fib_path()),
        }
