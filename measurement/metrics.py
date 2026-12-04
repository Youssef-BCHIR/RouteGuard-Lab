"""Timing and routing metrics (report section 5.5).

Delays are measured against t_update, the moment the attack announcement is
injected. Each helper polls the lab and returns the elapsed seconds (or None if
the event was not observed inside the window).
"""
from __future__ import annotations

import time

from controller.lab import EBGP_PEER, Lab, VICTIM_IP, VICTIM_PREFIX
from controller.model import RpkiState, aggregate
from controller.rov import validate


def _poll(predicate, t0: float, timeout: float, interval: float = 0.4):
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return round(time.time() - t0, 3)
        time.sleep(interval)
    return None


def detection_delay(lab: Lab, prefix: str, t_update: float, timeout: float = 20.0):
    """Time until T-A classifies the attacker's route as Invalid."""
    peer = EBGP_PEER["T-A"][0]

    def seen():
        route = lab.received_route("T-A", peer, prefix)
        if route is None:
            return False
        vrps = lab.vrp_table("T-A")
        return validate(route, vrps) is RpkiState.INVALID if vrps else False

    return _poll(seen, t_update, timeout)


def filtering_delay(lab: Lab, prefix: str, t_update: float, timeout: float = 25.0):
    """Time until the attacker's route is absent from the client router C-R."""
    return _poll(lambda: lab.table_route("C-R", prefix) is None, t_update, timeout)


def mitigation_delay(lab: Lab, t_update: float, timeout: float = 30.0):
    """Time until the client's best route to the victim is the legitimate /24."""
    def ok():
        route = lab.best_route_to("C-R", VICTIM_IP)
        return route is not None and route.prefix == VICTIM_PREFIX
    return _poll(ok, t_update, timeout)


def convergence_time(lab: Lab, probe_prefix: str, t_event: float, stable_for: float = 3.0,
                     timeout: float = 30.0):
    """Time to a BGP table that stays unchanged for ``stable_for`` seconds on C-R."""
    end = time.time() + timeout
    last, stable_since = None, None
    while time.time() < end:
        snap = lab.vtysh("C-R", "show bgp ipv4 unicast json").out
        now = time.time()
        if snap == last:
            if stable_since and now - stable_since >= stable_for:
                return round(stable_since - t_event, 3)
        else:
            last, stable_since = snap, now
        time.sleep(0.5)
    return None


def route_state_counts(lab: Lab, router: str = "T-A") -> dict:
    """Count Valid / Invalid / NotFound received routes at a router."""
    peer = EBGP_PEER.get(router, (None,))[0]
    counts = {"valid": 0, "invalid": 0, "notfound": 0}
    if not peer:
        return counts
    vrps = lab.vrp_table(router)
    for route in lab.received_routes(router, peer):
        state = validate(route, vrps) if vrps else RpkiState.NOTFOUND
        counts[state.value] += 1
    return counts


__all__ = ["detection_delay", "filtering_delay", "mitigation_delay", "convergence_time",
           "route_state_counts", "aggregate"]
