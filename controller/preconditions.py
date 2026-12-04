"""Precondition checks (report sections 4.5 and 5.1).

A protected scenario is only meaningful if the infrastructure itself is healthy:
otherwise a failure of BGP/OSPF/RTR could be mistaken for a success of ROV. The
controller runs these checks before every scenario and, if one fails, the run
is stopped and recorded as INCONCLUSIVE (never scored as a success or failure).

Checks (report 5.1):

* containers running, eBGP / iBGP Established, OSPF adjacencies Full;
* (protected runs) RTR connected on T-V/T-A, the expected VRP
  198.51.100.0/24-24-AS65010 present, the legitimate /24 classified Valid;
* the legitimate /24 present and the client -> victim connectivity working
  *before* the attack;
* component clocks synchronised with the controller.

The "captures started" condition is checked by the scenario runner right after
it starts tcpdump (see :mod:`scenarios.scenarios`).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .lab import (EBGP_PEER, IBGP_PEERS, TRANSIT, VICTIM_AS, VICTIM_PREFIX, Lab)
from .model import RpkiState
from .rov import validate

MAX_CLOCK_SKEW_S = 1.5


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class PreconditionReport:
    checks: list[Check] = field(default_factory=list)

    def add(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append(Check(name, ok, detail))
        return ok

    @property
    def passed(self) -> bool:
        return all(c.ok for c in self.checks)

    def failures(self) -> list[Check]:
        return [c for c in self.checks if not c.ok]

    def to_dict(self) -> dict:
        return {"passed": self.passed,
                "checks": [{"name": c.name, "ok": c.ok, "detail": c.detail} for c in self.checks]}


def check_preconditions(lab: Lab, require_rpki: bool = False,
                        check_dataplane: bool = True) -> PreconditionReport:
    """Verify the lab is ready. ``require_rpki`` adds the RPKI/VRP checks."""
    rep = PreconditionReport()

    if not rep.add("lab running", lab.up(), "containers up and bgpd answering"):
        return rep

    # eBGP sessions at the transit borders
    for r in TRANSIT:
        peer, _as = EBGP_PEER[r]
        est = lab.neighbor_established(r, peer)
        rep.add(f"eBGP {r}<->{peer}", est, "Established" if est else "not Established")

    # iBGP full mesh inside the transit
    for r in TRANSIT:
        for peer in IBGP_PEERS[r]:
            est = lab.neighbor_established(r, peer)
            rep.add(f"iBGP {r}->{peer}", est, "Established" if est else "not Established")

    # OSPF adjacencies of the transit
    for r in TRANSIT:
        full = lab.ospf_neighbors_full(r)
        rep.add(f"OSPF {r}", full, "all neighbours Full" if full else "not all Full")

    # synchronised clocks (all timestamps of a run are compared with each other)
    skew = lab.clock_skew()
    rep.add("clocks synchronised", skew <= MAX_CLOCK_SKEW_S, f"max skew {skew} s")

    # legitimate /24 present at the client router
    legit = lab.table_route("C-R", VICTIM_PREFIX)
    rep.add("legit /24 at client", legit is not None,
            f"path {legit.as_path_str()}" if legit else "198.51.100.0/24 missing on C-R")

    if require_rpki:
        for r in ("T-V", "T-A"):
            conn = lab.rpki_connected(r)
            rep.add(f"RTR {r}", conn, "cache connected" if conn else "cache NOT connected")
        vrps = lab.vrp_table("T-A")
        has = any(v.prefix == VICTIM_PREFIX and v.asn == VICTIM_AS and v.max_length == 24
                  for v in vrps)
        rep.add("VRP present", has,
                f"{VICTIM_PREFIX} AS{VICTIM_AS} maxLength 24" if has else "expected VRP missing")

        # the legitimate /24 must be present and Valid on T-V
        route = lab.table_route("T-V", VICTIM_PREFIX)
        if route is None:
            rep.add("legit /24 Valid", False, "not in T-V table")
        else:
            state = route.rpki_state
            if state is RpkiState.NOTFOUND and vrps:
                state = validate(route, vrps)
            rep.add("legit /24 Valid", state is RpkiState.VALID,
                    f"state={state.value}, path={route.as_path_str()}")

    if check_dataplane:
        from measurement.probe import run_probe
        p = run_probe(lab, count=3, interval=0.3)
        rep.add("client -> victim before attack", p.reached == "victim",
                f"reached={p.reached or 'nobody'}, loss {p.loss_pct}%")

    return rep
