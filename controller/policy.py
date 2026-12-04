"""ROV policy management (report sections 4.1.1, 4.3.1 and 4.4).

The report defines three import policies that must be switched at run time:

* ``disabled``        - validation only, no filtering (used for the T1 hijack);
* ``ingress_reject``  - *mode A*: T-A drops RPKI-Invalid routes at the eBGP entry;
* ``ovs_downstream``  - *mode B*: T-A keeps the Invalid route, tags it with the
  RFC 8097 Origin Validation State extended community, sends it over iBGP, and
  T-C rejects it before exporting to the client.

The route-map *library* (ROV-IN / ROV-OVS / OVS-IN, the SANE-IN prefix guard)
is loaded once on each transit router from ``configs/<router>/secure.conf``.
This module only (de)attaches those maps to the right neighbours, so a single
call cleanly moves the whole lab from one mode to another.
"""
from __future__ import annotations

from .lab import EBGP_PEER, IBGP_PEERS, ROUTINATOR_IP, RTR_PORT, TRANSIT, TRANSIT_AS, Lab
from .model import RovMode


def _af(lab: Lab, router: str, *lines: str) -> None:
    lab.configure(router, f"router bgp {TRANSIT_AS}", "address-family ipv4 unicast",
                  *lines, "exit-address-family", "exit")


def _detach_all(lab: Lab) -> None:
    """Remove every ROV attachment so a mode can be applied from a clean slate."""
    for r in TRANSIT:
        peer = EBGP_PEER[r][0]
        _af(lab, r,
            f"no neighbor {peer} route-map ROV-IN in",
            f"no neighbor {peer} route-map ROV-OVS in")
        for ibgp in IBGP_PEERS[r]:
            _af(lab, r,
                f"no neighbor {ibgp} route-map OVS-IN in",
                f"no neighbor {ibgp} send-community extended rpki")


def set_rov_mode(lab: Lab, mode: RovMode) -> RovMode:
    """Apply one of the three ROV policies to the transit AS. Returns the mode."""
    mode = RovMode(mode)
    _detach_all(lab)

    if mode is RovMode.DISABLED:
        pass  # sessions keep no ROV map: routes are accepted whatever their state

    elif mode is RovMode.INGRESS_REJECT:                         # mode A
        for r in TRANSIT:
            peer = EBGP_PEER[r][0]
            _af(lab, r, f"neighbor {peer} route-map ROV-IN in")

    elif mode is RovMode.OVS_DOWNSTREAM:                         # mode B
        # T-A classifies but KEEPS the Invalid route, then advertises it over iBGP
        # carrying its RFC 8097 Origin Validation State extended community.
        _af(lab, "T-A", f"neighbor {EBGP_PEER['T-A'][0]} route-map ROV-OVS in")
        for ibgp in IBGP_PEERS["T-A"]:
            _af(lab, "T-A", f"neighbor {ibgp} send-community extended rpki")
        # Every other transit router rejects on the received OVS before it can
        # install the Invalid route in its RIB/FIB (T-C before export to the
        # client, T-V so the hijack cannot leak through its data plane).
        for router in ("T-V", "T-C"):
            for ibgp in IBGP_PEERS[router]:
                _af(lab, router, f"neighbor {ibgp} route-map OVS-IN in")
        # T-V still rejects at ingress on its own eBGP session (victim side is Valid)
        _af(lab, "T-V", f"neighbor {EBGP_PEER['T-V'][0]} route-map ROV-IN in")

    lab.soft_in()
    return mode


def current_mode(lab: Lab) -> RovMode:
    """Read back which ROV policy is currently attached (best effort)."""
    run_a = lab.vtysh("T-A", "show running-config").out
    peer_a = EBGP_PEER["T-A"][0]
    if f"neighbor {peer_a} route-map ROV-OVS in" in run_a:
        return RovMode.OVS_DOWNSTREAM
    if f"neighbor {peer_a} route-map ROV-IN in" in run_a:
        return RovMode.INGRESS_REJECT
    # a transit router with an ingress map but T-A open -> still a mode-A style lab
    run_v = lab.vtysh("T-V", "show running-config").out
    if f"neighbor {EBGP_PEER['T-V'][0]} route-map ROV-IN in" in run_v:
        return RovMode.INGRESS_REJECT
    return RovMode.DISABLED


def rpki_secured(lab: Lab) -> bool:
    """True when the transit routers are connected to the RPKI cache (validation on)."""
    return "rpki cache tcp" in lab.vtysh("T-A", "show running-config").out


def set_validation(lab: Lab, on: bool, wait: float = 45.0) -> bool:
    """Turn route origin *validation* on or off on the transit routers.

    Off = the routers drop their RTR session to Routinator: no VRP, every route
    is NotFound. This is the "validation and filtering disabled" configuration of
    scenario T1 and of the GUI's "Aucune" protection. On = reconnect and wait
    for the VRPs. Returns True when the requested state is reached.
    """
    line = f"rpki cache tcp {ROUTINATOR_IP} {RTR_PORT} preference 1"
    for r in TRANSIT:
        lab.configure(r, "rpki", line if on else f"no {line}", "exit")
    if on:
        ok = lab.wait_for(lambda: bool(lab.vrp_table("T-A")), timeout=wait, interval=2.0)
    else:
        ok = not rpki_secured(lab)
    lab.soft_in()
    return ok
