"""Route Origin Validation algorithm (report section 4.3).

This is the reference implementation of the pseudocode in the report. It is
pure Python so it can be unit-tested on its own (``tests/test_rov.py``) and it
documents exactly what the routers are expected to decide. The live routers run
the same logic inside FRR; this module is the specification they are checked
against.

    function validate(route, vrp_set):
        origin = origin_as(route.AS_PATH)
        covering = []
        for vrp in vrp_set:
            if vrp.prefix covers route.prefix:
                covering.append(vrp)
                if origin == vrp.ASN and length(route.prefix) <= vrp.maxLength:
                    return VALID
        if covering is empty:
            return NOTFOUND
        return INVALID
"""
from __future__ import annotations

from .model import ROA, VRP, RouteBGP, RpkiState, network


def validate(route: RouteBGP, vrps: list[VRP]) -> RpkiState:
    """Classify a BGP route against the local set of VRPs.

    Returns VALID, INVALID or NOTFOUND following RFC 6811 / report section 4.3.
    """
    origin = route.origin_asn
    length = network(route.prefix).prefixlen
    covering = False
    for vrp in vrps:
        if vrp.covers(route.prefix):
            covering = True
            if origin == vrp.asn and length <= vrp.max_length:
                return RpkiState.VALID
    if not covering:
        return RpkiState.NOTFOUND
    return RpkiState.INVALID


def explain(route: RouteBGP, vrps: list[VRP]) -> str:
    """Human-readable reason for the state, for logs and the GUI."""
    state = validate(route, vrps)
    origin = route.origin_asn
    length = network(route.prefix).prefixlen
    covering = [v for v in vrps if v.covers(route.prefix)]
    if state is RpkiState.NOTFOUND:
        return f"no VRP covers {route.prefix}: NotFound (not proven legitimate)"
    if state is RpkiState.VALID:
        v = next(v for v in covering if origin == v.asn and length <= v.max_length)
        return (f"{route.prefix} origin AS{origin} matches VRP "
                f"{v.prefix} maxLength {v.max_length} AS{v.asn}: Valid")
    reasons = []
    if all(origin != v.asn for v in covering):
        reasons.append(f"origin AS{origin} is not authorised "
                       f"(allowed: {', '.join('AS%d' % v.asn for v in covering)})")
    if any(origin == v.asn for v in covering) and all(
            length > v.max_length for v in covering if origin == v.asn):
        mls = [v.max_length for v in covering if origin == v.asn]
        reasons.append(f"/{length} exceeds maxLength {max(mls)}")
    return f"{route.prefix}: Invalid - " + "; ".join(reasons or ["no matching VRP"])


def vrps_from_roas(roas: list[ROA]) -> list[VRP]:
    return [r.to_vrp() for r in roas]
