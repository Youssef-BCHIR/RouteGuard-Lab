"""Scenario catalogue built from attacks/attack.sh, plus post-run BGP verification.

Only the commands that really exist in attack.sh are offered. Descriptions are
quoted from attacks/README.md and the attack.sh header. "measured" values are
what the project recorded in results/README.md (2026-11-25), not live data.

After a scenario runs, the live BGP state is inspected and reported at five
separate levels so a successful script is never mistaken for a successful
hijack: script ran / prefix announced / propagated / accepted after policy /
data-plane impact.
"""
from __future__ import annotations

import re
import time

from . import frr, lab, logstore
from .config import profile, script
from .runner import operation
from .topology import Topology

CATALOG = [
    {"id": "subprefix", "name": "Sub-prefix (more-specific) hijack",
     "announce": "198.51.100.0/25", "forged_path": False, "probe": "service_ip",
     "description": "attack.sh subprefix: A-R announces 198.51.100.0/25. Longest-prefix match pulls traffic "
                    "for that range toward AS65030.",
     "expected": "Trusting BGP: project measured 5/5 routers, 3/3 ASes. Blocked by the prefix-list (le 24) "
                 "and, with RTR running, as RPKI Invalid."},
    {"id": "exact", "name": "Exact-prefix hijack (MOAS)",
     "announce": "198.51.100.0/24", "forged_path": False, "probe": "probe_exact_ip",
     "description": "attack.sh exact: A-R announces the exact 198.51.100.0/24 (Multiple-Origin-AS).",
     "expected": "Trusting BGP: project measured 1/5 (T-A). Prefix-list alone does not stop it; ROV marks "
                 "it Invalid."},
    {"id": "forged", "name": "Forged-origin /24",
     "announce": "198.51.100.0/24", "forged_path": True, "probe": "probe_exact_ip",
     "description": "attack.sh forged: /24 with AS path '65030 65010' (route-map FORGE), so the origin appears "
                    "to be the victim AS.",
     "expected": "ROV reports Valid (origin matches the ROA); it only loses on AS-path length. The CUST-IN "
                 "AS-path filter rejects it."},
    {"id": "forged-sub", "name": "Forged-origin /25",
     "announce": "198.51.100.0/25", "forged_path": True, "probe": "service_ip",
     "description": "attack.sh forged-sub: /25 with the forged path '65030 65010'.",
     "expected": "Invalid with ROA maxLength 24; Valid with the misconfigured maxLength-25 variant (project "
                 "measured 4/5). Rejected by CUST-IN filters."},
    {"id": "flood", "name": "Prefix flood (max-prefix / load test)",
     "announce": "N bogus /24s (100.64.0.0/24 ...)", "forged_path": False, "probe": None, "param": "N",
     "description": "attack.sh flood [N]: A-R redistributes N static /24s to test maximum-prefix and CPU/RAM.",
     "expected": "Trusting BGP: all accepted (project measured 1000). CUST-IN: maximum-prefix 5 shuts the "
                 "session (Idle (PfxCt)); recovery needs Withdraw then Reset session."},
]


def available_commands() -> set[str]:
    txt = script("attack").read_text(errors="replace")
    body = txt.split('case "$1" in', 1)[-1]
    cmds: set[str] = set()
    for m in re.finditer(r"^\s{2}([a-z|-]+)\)", body, re.M):
        cmds |= set(m.group(1).split("|"))
    return cmds


def catalog() -> list[dict]:
    cmds = available_commands()
    p = profile()
    out = []
    for a in CATALOG:
        a = dict(a)
        a["available"] = a["id"] in cmds
        a["attacker"] = p["attacker"]["router"]
        a["attacker_asn"] = p["attacker"]["asn"]
        a["victim_prefix"] = p["victim"]["prefix"]
        a["probe_ip"] = p["victim"].get(a["probe"]) if a.get("probe") else None
        a["prerequisites"] = ["lab deployed, BGP established", "A-R reachable via vtysh",
                              "measure.sh needs jq on the host"]
        out.append(a)
    return out


def get(attack_id: str) -> dict:
    for a in catalog():
        if a["id"] == attack_id:
            return a
    raise KeyError(attack_id)


def launch(topo: Topology, attack_id: str, *, flood_n: int = 1000, settle: float = 8,
           experiment: str | None = None, progress=None, lock: bool = True) -> dict:
    a = get(attack_id)
    if not a["available"]:
        raise ValueError(f"'{attack_id}' is not implemented in attacks/attack.sh")
    if attack_id == "flood" and not 1 <= int(flood_n) <= 5000:
        raise ValueError("flood N must be between 1 and 5000")
    args = [str(int(flood_n))] if attack_id == "flood" else []

    def _do():
        t0 = time.time()
        if progress:
            progress(f"running attacks/attack.sh {attack_id} {' '.join(args)}")
        res = lab.attack_sh(attack_id, *args, experiment=experiment, timeout=300)
        logstore.log("INFO" if res.ok else "ERROR", "attack", f"ran {attack_id}: {res.summary()}",
                     router=a["attacker"], experiment=experiment)
        if progress:
            progress(f"waiting {settle:.0f}s for propagation")
        time.sleep(settle)
        ev = evaluate(topo, attack_id, experiment=experiment, progress=progress)
        ev["script"] = {"ok": res.ok and "done:" in res.stdout, "rc": res.rc, "output": res.output,
                        "duration": round(res.duration, 2)}
        ev["launched_at"] = t0
        ev["flood_n"] = int(flood_n) if attack_id == "flood" else None
        return ev

    if lock:
        with operation(f"scenario {attack_id}", experiment=experiment):
            return _do()
    return _do()


def withdraw(topo: Topology, *, experiment: str | None = None, lock: bool = True) -> dict:
    def _do():
        res = lab.attack_sh("clear", experiment=experiment)
        time.sleep(3)
        st = lab.active_attack(topo)
        return {"ok": res.ok and st.get("state") == "clear", "script": res.as_dict(), "state": st}
    if lock:
        with operation("clear (withdraw)", experiment=experiment):
            return _do()
    return _do()


def reset_attacker_session(topo: Topology, experiment: str | None = None) -> dict:
    """Documented recovery after a max-prefix shutdown (attacks/README.md)."""
    p = profile()
    with operation("reset attacker BGP session", experiment=experiment):
        r = frr.vtysh(topo, p["attacker"]["upstream"],
                      f"clear bgp ipv4 unicast {p['attacker']['session_ip']}", experiment=experiment)
        logstore.log("INFO" if r.ok else "ERROR", "attack",
                     f"session reset on {p['attacker']['upstream']}: {r.summary()}",
                     router=p["attacker"]["upstream"], experiment=experiment)
        return {"ok": r.ok, "output": r.output}


def evaluate(topo: Topology, attack_id: str | None, *, experiment: str | None = None, progress=None) -> dict:
    """Inspect live BGP state for the announced prefix(es) and grade the five levels."""
    p = profile()
    ar, up, sess_ip = p["attacker"]["router"], p["attacker"]["upstream"], p["attacker"]["session_ip"]
    a = get(attack_id) if attack_id else None
    is_flood = attack_id == "flood"
    target_pfx = None if (not a or is_flood) else a["announce"]
    out: dict = {"attack": attack_id, "target_prefix": target_pfx}

    out["attacker_state"] = lab.active_attack(topo)

    if progress:
        progress(f"reading routes received vs accepted on {up}")
    recv, rr = frr.neighbor_routes(topo, up, sess_ip, "received-routes")
    acc, ar_r = frr.neighbor_routes(topo, up, sess_ip, "routes")
    out["received_count"] = len(recv)
    out["accepted_count"] = len(acc)
    out["received_sample"] = recv[:20]
    out["accepted_sample"] = acc[:20]
    out["soft_reconfiguration_note"] = (None if rr.ok and recv
                                        else "received-routes needs 'soft-reconfiguration inbound' on "
                                             f"{up} toward {sess_ip} (attack.sh/status enables it)")

    # session state (flood may shut it down)
    try:
        peers = {s["neighbor"]: s for s in frr.bgp_summary(topo, up)}
        out["session"] = peers.get(sess_ip, {})
    except frr.VtyshError as e:
        out["session"] = {"error": str(e)}

    # propagation + impact across measured routers
    probe = a["probe_ip"] if a and a.get("probe") else p["victim"]["service_ip"]
    meas = lab.measure(target=probe, experiment=experiment)
    out["measurement"] = meas.as_dict()

    # RPKI state of the target prefix as seen by the upstream
    rpki_states = {}
    if target_pfx:
        try:
            det = frr.bgp_prefix(topo, up, target_pfx)
            for path in det["paths"]:
                if path.get("rpki"):
                    rpki_states[path["as_path"]] = path["rpki"]
            out["upstream_paths"] = det["paths"]
        except frr.VtyshError as e:
            out["upstream_paths_error"] = str(e)
    out["rpki_states"] = rpki_states

    announced = (target_pfx in {r["prefix"] for r in recv}) if target_pfx else out["received_count"] > 0
    accepted = (target_pfx in {r["prefix"] for r in acc}) if target_pfx else out["accepted_count"] > 0
    propagated = bool(meas.routers_hijacked) if meas.ok else None

    out["levels"] = {
        "announced": {"ok": announced,
                      "detail": f"{target_pfx} seen in received-routes on {up}" if target_pfx
                                else f"{out['received_count']} prefixes received from A-R"},
        "accepted": {"ok": accepted,
                     "detail": f"accepted after inbound policy: {accepted}" if target_pfx
                               else f"{out['accepted_count']} accepted after policy"},
        "propagated": {"ok": propagated,
                       "detail": (f"{meas.routers_hijacked}/{meas.routers_total} routers, "
                                  f"{meas.ases_touched}/{meas.ases_total} ASes with AS{a['attacker_asn'] if a else ''} "
                                  f"in best path" if meas.ok else (meas.error or "measure unavailable"))},
    }
    out["hijack_confirmed"] = bool(propagated)
    return out


def _grade(ev: dict) -> str:
    if not ev.get("script", {}).get("ok", True):
        return "script-failed"
    if ev.get("hijack_confirmed"):
        return "hijack-succeeded"
    if ev.get("levels", {}).get("accepted", {}).get("ok"):
        return "accepted-not-propagated"
    if ev.get("levels", {}).get("announced", {}).get("ok"):
        return "announced-blocked"
    return "no-effect"
