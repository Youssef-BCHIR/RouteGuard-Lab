"""Experimental scenarios T0-T4, repeated series and classification C1-C4
(report sections 4.5, 5.1, 5.2, 5.4 and 5.5).

One scenario run follows the protocol of the report:

1. clean slate: withdraw any residual attack and wait for it to disappear (4.5);
2. apply and read back the ROV policy of the scenario;
3. check the preconditions (5.1). If one fails the run stops here and is
   recorded as INCONCLUSIVE: it is never scored and never enters the statistics;
4. start the PCAP captures and the CPU/RAM sampling *before* the attack;
5. inject / withdraw the attack and time detection, filtering, mitigation and
   convergence (5.5);
6. collect the evidence (5.4): RPKI state at T-A, OVS received at T-C (T3),
   best route per router, ping / traceroute / HTTP from the client;
7. stop the captures, export JSON + CSV + PCAP named with the run id, clean up.

``run_series`` repeats a scenario N times after a warm-up run and reports mean,
median, dispersion and count of every metric (5.5).
"""
from __future__ import annotations

import csv
import json
import time
from dataclasses import dataclass
from datetime import datetime

from controller import attacks
from controller.attacks import ATTACKS, Attack
from controller.controller import RESULTS, Controller
from controller.lab import (ATTACKER_AS, EBGP_PEER, IBGP_PEERS, LOOPBACK, VICTIM_AS,
                            VICTIM_PREFIX)
from controller.model import RouteBGP, RovMode, RpkiState, RunRecord, aggregate
from controller.rov import explain, validate
from measurement import metrics
from measurement.capture import CaptureSet
from measurement.probe import traceroute
from measurement.resources import ResourceSampler, summarise

INCONCLUSIVE = "INCONCLUSIVE"


@dataclass
class Scenario:
    key: str
    title: str
    mode: RovMode | None      # ROV mode to apply (None = keep the protection, mode A)
    attack: str | None        # attack key, or None
    require_rpki: bool        # origin validation ON (RTR + VRPs) for this scenario
    expected: str


SCENARIOS: dict[str, Scenario] = {
    "T0": Scenario("T0", "Reference - no attack", RovMode.DISABLED, None, True,
                   "Legitimate /24 Valid and selected; victim reachable (validation on, "
                   "no filtering)."),
    "T1": Scenario("T1", "Hijack without RPKI/ROV", RovMode.DISABLED, "subprefix", False,
                   "Validation and filtering off: the /25 propagates; the client reaches "
                   "the attacker (HIJACKED)."),
    "T2": Scenario("T2", "ROV ingress reject (mode A)", RovMode.INGRESS_REJECT, "subprefix", True,
                   "T-A classifies the /25 Invalid and drops it; no iBGP announcement reaches "
                   "T-C; client stays on the /24 (SAFE)."),
    "T3": Scenario("T3", "OVS downstream reject (mode B)", RovMode.OVS_DOWNSTREAM, "subprefix", True,
                   "T-C receives the /25 with OVS Invalid and rejects it before the client (SAFE)."),
    "T4": Scenario("T4", "Withdraw and recovery", RovMode.INGRESS_REJECT, None, True,
                   "The attack is withdrawn; tables stabilise; victim reachable (RECOVERED)."),
}

# metrics that are aggregated over repeated runs
SERIES_METRICS = ["detection_delay_s", "filtering_delay_s", "mitigation_delay_s",
                  "convergence_s", "loss_pct", "rtt_avg_ms"]


# ------------------------------------------------------------------ helpers
def _wait_clean(ctrl: Controller, timeout: float = 20.0) -> bool:
    """Withdraw every attack and wait until no attack prefix is left at the client."""
    attacks.withdraw_all(ctrl.lab)
    prefixes = {a.prefix for a in ATTACKS.values() if a.prefix != VICTIM_PREFIX}

    def clean() -> bool:
        if any(ctrl.lab.table_route("C-R", p) is not None for p in prefixes):
            return False
        best = ctrl.lab.table_route("C-R", VICTIM_PREFIX)
        return best is not None and ATTACKER_AS not in best.as_path

    return ctrl.lab.wait_for(clean, timeout=timeout, interval=1.0)


def _policy_checks(ctrl: Controller, mode: RovMode) -> list[tuple[str, bool, str]]:
    """Read back the policy actually attached (report 4.5: 'politique attachée')."""
    got = ctrl.current_mode()
    out = [("ROV policy applied", got is mode, f"expected {mode.value}, read {got.value}")]
    if mode is RovMode.OVS_DOWNSTREAM:
        # FRR 10 enables it by default on iBGP and only shows the negation when it is off
        run_a = ctrl.lab.vtysh("T-A", "show running-config").out
        ok = f"no neighbor {LOOPBACK['T-C']} send-community extended rpki" not in run_a
        out.append(("T-A sends OVS to T-C", ok,
                    "send-community extended rpki " + ("on" if ok else "OFF")))
    return out


def _wait_ovs(ctrl: Controller, prefix: str, timeout: float = 12.0) -> str | None:
    """OVS extended community received by T-C from T-A for ``prefix`` (T3 evidence)."""
    end = time.time() + timeout
    while time.time() < end:
        ovs = ctrl.lab.ovs_received("T-C", LOOPBACK["T-A"], prefix)
        if ovs:
            return ovs
        time.sleep(0.5)
    return None


def _probe(ctrl: Controller, rec: RunRecord, count: int = 5) -> str:
    p = ctrl.run_probe(count=count)
    rec.probes.append(p.to_dict())
    rec.metrics["loss_pct"] = p.loss_pct
    rec.metrics["rtt_avg_ms"] = p.rtt_avg_ms
    return p.reached


# ------------------------------------------------------------------ one run
def run_scenario(ctrl: Controller, key: str, measure: bool = True, sample_cpu: bool = True,
                 capture: bool = True, warmup: bool = False, log=None) -> RunRecord:
    """Run one scenario end to end and export its evidence. ``log(msg)`` is an
    optional progress callback (used by the GUI)."""
    say = log or (lambda _msg: None)
    sc = SCENARIOS[key]
    rec = RunRecord(run_id=ctrl.new_run_id(key), scenario=key)
    rec.config = {"title": sc.title, "mode": sc.mode.value if sc.mode else "unchanged",
                  "attack": sc.attack, "expected": sc.expected, "warmup": warmup,
                  "config_revision": ctrl.config_revision()}
    rec.mark("start", time.time())

    # 1. clean slate --------------------------------------------------------
    say("Retrait de toute attaque résiduelle…")
    if not _wait_clean(ctrl):
        rec.anomalies.append("residual attack route still present after withdrawal")

    # 2. policy -------------------------------------------------------------
    if sc.mode is not None:
        if sc.require_rpki and not ctrl.rpki_secured():
            say("Activation de la validation RPKI sur le transit…")
            ctrl.secure()
        say(f"Application de la politique ROV : {sc.mode.value}")
        rec.config["mode_applied"] = ctrl.set_rov_mode(sc.mode).value
        if not sc.require_rpki and ctrl.rpki_secured():
            say("Désactivation de la validation RPKI (T1 : ni validation ni filtrage)…")
            ctrl.set_validation(False)
        rec.config["validation"] = "on" if ctrl.rpki_secured() else "off"
        time.sleep(2)

    # 3. preconditions -------------------------------------------------------
    say("Vérification des préconditions…")
    pre = ctrl.check_preconditions(require_rpki=sc.require_rpki)
    if sc.mode is not None:
        for name, ok, detail in _policy_checks(ctrl, sc.mode):
            pre.add(name, ok, detail)

    # 4. captures + resources, started before the attack ----------------------
    caps = CaptureSet(ctrl.lab, rec.run_id) if capture else None
    sampler = ResourceSampler(ctrl.lab).start() if sample_cpu else None
    if caps is not None and pre.passed:
        say("Démarrage des captures PCAP…")
        pre.add("captures started", caps.start(),
                "tcpdump running on " + ", ".join(caps.links) if not caps.errors
                else "; ".join(caps.errors))
    rec.config["preconditions"] = pre.to_dict()

    if not pre.passed:
        rec.anomalies.append("preconditions failed: " +
                             ", ".join(c.name for c in pre.failures()))
        return _finish(ctrl, rec, caps, sampler, INCONCLUSIVE, None)

    # 5. action -------------------------------------------------------------
    attack_prefix = ATTACKS[sc.attack].prefix if sc.attack else None
    if key == "T4":
        say("Annonce de l'attaque sous protection, puis retrait…")
        ctrl.announce_prefix("subprefix")
        time.sleep(6)
        t_withdraw = time.time()
        rec.mark("withdraw", t_withdraw)
        ctrl.withdraw_prefix("subprefix")
        if measure:
            rec.metrics["mitigation_delay_s"] = metrics.mitigation_delay(ctrl.lab, t_withdraw)
            rec.metrics["convergence_s"] = metrics.convergence_time(
                ctrl.lab, VICTIM_PREFIX, t_withdraw)
    elif sc.attack:
        atk = ATTACKS[sc.attack]
        say(f"Attaque : AS{ATTACKER_AS} annonce {atk.prefix}…")
        t_update = time.time()
        rec.mark("attack_injected", t_update)
        ctrl.announce_prefix(sc.attack)
        if measure:
            if rec.config.get("validation") == "on":     # no validation -> nothing to detect
                rec.metrics["detection_delay_s"] = metrics.detection_delay(
                    ctrl.lab, atk.prefix, t_update)
            if sc.mode is not RovMode.DISABLED:
                rec.metrics["filtering_delay_s"] = metrics.filtering_delay(ctrl.lab, atk.prefix, t_update)
                rec.metrics["mitigation_delay_s"] = metrics.mitigation_delay(ctrl.lab, t_update)
            rec.metrics["convergence_s"] = metrics.convergence_time(ctrl.lab, atk.prefix, t_update)
        else:
            time.sleep(8)
    else:
        time.sleep(4)

    # 6. evidence -----------------------------------------------------------
    say("Collecte des preuves (routes, OVS, ping, traceroute, HTTP)…")
    rec.routes = ctrl.route_snapshot()
    rec.config["attacker_route_at_T-A"] = (ctrl.read_route_state("T-A", attack_prefix)
                                           if attack_prefix else None)
    rec.config["legit_route_at_T-V"] = ctrl.read_route_state("T-V", VICTIM_PREFIX)
    if attack_prefix:
        at_tc = ctrl.lab.received_path_detail("T-C", LOOPBACK["T-A"], attack_prefix)
        rec.config["attack_route_received_by_T-C"] = at_tc is not None
    ovs = None
    if key == "T3":
        ovs = _wait_ovs(ctrl, attack_prefix)
        rec.config["ovs_received_at_T-C"] = ovs
    rec.metrics["route_state_counts_T-A"] = metrics.route_state_counts(ctrl.lab, "T-A")
    reached = _probe(ctrl, rec)
    rec.config["traceroute"] = traceroute(ctrl.lab)
    rec.config["http_answer"] = ctrl.lab.http_get()

    # verdict --------------------------------------------------------------
    verdict, passed = _verdict(ctrl, key, rec, reached, ovs, attack_prefix)
    # 7. tidy up: no attack must survive into the next run
    if sc.attack:
        attacks.withdraw(ctrl.lab, sc.attack)
    return _finish(ctrl, rec, caps, sampler, verdict, passed)


def _verdict(ctrl, key, rec, reached, ovs, attack_prefix):
    if key == "T1":
        ok = reached == "attacker"
        return ("HIJACKED" if ok else f"unexpected: reached={reached or 'nobody'}"), ok
    if key == "T3" and (ovs or "").lower() != "ovs:invalid":
        rec.anomalies.append("OVS Invalid not received by T-C: T3 not conclusive (report 4.5)")
        return INCONCLUSIVE, None
    ok = reached == "victim"
    if key == "T2" and rec.config.get("attack_route_received_by_T-C"):
        rec.anomalies.append("T-C received the /25 over iBGP: T-A did not reject it at ingress")
        ok = False
    if key in ("T2", "T3") and attack_prefix and ctrl.lab.table_route("C-R", attack_prefix):
        rec.anomalies.append("the /25 was exported to the client")
        ok = False
    label = "RECOVERED" if key == "T4" else "SAFE"
    return (label if ok else f"unexpected: reached={reached or 'nobody'}"), ok


def _finish(ctrl, rec, caps, sampler, verdict, passed) -> RunRecord:
    if caps is not None:
        rec.config["captures"] = caps.stop_and_collect() if caps.started else []
    if sampler is not None:
        rec.resources = [s.to_dict() for s in sampler.stop()]
        if rec.resources:
            rec.metrics["resources"] = summarise(rec.resources)
    rec.verdict, rec.passed = verdict, passed
    rec.mark("end", time.time())
    ctrl.export_run(rec)
    return rec


# ------------------------------------------------------------------ repeated series
def run_series(ctrl: Controller, key: str, n: int = 5, warmup: bool = True,
               log=None, on_run=None) -> dict:
    """Repeat a scenario ``n`` times (after one warm-up run) and aggregate (report 5.5).

    Inconclusive runs and the warm-up are kept in the files but excluded from the
    statistics. Exports ``results/series-<key>-<ts>.json`` and ``.csv``.
    """
    say = log or (lambda _m: None)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    runs: list[RunRecord] = []
    if warmup:
        say(f"{key} : exécution de chauffe…")
        w = run_scenario(ctrl, key, warmup=True, log=log)
        if on_run:
            on_run(w, 0, n)
    for i in range(n):
        say(f"{key} : exécution {i + 1}/{n}…")
        rec = run_scenario(ctrl, key, log=log)
        runs.append(rec)
        if on_run:
            on_run(rec, i + 1, n)

    conclusive = [r for r in runs if r.passed is not None]
    stats = {m: aggregate([r.metrics.get(m) for r in conclusive]) for m in SERIES_METRICS}
    summary = {
        "series_id": f"series-{key}-{stamp}", "scenario": key, "title": SCENARIOS[key].title,
        "n_requested": n, "warmup": warmup, "n_conclusive": len(conclusive),
        "n_passed": sum(1 for r in conclusive if r.passed),
        "n_inconclusive": len(runs) - len(conclusive),
        "runs": [r.run_id for r in runs], "stats": stats,
    }
    RESULTS.mkdir(exist_ok=True)
    base = RESULTS / summary["series_id"]
    base.with_suffix(".json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    with base.with_suffix(".csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["scenario", "metric", "n", "mean", "median", "stdev", "min", "max"])
        for m, s in stats.items():
            w.writerow([key, m, s["n"], s["mean"], s["median"], s["stdev"], s["min"], s["max"]])
    return summary


def run_campaign(ctrl: Controller, keys: list[str] | None = None, n: int = 3,
                 log=None, on_run=None) -> list[dict]:
    """Run ``run_series`` for several scenarios (same parameters for each)."""
    return [run_series(ctrl, k, n=n, log=log, on_run=on_run) for k in (keys or list(SCENARIOS))]


# ------------------------------------------------------------------ classification
@dataclass
class ClassCase:
    key: str
    title: str
    prefix: str
    origin: int
    expected: str
    how: str                   # how the route is produced in the live lab


CLASS_CASES = [
    ClassCase("C1", "Conforming authorization", VICTIM_PREFIX, VICTIM_AS, "valid",
              "legitimate route of V-R, read at T-V"),
    ClassCase("C2", "Wrong origin", VICTIM_PREFIX, ATTACKER_AS, "invalid",
              "A-R announces the /24 as AS65030, read at T-A"),
    ClassCase("C3", "Length not authorized", "198.51.100.0/25", VICTIM_AS, "invalid",
              "A-R announces the /25 with forged origin AS65010, read at T-A"),
    ClassCase("C4", "No covering authorization", "192.0.2.128/25", ATTACKER_AS, "notfound",
              "A-R announces an uncovered prefix, read at T-A"),
]

_CASE_ATTACK = {
    "C2": ATTACKS["exact"],
    "C3": ATTACKS["subprefix-spoof"],
    "C4": Attack("c4-uncovered", "Uncovered prefix", "192.0.2.128/25", None,
                 "notfound", False, "prefix with no covering VRP"),
}


def _frr_state(ctrl: Controller, router: str, prefix: str, timeout: float = 12.0):
    peer = EBGP_PEER[router][0]
    end = time.time() + timeout
    while time.time() < end:
        st = ctrl.lab.frr_rpki_state(router, peer, prefix)
        if st is not None:
            return st, ctrl.lab.received_route(router, peer, prefix)
        time.sleep(0.5)
    return None, None


def run_classification(ctrl: Controller, live: bool = True, log=None) -> list[dict]:
    """C1-C4 (report 5.2.1).

    ``live=True``: each route is really announced in the lab and the state is the
    one **FRR** assigned from its RTR-fed VRP table; it is cross-checked with the
    reference algorithm. ``live=False``: reference algorithm only, against the
    live VRP set (fast, no announcement).
    """
    say = log or (lambda _m: None)
    vrps = ctrl.lab.vrp_table("T-A")
    results = []
    if live:
        _wait_clean(ctrl)
    for c in CLASS_CASES:
        ref_route = RouteBGP(prefix=c.prefix, as_path=[c.origin])
        ref = validate(ref_route, vrps)
        frr_state, path = None, ""
        if live and vrps:
            say(f"{c.key} : {c.how}…")
            if c.key == "C1":
                frr_state, r = _frr_state(ctrl, "T-V", c.prefix)
            else:
                atk = _CASE_ATTACK[c.key]
                attacks.launch(ctrl.lab, atk)
                frr_state, r = _frr_state(ctrl, "T-A", c.prefix)
                attacks.withdraw(ctrl.lab, atk)
                time.sleep(1.5)
            path = r.as_path_str() if r else ""
        actual = (frr_state or ref).value
        ok = actual == c.expected and ref.value == c.expected
        results.append({
            "case": c.key, "title": c.title, "prefix": c.prefix, "origin": f"AS{c.origin}",
            "as_path": path, "how": c.how if live else "reference algorithm",
            "expected": c.expected, "frr_state": frr_state.value if frr_state else None,
            "reference_state": ref.value, "actual": actual, "pass": ok,
            "reason": explain(ref_route, vrps) if vrps else "no VRP loaded (RPKI not active)",
        })
    if live:
        _wait_clean(ctrl)
    return results
