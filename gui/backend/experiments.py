"""Repeatable experiment workflows, built from the project's real capabilities.

Each experiment is a sequence of steps that drive the existing scripts. A step
that cannot meet its prerequisites is recorded as SKIPPED (never faked), and an
experiment with any failed required step is reported as FAILED. Results are
stored as timestamped JSON under gui/data/experiments/ for later comparison.
"""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime

from . import attacks, frr, lab, lifecycle, logstore, rpki
from .config import EXP_DIR, profile, rel
from .runner import BusyError, operation
from .topology import Topology


@dataclass
class StepResult:
    name: str
    status: str            # ok | failed | skipped
    detail: str = ""
    data: dict = field(default_factory=dict)
    ts: str = ""


@dataclass
class ExperimentRun:
    id: str
    experiment: str
    title: str
    topology_id: str
    started: str
    finished: str = ""
    status: str = "running"   # running | success | failed | aborted
    steps: list = field(default_factory=list)
    config: dict = field(default_factory=dict)
    metrics: dict = field(default_factory=dict)

    def path(self):
        return EXP_DIR / f"{self.id}.json"

    def save(self):
        self.path().write_text(json.dumps(asdict(self), indent=2, default=str), encoding="utf-8")


DEFINITIONS = {
    "baseline": {"title": "E1 - Baseline (no attack)",
                 "desc": "Deploy, verify BGP + legitimate routes, test H-C->victim connectivity.",
                 "needs": []},
    "hijack-unprotected": {"title": "E2 - Hijack without ROV/filters",
                           "desc": "Remove inbound policy (policy-off), launch a hijack, measure propagation "
                                   "and connectivity.",
                           "needs": ["attack"]},
    "hijack-rov": {"title": "E3 - Same hijack with ROV",
                   "desc": "Start the RTR cache, re-apply policy, launch the same hijack, verify RPKI "
                           "classification and rejection.",
                   "needs": ["attack", "rtr"]},
    "recovery": {"title": "E4 - Recovery",
                 "desc": "Withdraw the attack, restore baseline, verify legitimate routing returns "
                         "(measures recovery time).",
                 "needs": ["attack"]},
}


def definitions() -> dict:
    cmds = attacks.available_commands()
    out = {}
    for k, v in DEFINITIONS.items():
        v = dict(v)
        missing = []
        if "attack" in v["needs"] and not ({"subprefix", "exact"} & cmds):
            missing.append("attack.sh hijack commands")
        if "rtr" in v["needs"] and not ({"rtr-start"} & cmds):
            missing.append("attack.sh rtr-start")
        v["available"] = not missing
        v["missing"] = missing
        out[k] = v
    return out


def history() -> list[dict]:
    runs = []
    for f in sorted(EXP_DIR.glob("*.json"), reverse=True):
        try:
            runs.append(json.loads(f.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, OSError):
            continue
    return runs


def load_run(run_id: str) -> dict | None:
    f = EXP_DIR / f"{run_id}.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None


class Runner:
    def __init__(self, topo: Topology, experiment: str, title: str, config: dict, progress=None):
        self.topo = topo
        self.progress = progress
        self.run = ExperimentRun(id=f"{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4]}",
                                 experiment=experiment, title=title, topology_id=config.get("topology_id", "default"),
                                 started=datetime.now().isoformat(timespec="seconds"), config=config)
        self.run.save()

    def _emit(self, msg):
        if self.progress:
            self.progress(msg)
        logstore.log("INFO", "experiment", msg, experiment=self.run.id)

    def step(self, name, fn, *, required=True):
        self._emit(f"step: {name}")
        sr = StepResult(name=name, status="running", ts=datetime.now().isoformat(timespec="seconds"))
        try:
            ok, detail, data = fn()
            sr.status = "ok" if ok else "failed"
            sr.detail, sr.data = detail, data or {}
        except SkipStep as e:
            sr.status, sr.detail = "skipped", str(e)
        except Exception as e:  # noqa: BLE001 - record and continue
            sr.status, sr.detail = "failed", f"{type(e).__name__}: {e}"
            logstore.log("ERROR", "experiment", f"{name}: {sr.detail}", experiment=self.run.id)
        self.run.steps.append(asdict(sr))
        self.run.save()
        if sr.status == "failed" and required:
            self.run.status = "failed"
            self.run.save()
            raise StepFailed(name)
        return sr

    def finish(self, status=None):
        if self.run.status == "running":
            self.run.status = status or "success"
        self.run.finished = datetime.now().isoformat(timespec="seconds")
        self.run.save()
        self._emit(f"experiment {self.run.status}: {self.run.id}")
        return self.run


class SkipStep(Exception):
    pass


class StepFailed(Exception):
    pass


# --------------------------------------------------------------------------- shared steps
def _verify_legit_routes(topo):
    p = profile()
    vp, op = p["victim"]["prefix"], p["observer"]["prefix"]
    det = frr.bgp_prefix(topo, p["observer"]["router"], vp)
    best = next((x for x in det["paths"] if x["best"]), None)
    ok = best is not None and best["origin_as"] == p["victim"]["asn"]
    return ok, f"{p['observer']['router']} reaches {vp} via origin AS{best['origin_as'] if best else '?'} " \
               f"(expected {p['victim']['asn']})", {"victim_prefix": det, "checked": [vp, op]}


def _connectivity(topo, experiment):
    t = lab.traffic_test(topo, experiment=experiment)
    ok = t.get("ok") and t.get("to_victim") and not t.get("to_attacker")
    return bool(ok), f"H-C->victim: {t.get('to_victim')} to victim, {t.get('to_attacker')} to attacker, " \
                     f"loss {t.get('loss_pct')}%", t


# --------------------------------------------------------------------------- experiment bodies
def run_experiment(topo: Topology, experiment: str, *, attack_id: str = "subprefix", flood_n: int = 1000,
                   progress=None) -> ExperimentRun:
    defs = definitions()
    if experiment not in defs:
        raise ValueError(experiment)
    if not defs[experiment]["available"]:
        raise ValueError(f"experiment unavailable: missing {defs[experiment]['missing']}")
    cfg = {"attack_id": attack_id, "flood_n": flood_n, "topology_id": "default", "topo_file": rel(topo.file)}
    r = Runner(topo, experiment, defs[experiment]["title"], cfg, progress)
    try:
        with operation(f"experiment {experiment}", experiment=r.run.id):
            fn = {"baseline": _exp_baseline, "hijack-unprotected": _exp_unprotected,
                  "hijack-rov": _exp_rov, "recovery": _exp_recovery}[experiment]
            fn(r, topo, attack_id, flood_n)
    except StepFailed:
        pass
    except BusyError:
        raise
    return r.finish()


def _require_running(r, topo):
    def _f():
        dep = lab.deployment(topo)
        if dep.state != "running":
            raise SkipStep(f"lab not fully running ({dep.state}); deploy it first from the Dashboard")
        ok, matrix = lab.wait_bgp(topo, timeout=90, experiment=r.run.id)
        up = sum(v["established"] for v in matrix.values())
        total = sum(len(v["expected"]) for v in matrix.values())
        return ok, f"{up}/{total} BGP sessions established", {"bgp": up, "total": total}
    return _f


def _exp_baseline(r, topo, attack_id, flood_n):
    r.step("Lab deployed + BGP up", _require_running(r, topo))
    r.step("Clean baseline (no attack)", lambda: (lambda res: (res["ok"], res["state"]["detail"], res))(
        attacks.withdraw(topo, experiment=r.run.id, lock=False)))
    r.step("Legitimate routes present", lambda: _verify_legit_routes(topo))
    s = r.step("Connectivity H-C -> victim", lambda: _connectivity(topo, r.run.id))
    r.run.metrics["baseline_to_victim"] = s.data.get("to_victim")
    r.run.metrics["baseline_rtt_avg"] = s.data.get("rtt_avg")


def _exp_unprotected(r, topo, attack_id, flood_n):
    r.step("Lab deployed + BGP up", _require_running(r, topo))

    def off():
        res = lab.attack_sh("policy-off", experiment=r.run.id)
        time.sleep(3)
        mode = lab.policy_mode(lab.inbound_policy(topo))
        return res.ok and mode in ("off", "mixed"), f"inbound policy mode now: {mode}", {"output": res.output}
    r.step("Disable inbound policy (policy-off)", off)

    s = r.step(f"Launch {attack_id}", lambda: (lambda ev: (ev["script"]["ok"], attacks._grade(ev), ev))(
        attacks.launch(topo, attack_id, flood_n=flood_n, experiment=r.run.id, lock=False, progress=r.progress)))
    r.run.metrics["unprotected_grade"] = attacks._grade(s.data)
    r.run.metrics["routers_hijacked"] = s.data.get("measurement", {}).get("routers_hijacked")
    r.step("Measure propagation + connectivity",
           lambda: (lambda t: (t.get("ok"), f"to_attacker={t.get('to_attacker')} to_victim={t.get('to_victim')}", t))(
               lab.traffic_test(topo, experiment=r.run.id)), required=False)


def _exp_rov(r, topo, attack_id, flood_n):
    r.step("Lab deployed + BGP up", _require_running(r, topo))

    def start_rtr():
        res = rpki.rtr_start(experiment=r.run.id)
        st = rpki.rtr_container_status()
        return res["ok"] and st["running"], f"RTR cache {st['status']} at {st['endpoint']}", res
    r.step("Start RTR cache (default ROAs)", start_rtr)

    def on():
        res = lab.attack_sh("policy-on", experiment=r.run.id)
        time.sleep(3)
        mode = lab.policy_mode(lab.inbound_policy(topo))
        return res.ok and mode in ("on", "mixed"), f"inbound policy mode now: {mode}", {"output": res.output}
    r.step("Re-apply inbound policy (policy-on)", on)

    s = r.step(f"Launch {attack_id} with ROV",
               lambda: (lambda ev: (ev["script"]["ok"], attacks._grade(ev), ev))(
                   attacks.launch(topo, attack_id, flood_n=flood_n, experiment=r.run.id, lock=False,
                                  progress=r.progress)))
    ev = s.data
    r.run.metrics["rov_grade"] = attacks._grade(ev)
    r.run.metrics["rpki_states"] = ev.get("rpki_states")

    def classify():
        rows = rpki.rov_validation_table(topo, profile()["attacker"]["upstream"])
        invalid = [x for x in rows if x["rov"] == "Invalid"]
        accepted_invalid = [x for x in invalid if x["accepted"]]
        ok = not accepted_invalid
        return ok, f"{len(invalid)} Invalid route(s); accepted anyway: {len(accepted_invalid)}", {"rows": rows}
    r.step("Verify RPKI classification + rejection", classify)
    r.step("Connectivity after ROV", lambda: _connectivity(topo, r.run.id), required=False)


def _exp_recovery(r, topo, attack_id, flood_n):
    r.step("Lab deployed + BGP up", _require_running(r, topo))
    t0 = time.monotonic()

    def withdraw():
        res = attacks.withdraw(topo, experiment=r.run.id, lock=False)
        return res["ok"], f"A-R state: {res['state']['state']}", res
    r.step("Withdraw attack (attack.sh clear)", withdraw)

    def restore():
        res = lab.attack_sh("policy-on", experiment=r.run.id)
        time.sleep(3)
        return res.ok, f"policy mode: {lab.policy_mode(lab.inbound_policy(topo))}", {"output": res.output}
    r.step("Restore baseline policy", restore, required=False)

    def converge():
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            ok, detail, data = _verify_legit_routes(topo)
            if ok:
                rt = time.monotonic() - t0
                r.run.metrics["recovery_seconds"] = round(rt, 1)
                return True, f"legitimate routing restored after ~{rt:.0f}s", data
            time.sleep(4)
        return False, "legitimate routing not restored within 60s", {}
    r.step("Verify legitimate routing returns", converge)
    r.step("Connectivity restored", lambda: _connectivity(topo, r.run.id), required=False)
