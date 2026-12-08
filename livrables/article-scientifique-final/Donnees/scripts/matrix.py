"""Attack x protection matrix, run from the lab copy root. Writes JSON to argv[1]."""
import sys, json, time, datetime
sys.path.insert(0, ".")
from controller.controller import Controller
from controller.model import RovMode
from controller import attacks
from scenarios.scenarios import _wait_clean


def healthy(c, rpki):
    rep = c.check_preconditions(require_rpki=rpki)
    d = rep.to_dict() if hasattr(rep, 'to_dict') else {'passed': rep.passed}
    print('preconditions', 'rpki' if rpki else 'no-rpki', 'PASS' if rep.passed else 'FAIL', flush=True)
    if not rep.passed:
        print(json.dumps(d, default=str)[:3000], flush=True)
        raise SystemExit('ABORT: preconditions failed')
    return d
N = int(sys.argv[2]) if len(sys.argv) > 2 else 3
c = Controller(); lab = c.lab
out = {"started": datetime.datetime.now().astimezone().isoformat(), "revision": c.config_revision(),
       "n_per_cell": N, "cells": []}
def snap(r, addr="198.51.100.10"):
    b = lab.best_route_to(r, addr)
    return f"{b.prefix} [{b.as_path_str()}]" if b else None
for prot in ["none", "ingress_reject", "ovs_downstream"]:
    if prot == "none":
        c.unsecure()
    else:
        c.set_validation(True); c.secure(); c.set_rov_mode(RovMode(prot))
    time.sleep(3)
    out.setdefault("preconditions", {})[prot] = healthy(c, prot != "none")
    for atk in ["subprefix", "exact", "subprefix-spoof", "origin-spoof"]:
        pfx = attacks.ATTACKS[atk].prefix
        for i in range(N):
            clean = _wait_clean(c)
            if not clean:
                json.dump(out, open(sys.argv[1] + ".partial", "w"), indent=1, default=str)
                raise SystemExit(f"ABORT: lab not clean before {prot}/{atk}/{i+1}")
            c.announce_prefix(atk); time.sleep(5)
            st = c.read_route_state("T-A", pfx)
            ovs_tc = lab.ovs_received("T-C", "10.0.0.2", pfx)
            ovs_tv = lab.ovs_received("T-V", "10.0.0.2", pfx)
            pr = c.run_probe(count=5)
            cell = {"protection": prot, "attack": atk, "prefix": pfx, "rep": i + 1, "clean_before": clean,
                    "T-A": st, "ovs_at_T-C": ovs_tc, "ovs_at_T-V": ovs_tv,
                    "best_T-V": snap("T-V"), "best_T-A": snap("T-A"), "best_T-C": snap("T-C"),
                    "best_C-R": snap("C-R"), "best_V-R": snap("V-R"),
                    "probe": {"sent": pr.sent, "received": pr.received, "reached": pr.reached},
                    "fib_path": lab.fib_path()}
            out["cells"].append(cell)
            print(prot, atk, i + 1, st["rpki_state"], st["accepted_into_rib"], ovs_tc, cell["best_C-R"], pr.reached, flush=True)
            c.withdraw_prefix(atk)
_wait_clean(c)
c.set_validation(True); c.secure(); c.set_rov_mode(RovMode("ingress_reject"))
out["finished"] = datetime.datetime.now().astimezone().isoformat()
json.dump(out, open(sys.argv[1], "w"), indent=1, default=str)
print("DONE")
