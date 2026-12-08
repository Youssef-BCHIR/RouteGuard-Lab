"""Mode B ablation: OVS-IN removed from T-V's iBGP sessions only. Writes JSON to argv[1]."""
import sys, json, time, datetime
sys.path.insert(0, ".")
from controller.controller import Controller
from controller.model import RovMode
from controller.lab import IBGP_PEERS, TRANSIT_AS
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
       "setup": "ovs_downstream, then 'no neighbor <ibgp> route-map OVS-IN in' on T-V only", "runs": []}


def snap(r, addr="198.51.100.10"):
    b = lab.best_route_to(r, addr)
    return f"{b.prefix} [{b.as_path_str()}]" if b else None


for variant in ("ovs_complet", "sans_OVS-IN_sur_T-V"):
    c.set_validation(True); c.secure(); c.set_rov_mode(RovMode.OVS_DOWNSTREAM)
    if variant != "ovs_complet":
        for ibgp in IBGP_PEERS["T-V"]:
            lab.configure("T-V", f"router bgp {TRANSIT_AS}", "address-family ipv4 unicast",
                          f"no neighbor {ibgp} route-map OVS-IN in", "exit-address-family", "exit")
        lab.soft_in()
    time.sleep(3)
    out.setdefault("preconditions", {})[variant] = healthy(c, True)
    running = lab.vtysh("T-V", "show running-config").out
    for i in range(N):
        clean = _wait_clean(c)
        if not clean:
            raise SystemExit(f"ABORT: lab not clean before {variant}/{i+1}")
        c.announce_prefix("subprefix"); time.sleep(5)
        pr = c.run_probe(count=5)
        r = {"variant": variant, "rep": i + 1, "clean_before": clean,
             "T-V_has_OVS-IN": "route-map OVS-IN in" in running,
             "ovs_at_T-V": lab.ovs_received("T-V", "10.0.0.2", "198.51.100.0/25"),
             "ovs_at_T-C": lab.ovs_received("T-C", "10.0.0.2", "198.51.100.0/25"),
             "best_T-V": snap("T-V"), "best_T-A": snap("T-A"), "best_T-C": snap("T-C"),
             "best_C-R": snap("C-R"), "best_V-R": snap("V-R"),
             "probe": {"sent": pr.sent, "received": pr.received, "reached": pr.reached},
             "fib_path": lab.fib_path()}
        out["runs"].append(r)
        print(variant, i + 1, r["best_T-V"], r["best_C-R"], pr.reached, r["fib_path"], flush=True)
        c.withdraw_prefix("subprefix")
_wait_clean(c)
c.set_rov_mode(RovMode.INGRESS_REJECT)
out["finished"] = datetime.datetime.now().astimezone().isoformat()
json.dump(out, open(sys.argv[1], "w"), indent=1, default=str)
print("DONE")
