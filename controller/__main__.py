"""Command-line entry point.

    python3 -m controller <command> [args]   (run from the project root)

Commands (``--json`` prints machine-readable output for the GUI):

    state                       compact live state
    preconditions [--rpki]      PASS/FAIL readiness report
    deploy | destroy            (re)deploy / tear down the topology
    secure                      load the RPKI route-map library (mode A)
    rov-mode <mode>             disabled | ingress_reject | ovs_downstream
    attack <key>                subprefix | exact | subprefix-spoof | origin-spoof
    withdraw [key]              stop an attack (all if no key)
    route <router> <prefix>     read one route's RPKI state
    probe [dest]                ping test from the client
    scenario <T0..T4> [--no-capture] [--no-cpu]   run a full scenario
    repeat <T0..T4> [-n N]      N runs after a warm-up + mean/median/stdev (report 5.5)
    campaign [-n N]             repeat every scenario T0..T4 N times
    classify [--ref]            C1-C4: real announcements read in FRR (--ref: algorithm only)
    unsecure                    ROV filtering off
    attacks                     list the available attacks
"""
from __future__ import annotations

import json
import sys

from . import attacks as atk_mod
from .controller import Controller
from .model import RovMode


def _print(obj, as_json: bool) -> None:
    if as_json:
        print(json.dumps(obj, default=str))
    elif isinstance(obj, (dict, list)):
        print(json.dumps(obj, indent=2, default=str))
    else:
        print(obj)


def _log(quiet: bool):
    return (lambda _m: None) if quiet else (lambda m: print(f"  .. {m}", file=sys.stderr))


def main(argv: list[str]) -> int:
    as_json = "--json" in argv
    argv = [a for a in argv if a != "--json"]
    if not argv:
        print(__doc__)
        return 1
    cmd, rest = argv[0], argv[1:]
    ctrl = Controller()

    if cmd == "state":
        _print(ctrl.state(), as_json)
    elif cmd == "preconditions":
        _print(ctrl.check_preconditions(require_rpki="--rpki" in rest).to_dict(), as_json)
    elif cmd == "deploy":
        _print(ctrl.deploy_lab(), as_json)
    elif cmd == "destroy":
        _print(ctrl.destroy_lab(), as_json)
    elif cmd == "secure":
        _print(ctrl.secure(), as_json)
    elif cmd == "rov-mode":
        _print({"mode": ctrl.set_rov_mode(RovMode(rest[0])).value}, as_json)
    elif cmd == "attack":
        _print(ctrl.announce_prefix(rest[0]), as_json)
    elif cmd == "withdraw":
        _print(ctrl.withdraw_prefix(rest[0] if rest else None), as_json)
    elif cmd == "route":
        _print(ctrl.read_route_state(rest[0], rest[1]), as_json)
    elif cmd == "probe":
        dest = rest[0] if rest else "198.51.100.10"
        _print(ctrl.run_probe(destination=dest).to_dict(), as_json)
    elif cmd == "unsecure":
        _print(ctrl.unsecure(), as_json)
    elif cmd == "scenario":
        from scenarios.scenarios import run_scenario
        rec = run_scenario(ctrl, rest[0], sample_cpu="--no-cpu" not in rest,
                           capture="--no-capture" not in rest, log=_log(as_json))
        _print(rec.to_dict(), as_json)
    elif cmd in ("repeat", "campaign"):
        from scenarios.scenarios import run_campaign, run_series
        n = int(rest[rest.index("-n") + 1]) if "-n" in rest else (5 if cmd == "repeat" else 3)
        if cmd == "repeat":
            _print(run_series(ctrl, rest[0], n=n, log=_log(as_json)), as_json)
        else:
            _print(run_campaign(ctrl, n=n, log=_log(as_json)), as_json)
    elif cmd == "classify":
        from scenarios.scenarios import run_classification
        _print(run_classification(ctrl, live="--ref" not in rest, log=_log(as_json)), as_json)
    elif cmd == "attacks":
        _print({k: {"title": a.title, "prefix": a.prefix, "expected_state": a.expected_state,
                    "rov_stops": a.rov_stops, "description": a.description}
                for k, a in atk_mod.ATTACKS.items()}, as_json)
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
