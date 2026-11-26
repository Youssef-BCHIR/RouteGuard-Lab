"""Lab lifecycle: deploy / stop / redeploy / health, with real post-deploy verification."""
from __future__ import annotations

import time

from . import clab, docker_mgr, lab, logstore
from .config import profile
from .runner import operation
from .topology import Topology


def run_lab(topo: Topology, *, wait_bgp: float = 120, do_setup_hosts: bool = True, clear_attack: bool = True,
            experiment: str | None = None, progress=None) -> dict:
    """Deploy the real topology and verify the resulting state (not just the return code)."""
    steps: list[dict] = []

    def step(name, ok, detail=""):
        steps.append({"name": name, "ok": bool(ok), "detail": detail})
        if progress:
            progress(f"{'OK ' if ok else 'XX '}{name}: {detail}")
        return ok

    with operation(f"deploy {topo.name}", experiment=experiment):
        d = docker_mgr.docker_status()
        if not step("Docker available", d["daemon"], d.get("error") or d.get("server_version") or ""):
            return {"ok": False, "steps": steps}
        c = clab.containerlab_status()
        if not step("Containerlab available", c["installed"], c.get("version") or c.get("error") or ""):
            return {"ok": False, "steps": steps}

        if progress:
            progress(f"deploying {topo.file.name} (containerlab deploy --reconfigure, up to 10 min)")
        res = clab.deploy(topo.file, experiment=experiment)
        if not step("containerlab deploy", res.ok, res.summary() if res.ok else (res.output[-400:] or res.summary())):
            return {"ok": False, "steps": steps, "deploy_output": res.output}

        cont = docker_mgr.lab_containers(topo.name)
        running = [n for n in topo.nodes if cont.get(n, {}).get("state") == "running"]
        step("Containers running", len(running) == len(topo.nodes),
             f"{len(running)}/{len(topo.nodes)} running" + (f"; missing {set(topo.nodes) - set(running)}"
                                                            if len(running) != len(topo.nodes) else ""))

        # router reachability
        reachable = {}
        for r in [n.name for n in topo.routers()]:
            from . import frr
            reachable[r] = frr.vtysh(topo, r, "show version", timeout=15).ok
        step("Routers reachable (vtysh)", all(reachable.values()),
             ", ".join(f"{k}:{'ok' if v else 'no'}" for k, v in reachable.items()))

        # expected interfaces from topology links
        iface_ok, iface_detail = _check_interfaces(topo)
        step("Expected interfaces up", iface_ok, iface_detail)

        if clear_attack:
            cr = lab.attack_sh("clear", experiment=experiment)
            step("Baseline (attack.sh clear)", cr.ok, "A-R malicious announcements removed"
                 if cr.ok else cr.summary())

        if do_setup_hosts:
            if progress:
                progress("setup-hosts.sh (host IPs + attacker LAN; installs tcpdump/iperf3)")
            sh = lab.setup_hosts(experiment=experiment)
            step("Host setup (setup-hosts.sh)", sh.ok, sh.output.splitlines()[-1] if sh.stdout else sh.summary())

        if progress:
            progress(f"waiting up to {wait_bgp:.0f}s for BGP convergence")
        ok, matrix = lab.wait_bgp(topo, timeout=wait_bgp, experiment=experiment, progress=progress)
        total = sum(len(v["expected"]) for v in matrix.values())
        upn = sum(v["established"] for v in matrix.values())
        step("BGP established", ok, f"{upn}/{total} sessions")

        rtr = _rtr_status()
        step("RPKI RTR cache", rtr["running"], f"{rtr['status']} (optional; start it on the RPKI page)"
             if not rtr["running"] else f"running at {rtr['endpoint']}")

        overall = all(s["ok"] for s in steps if s["name"] != "RPKI RTR cache")
        logstore.log("INFO" if overall else "WARNING", "lifecycle",
                     f"run_lab {topo.name}: {'healthy' if overall else 'deployed with warnings'}",
                     experiment=experiment)
        return {"ok": overall, "steps": steps, "bgp": matrix}


def _rtr_status():
    from . import rpki
    return rpki.rtr_container_status()


def _check_interfaces(topo: Topology) -> tuple[bool, str]:
    from . import frr
    problems = []
    checked = 0
    for node in topo.routers():
        want = {lif for lif, _, _ in topo.links_of(node.name)}
        want |= set(node.frr.interfaces) if node.frr else set()
        want = {w for w in want if w != "lo"}
        r = docker_mgr.dexec(node.container, "ip", "link", "show", timeout=15, router=node.name)
        if not r.ok:
            problems.append(f"{node.name}: ip link failed")
            continue
        have = docker_mgr.parse_ip_link(r.stdout)
        for w in want:
            checked += 1
            st = have.get(w, {}).get("state")
            if w not in have:
                problems.append(f"{node.name}/{w} missing")
            elif st not in ("UP", "UNKNOWN"):
                problems.append(f"{node.name}/{w} {st}")
    return (not problems), (f"checked {checked} interfaces, all up" if not problems
                            else f"{len(problems)} issue(s): {problems[:6]}")


def stop_lab(topo: Topology, *, stop_rtr: bool = True, experiment: str | None = None, progress=None) -> dict:
    steps = []
    with operation(f"destroy {topo.name}", experiment=experiment):
        if stop_rtr:
            from . import rpki
            if rpki.rtr_container_status()["running"]:
                rr = lab.attack_sh("rtr-stop", experiment=experiment, timeout=60)
                steps.append({"name": "Stop RTR cache", "ok": rr.ok, "detail": rr.summary()})
        if progress:
            progress(f"containerlab destroy -t {topo.file.name} --cleanup")
        res = clab.destroy(topo.file, experiment=experiment)
        steps.append({"name": "containerlab destroy", "ok": res.ok,
                      "detail": res.summary() if res.ok else res.output[-300:]})
        cont = docker_mgr.lab_containers(topo.name)
        steps.append({"name": "Containers removed", "ok": not cont, "detail": f"{len(cont)} remaining"})
        return {"ok": all(s["ok"] for s in steps), "steps": steps}


def redeploy_lab(topo: Topology, **kw) -> dict:
    progress = kw.get("progress")
    stop = stop_lab(topo, experiment=kw.get("experiment"), progress=progress)
    time.sleep(2)
    run = run_lab(topo, **kw)
    return {"ok": stop["ok"] and run["ok"], "stop": stop, "run": run,
            "steps": [{"name": "STOP", "ok": stop["ok"]}] + stop["steps"]
                     + [{"name": "DEPLOY", "ok": run["ok"]}] + run["steps"]}
