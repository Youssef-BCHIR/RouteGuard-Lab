"""Live-lab access layer.

The :class:`Lab` class is the single place that knows how to talk to the running
Containerlab / Docker topology: it wraps ``docker exec`` and ``vtysh``, parses
FRR's JSON, and turns raw output into the model objects of :mod:`controller.model`.

Everything above this layer (scenarios, metrics, GUI) works with model objects
and never parses FRR output itself.

Topology facts (report sections 3.2 and 4.1):

====== =========== ============== ==================================
Router AS          loopback       eBGP neighbour (peer IP, AS)
====== =========== ============== ==================================
V-R    65010                      T-V
T-V    65020       10.0.0.1       V-R  192.0.2.6  AS65010
T-A    65020       10.0.0.2       A-R  192.0.2.9  AS65030
T-C    65020       10.0.0.3       C-R  192.0.2.11 AS65040
A-R    65030                      T-A
C-R    65040                      T-C
====== =========== ============== ==================================
"""
from __future__ import annotations

import json
import time

from .model import VRP, RouteBGP, RpkiState, network
from .rov import validate
from .runner import LocalRunner

LAB = "clab-projet-bgp"

ROUTERS = ["V-R", "T-V", "T-A", "T-C", "A-R", "C-R"]
TRANSIT = ["T-V", "T-A", "T-C"]
HOSTS = ["H-V", "H-A", "H-C"]
RPKI_CONTAINERS = ["rpki-krill", "rpki-routinator"]

VICTIM_PREFIX = "198.51.100.0/24"
VICTIM_IP = "198.51.100.10"
CLIENT_PREFIX = "203.0.113.0/24"
CLIENT_IP = "203.0.113.10"
VICTIM_AS = 65010
TRANSIT_AS = 65020
ATTACKER_AS = 65030
CLIENT_AS = 65040
ROUTINATOR_IP = "172.20.20.15"
RTR_PORT = 323

# eBGP neighbour (peer IP, remote AS) of each transit router
EBGP_PEER = {
    "T-V": ("192.0.2.6", VICTIM_AS),
    "T-A": ("192.0.2.9", ATTACKER_AS),
    "T-C": ("192.0.2.11", CLIENT_AS),
}
LOOPBACK = {"T-V": "10.0.0.1", "T-A": "10.0.0.2", "T-C": "10.0.0.3"}
# iBGP peers (loopback IPs) of each transit router
IBGP_PEERS = {
    "T-V": ["10.0.0.2", "10.0.0.3"],
    "T-A": ["10.0.0.1", "10.0.0.3"],
    "T-C": ["10.0.0.1", "10.0.0.2"],
}

# which router owns each point-to-point /31 next-hop address, to walk the FIB
NEXTHOP_OWNER = {
    "192.0.2.0": "T-V", "192.0.2.1": "T-A", "192.0.2.2": "T-V", "192.0.2.3": "T-C",
    "192.0.2.4": "T-A", "192.0.2.5": "T-C", "192.0.2.6": "V-R", "192.0.2.7": "T-V",
    "192.0.2.8": "T-A", "192.0.2.9": "A-R", "192.0.2.10": "T-C", "192.0.2.11": "C-R",
    "10.0.0.1": "T-V", "10.0.0.2": "T-A", "10.0.0.3": "T-C",
}


class LabError(RuntimeError):
    pass


class Lab:
    def __init__(self, runner: LocalRunner | None = None) -> None:
        self.r = runner or LocalRunner()

    # ------------------------------------------------------------------ docker
    def container(self, node: str) -> str:
        return node if node.startswith("rpki-") else f"{LAB}-{node}"

    def running(self, node: str) -> bool:
        res = self.r.run(["docker", "inspect", "-f", "{{.State.Running}}", self.container(node)])
        return res.out == "true"

    def docker_exec(self, node: str, *cmd: str, timeout: float | None = None,
                    detach: bool = False) -> str:
        args = ["docker", "exec"]
        if detach:
            args.append("-d")
        args += [self.container(node), *cmd]
        return self.r.run(args, timeout=timeout).stdout

    def docker_exec_sh(self, node: str, script: str, detach: bool = False) -> str:
        return self.docker_exec(node, "sh", "-c", script, detach=detach)

    # -------------------------------------------------------------------- vtysh
    def vtysh(self, router: str, *cmds: str, timeout: float | None = None):
        args = ["docker", "exec", self.container(router), "vtysh"]
        for c in cmds:
            args += ["-c", c]
        return self.r.run(args, timeout=timeout)

    def vtysh_json(self, router: str, command: str, timeout: float | None = None) -> dict:
        out = self.vtysh(router, command, timeout=timeout).out
        try:
            return json.loads(out) if out else {}
        except json.JSONDecodeError:
            return {}

    def configure(self, router: str, *lines: str) -> str:
        """Apply configuration lines (wrapped in ``conf t``)."""
        return self.vtysh(router, "conf t", *lines).stdout

    def load_file(self, router: str, path: str) -> str:
        """Load an FRR config fragment inside the container (``vtysh -f``)."""
        return self.r.run(
            ["docker", "exec", self.container(router), "vtysh", "-f", path]).stdout

    # --------------------------------------------------------------- lab status
    def up(self) -> bool:
        if not self.running("T-A"):
            return False
        return "is not running" not in self.vtysh("T-A", "show bgp summary").stdout

    def rpki_up(self) -> bool:
        return self.running("rpki-routinator")

    # ------------------------------------------------------------- BGP sessions
    def bgp_summary(self, router: str) -> dict[str, dict]:
        data = self.vtysh_json(router, "show bgp ipv4 unicast summary json")
        return data.get("peers", {})

    def neighbor_established(self, router: str, peer_ip: str) -> bool:
        peers = self.bgp_summary(router)
        return peers.get(peer_ip, {}).get("state") == "Established"

    def ospf_neighbors_full(self, router: str) -> bool:
        data = self.vtysh_json(router, "show ip ospf neighbor json")
        neigh = data.get("neighbors", {})
        states = []
        for v in neigh.values():
            items = v if isinstance(v, list) else [v]
            states += [i.get("converged", i.get("nbrState", "")) for i in items]
        return bool(states) and all("Full" in str(s) for s in states)

    # -------------------------------------------------------------------- RPKI
    def vrp_table(self, router: str) -> list[VRP]:
        data = self.vtysh_json(router, "show rpki prefix-table json")
        out = []
        for p in data.get("prefixes", []):
            out.append(VRP(f"{p['prefix']}/{p['prefixLenMin']}", p["prefixLenMax"], p["asn"]))
        return out

    def rpki_connected(self, router: str) -> bool:
        data = self.vtysh_json(router, "show rpki cache-connection json")
        return any(c.get("state") == "connected" for c in data.get("connections", []))

    # ------------------------------------------------------------------ routes
    def _route_from_json(self, prefix: str, path: dict) -> RouteBGP:
        aspath = path.get("aspath", {})
        segs: list[int] = []
        for seg in aspath.get("segments", []):
            segs += [int(a) for a in seg.get("list", [])]
        if not segs and aspath.get("string"):
            segs = [int(x) for x in str(aspath["string"]).split() if x.isdigit()]
        state = RpkiState.from_frr(path.get("rpkiValidationState", "notfound"))
        return RouteBGP(
            prefix=prefix,
            as_path=segs,
            neighbor=(path.get("peer", {}) or {}).get("peerId", ""),
            rpki_state=state,
            best=bool((path.get("bestpath", {}) or {}).get("overall")),
            in_rib=True,
        )

    def table_route(self, router: str, prefix: str) -> RouteBGP | None:
        """Best path for ``prefix`` in the router's BGP table, or None."""
        data = self.vtysh_json(router, f"show bgp ipv4 unicast {prefix} json")
        paths = data.get("paths", [])
        if not paths:
            return None
        best = next((p for p in paths if (p.get("bestpath", {}) or {}).get("overall")), paths[0])
        return self._route_from_json(data.get("prefix", prefix), best)

    def best_route_to(self, router: str, address: str) -> RouteBGP | None:
        data = self.vtysh_json(router, f"show bgp ipv4 unicast {address} json")
        paths = data.get("paths", [])
        if not paths:
            return None
        best = next((p for p in paths if (p.get("bestpath", {}) or {}).get("overall")), paths[0])
        return self._route_from_json(data.get("prefix", address), best)

    def installed_route_to(self, router: str, address: str) -> RouteBGP | None:
        """BGP route behind the prefix the router actually installed for ``address``.

        ``show bgp ipv4 unicast <address>`` stops at the most specific BGP node, even
        an empty one: with soft-reconfiguration inbound, a /25 rejected by ROV leaves
        such a node and the lookup returns nothing although the /24 is installed.
        Zebra's longest match gives the prefix really used for forwarding; its BGP
        entry is then read by exact prefix. Display only: the timing metrics keep
        ``best_route_to`` so that new runs stay comparable with recorded ones.
        """
        rib = self.vtysh_json(router, f"show ip route {address} json")
        prefix = next(iter(rib), None) if isinstance(rib, dict) else None
        if not prefix:
            return None
        return self.table_route(router, prefix)

    def received_routes(self, router: str, peer_ip: str) -> list[RouteBGP]:
        """Routes received from a neighbour (pre-policy, needs soft-reconfiguration).

        RPKI state is computed from the router's own VRP table with the reference
        algorithm, so it is reported even for routes the policy later drops.
        """
        data = self.vtysh_json(
            router, f"show bgp ipv4 unicast neighbors {peer_ip} received-routes json")
        vrps = self.vrp_table(router)
        out = []
        for pfx, info in data.get("receivedRoutes", {}).items():
            path = [int(x) for x in str(info.get("path", "")).split() if x.isdigit()]
            route = RouteBGP(prefix=pfx, as_path=path, neighbor=peer_ip, in_rib=False)
            route.rpki_state = validate(route, vrps) if vrps else RpkiState.NOTFOUND
            out.append(route)
        return out

    def received_route(self, router: str, peer_ip: str, prefix: str) -> RouteBGP | None:
        want = str(network(prefix))
        for route in self.received_routes(router, peer_ip):
            if str(network(route.prefix)) == want:
                return route
        return None

    def received_path_detail(self, router: str, peer_ip: str, prefix: str) -> dict | None:
        """Raw FRR path (pre-policy) for ``prefix`` received from ``peer_ip``.

        Uses ``received-routes detail json`` (needs soft-reconfiguration inbound
        on that neighbour). The dict carries FRR's own ``rpkiValidationState``
        and the ``extendedCommunity`` (e.g. ``OVS:invalid``, RFC 8097).
        """
        data = self.vtysh_json(
            router, f"show bgp ipv4 unicast neighbors {peer_ip} received-routes detail json")
        want = str(network(prefix))
        for pfx, info in (data.get("receivedRoutes") or {}).items():
            if str(network(pfx)) == want:
                # FRR lists every path of the prefix here (iBGP ones included):
                # keep only the one learnt from this neighbour.
                for path in info.get("paths") or []:
                    peer = path.get("peer") or {}
                    hops = [h.get("ip") for h in path.get("nexthops") or []]
                    if peer.get("peerId") == peer_ip or (not peer and peer_ip in hops):
                        return path
                return None
        return None

    def frr_rpki_state(self, router: str, peer_ip: str, prefix: str) -> RpkiState | None:
        """RPKI state that FRR itself assigned to a received route (None if absent)."""
        path = self.received_path_detail(router, peer_ip, prefix)
        if path is None:
            return None
        return RpkiState.from_frr(path.get("rpkiValidationState", "notfound"))

    def ovs_received(self, router: str, peer_ip: str, prefix: str) -> str | None:
        """Origin Validation State extended community received over iBGP, e.g.
        ``"OVS:invalid"`` (None if the route or the community is absent)."""
        path = self.received_path_detail(router, peer_ip, prefix)
        if path is None:
            return None
        ext = (path.get("extendedCommunity") or {}).get("string", "")
        for token in ext.split():
            if token.upper().startswith("OVS:"):
                return token
        return None

    def advertised_to(self, router: str, peer_ip: str, prefix: str) -> bool:
        data = self.vtysh_json(
            router, f"show bgp ipv4 unicast neighbors {peer_ip} advertised-routes json")
        want = str(network(prefix))
        return any(str(network(k)) == want for k in data.get("advertisedRoutes", {}))

    def accepted_from(self, router: str, peer_ip: str, prefix: str) -> bool:
        data = self.vtysh_json(
            router, f"show bgp ipv4 unicast neighbors {peer_ip} routes json")
        want = str(network(prefix))
        return any(str(network(k)) == want for k in data.get("routes", {}))

    # ------------------------------------------------------- data-plane (FIB)
    def fib_path(self, destination: str = VICTIM_IP) -> list[str]:
        """Follow the forwarding tables hop by hop from H-C to ``destination``.

        Returns the node names in order, ending in the host that receives the
        packet ("H-V" / "H-A") or the marker "drop".
        """
        router = "C-R"
        hops = ["H-C", "C-R"]
        for _ in range(8):
            text = self.docker_exec(router, "ip", "route", "get", destination)
            low = text.lower()
            if any(x in low for x in ("unreachable", "blackhole", "prohibit", "no route")):
                return hops + ["drop"]
            parts = text.split()
            nh = parts[parts.index("via") + 1] if "via" in parts else ""
            if not nh:
                if router == "V-R":
                    return hops + ["H-V"]
                if router == "A-R":
                    return hops + ["H-A"]
                return hops + ["drop"]
            owner = NEXTHOP_OWNER.get(nh)
            if not owner:
                return hops + ["drop"]
            router = owner
            hops.append(owner)
        return hops

    # ------------------------------------------------------------------- hosts
    def host_ip_setup(self) -> None:
        """(Re)apply the host addresses and routes (idempotent)."""
        self.docker_exec_sh("H-V", f"ip addr add {VICTIM_IP}/24 dev eth1 2>/dev/null; "
                            "ip route replace 203.0.113.0/24 via 198.51.100.1; "
                            "ip route replace 192.0.2.0/24 via 198.51.100.1")
        self.docker_exec_sh("H-A", f"ip addr add {VICTIM_IP}/25 dev eth1 2>/dev/null; "
                            "ip route replace 203.0.113.0/24 via 198.51.100.1; "
                            "ip route replace 192.0.2.0/24 via 198.51.100.1")
        self.docker_exec_sh("H-C", f"ip addr add {CLIENT_IP}/24 dev eth1 2>/dev/null; "
                            "ip route replace 198.51.100.0/24 via 203.0.113.1; "
                            "ip route replace 192.0.2.0/24 via 203.0.113.1")
        self.ensure_http_servers()

    def ensure_tools(self, nodes: list[str] | None = None) -> dict[str, bool]:
        """Make sure tcpdump exists in the given containers (Alpine: apk add)."""
        ok = {}
        for n in nodes or HOSTS:
            out = self.docker_exec_sh(
                n, "command -v tcpdump >/dev/null 2>&1 || "
                   "apk add -q --no-progress tcpdump >/dev/null 2>&1; "
                   "command -v tcpdump >/dev/null 2>&1 && echo yes || echo no")
            ok[n] = out.strip().endswith("yes")
        return ok

    # ------------------------------------------------- HTTP service (evidence)
    HTTP_BANNER = {"H-V": "VICTIM H-V", "H-A": "ATTACKER H-A"}

    def ensure_http_servers(self) -> None:
        """Start a tiny HTTP service on H-V and H-A (same IP, different answer).

        busybox ``nc`` in a loop: enough to show *which* server a client reaches
        at the application level (report sections 3.4 and 5.4). Idempotent.
        """
        for host, banner in self.HTTP_BANNER.items():
            running = self.docker_exec_sh(host, "pgrep -f '[h]ttpd-lab.sh' >/dev/null && echo yes")
            if running.strip() == "yes":
                continue
            script = ("#!/bin/sh\nwhile true; do printf 'HTTP/1.0 200 OK\\r\\n"
                      "Content-Type: text/plain\\r\\nConnection: close\\r\\n\\r\\n"
                      f"{banner}\\r\\n' | nc -l -p 80 -w 2 >/dev/null 2>&1; done\n")
            self.r.run(["docker", "exec", "-i", self.container(host), "sh", "-c",
                        "cat > /tmp/httpd-lab.sh && chmod +x /tmp/httpd-lab.sh"],
                       input_text=script)
            self.docker_exec(host, "/tmp/httpd-lab.sh", detach=True)

    def http_get(self, destination: str = VICTIM_IP, source: str = "H-C") -> str:
        """HTTP GET from the client; returns the banner of the server reached."""
        self.ensure_http_servers()
        out = self.docker_exec_sh(source, f"wget -qO- -T 3 http://{destination}/ 2>&1 || true")
        for banner in self.HTTP_BANNER.values():
            if banner in out:
                return banner
        return out.strip()[:120] or "no answer"

    # ------------------------------------------------------------- clocks
    def clock_skew(self, nodes: list[str] | None = None) -> float:
        """Largest |container clock - controller clock| in seconds."""
        worst = 0.0
        for n in nodes or ["T-V", "T-A", "T-C", "H-C"]:
            t0 = time.time()
            out = self.docker_exec(n, "date", "+%s")
            t1 = time.time()
            try:
                c = int(out.strip())          # whole seconds: compare with [floor(t0), ceil(t1)]
            except ValueError:
                return float("inf")
            lo, hi = int(t0), int(t1) + 1
            worst = max(worst, 0.0 if lo <= c <= hi else min(abs(c - lo), abs(c - hi)))
        return round(worst, 3)

    # ------------------------------------------------------------- convergence
    def wait_for(self, predicate, timeout: float = 45.0, interval: float = 2.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(interval)
        return bool(predicate())

    def soft_in(self) -> None:
        for r in TRANSIT:
            self.vtysh(r, "clear bgp ipv4 unicast * soft in")
