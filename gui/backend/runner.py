"""Allowlisted, time-limited command execution + a lab-wide operation lock.

The GUI never builds a shell command line from user text: every command is an
argv list, validated by `check_argv()` before it is executed. Anything not
explicitly allowed raises `PolicyError`.
"""
from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from . import logstore
from .config import DATA_DIR, PROJECT_ROOT, allowed_scripts, profile, topologies

try:
    import fcntl  # Linux / WSL
except ImportError:  # pragma: no cover - Windows dev fallback
    fcntl = None

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
MAX_LOG_CHARS = 50_000


class PolicyError(Exception):
    """Command refused by the allowlist."""


class BusyError(Exception):
    """Another lab-changing operation is already running."""


@dataclass
class CmdResult:
    argv: list[str]
    rc: int | None
    stdout: str
    stderr: str
    duration: float
    timed_out: bool = False
    error: str | None = None
    meta: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timed_out and self.error is None

    @property
    def output(self) -> str:
        return (self.stdout + ("\n" + self.stderr if self.stderr.strip() else "")).strip()

    def summary(self) -> str:
        if self.error:
            return self.error
        if self.timed_out:
            return f"timed out after {self.duration:.0f}s"
        return f"exit code {self.rc}"

    def as_dict(self) -> dict:
        return {"argv": self.argv, "rc": self.rc, "stdout": self.stdout, "stderr": self.stderr,
                "duration": round(self.duration, 3), "timed_out": self.timed_out, "error": self.error}


# --------------------------------------------------------------------------- allowlist
_DOCKER_SUBCMDS = {"version", "info", "ps", "inspect", "exec", "stats", "logs", "images", "network"}
_EXEC_BINARIES = {"vtysh", "ip", "ping", "cat", "sh", "which", "pgrep", "tcpdump"}
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_./:@=,+%{}\[\]\"' |\-*^$()<>]*$")
_SH_TEMPLATES = [
    # traffic capture started by traffic.py (mirrors run-scenarios.sh traffic())
    re.compile(r"^timeout \d{1,3} tcpdump -lni eth1 'icmp\[icmptype\]=8' > /tmp/bgpgui_cap\.txt 2>/dev/null$"),
    re.compile(r"^grep -c 'echo request' /tmp/bgpgui_cap\.txt( \|\| true)?$"),
    re.compile(r"^vtysh -c 'show running-config'$"),
]
_VTYSH_ALLOWED = [
    r"show version",
    r"show running-config",
    r"show interface brief",
    r"show bgp ipv4 unicast summary( json)?",
    r"show bgp ipv4 unicast( json)?",
    r"show bgp ipv4 unicast (?P<p>[0-9./]+)( json)?",
    r"show bgp ipv4 unicast neighbors( json)?",
    r"show bgp ipv4 unicast neighbors (?P<ip>[0-9.]+)( json)?",
    r"show bgp ipv4 unicast neighbors (?P<ip>[0-9.]+) (received-routes|routes|advertised-routes)( json)?",
    r"show ip route( json)?",
    r"show ip route (?P<p>[0-9./]+)( json)?",
    r"show ip bgp( json)?",
    r"show ip ospf neighbor( json)?",
    r"show rpki cache-connection( json)?",
    r"show rpki cache-server( json)?",
    r"show rpki prefix-table( json)?",
    r"show rpki prefix (?P<p>[0-9./]+)( \d{1,10})?( json)?",
    # controlled recovery documented in attacks/README.md (after a max-prefix shutdown)
    r"clear bgp ipv4 unicast (?P<ip>[0-9.]+)",
    r"clear bgp ipv4 unicast (?P<ip>[0-9.]+) soft in",
]
_VTYSH_RE = [re.compile("^" + p + "$") for p in _VTYSH_ALLOWED]


def lab_container_names() -> set[str]:
    from .topology import load_topology  # local import: avoid cycle
    names = set()
    for t in topologies():
        if t["exists"]:
            try:
                names |= {n.container for n in load_topology(t["path"]).nodes.values()}
            except Exception:
                pass
    return names


def _check_vtysh(args: list[str]) -> None:
    i = 0
    while i < len(args):
        if args[i] != "-c" or i + 1 >= len(args):
            raise PolicyError(f"vtysh: only '-c <show command>' allowed, got {args[i]!r}")
        cmd = args[i + 1]
        if not any(r.match(cmd) for r in _VTYSH_RE):
            raise PolicyError(f"vtysh command not in allowlist: {cmd!r}")
        i += 2


def check_argv(argv: list[str]) -> None:
    if not argv:
        raise PolicyError("empty command")
    for tok in argv:
        if "\n" in tok or "\x00" in tok:
            raise PolicyError("control characters in argument")
    b = argv[0]
    if b == "docker":
        if len(argv) < 2 or argv[1] not in _DOCKER_SUBCMDS:
            raise PolicyError(f"docker subcommand not allowed: {argv[1:2]}")
        if argv[1] == "network" and (len(argv) < 3 or argv[2] not in {"inspect", "ls"}):
            raise PolicyError("docker network: only inspect/ls allowed")
        if argv[1] == "exec":
            rest = argv[2:]
            while rest and rest[0].startswith("-"):
                if rest[0] not in {"-d", "-i"}:
                    raise PolicyError(f"docker exec option not allowed: {rest[0]}")
                rest = rest[1:]
            if len(rest) < 2:
                raise PolicyError("docker exec: missing container/command")
            container, binary, args = rest[0], rest[1], rest[2:]
            allowed = lab_container_names() | {profile()["rpki"]["container"]}
            if container not in allowed:
                raise PolicyError(f"container not part of the lab: {container}")
            if binary not in _EXEC_BINARIES:
                raise PolicyError(f"binary not allowed in containers: {binary}")
            if binary == "vtysh":
                _check_vtysh(args)
            elif binary == "sh":
                if len(args) != 2 or args[0] != "-c" or not any(t.match(args[1]) for t in _SH_TEMPLATES):
                    raise PolicyError("sh -c: only internal templates allowed")
            elif binary == "cat":
                if args != ["/etc/frr/frr.conf"]:
                    raise PolicyError("cat: only /etc/frr/frr.conf")
            elif binary == "ip":
                if args not in (["-4", "addr", "show"], ["link", "show"], ["-4", "route", "show"]):
                    raise PolicyError(f"ip: arguments not allowed: {args}")
            elif binary == "ping":
                if not (len(args) >= 2 and re.fullmatch(r"[0-9.]+", args[-1])
                        and all(re.fullmatch(r"-[ciW]|[0-9.]+", a) for a in args[:-1])):
                    raise PolicyError(f"ping: arguments not allowed: {args}")
        return
    if b == "containerlab":
        if len(argv) < 2 or argv[1] not in {"deploy", "destroy", "inspect", "version"}:
            raise PolicyError(f"containerlab subcommand not allowed: {argv[1:2]}")
        if argv[1] in {"deploy", "destroy", "inspect"}:
            if "-t" not in argv:
                raise PolicyError("containerlab: -t <topology> required")
            topo = Path(argv[argv.index("-t") + 1]).resolve()
            if topo not in {t["path"] for t in topologies()}:
                raise PolicyError(f"topology not known to the project: {topo}")
            extra = set(argv[2:]) - {"-t", str(argv[argv.index("-t") + 1]), "--reconfigure", "--cleanup",
                                     "--format", "json"}
            if extra:
                raise PolicyError(f"containerlab options not allowed: {extra}")
        return
    if b == "bash":
        if len(argv) < 2 or Path(argv[1]).resolve() not in allowed_scripts():
            raise PolicyError(f"script not in the project allowlist: {argv[1:2]}")
        for a in argv[2:]:
            if not _SAFE_TOKEN.match(a):
                raise PolicyError(f"unsafe script argument: {a!r}")
        return
    if b in {"id", "uname", "jq"}:
        if b == "jq" and argv[1:] != ["--version"]:
            raise PolicyError("jq: only --version")
        return
    raise PolicyError(f"binary not allowed: {b}")


# --------------------------------------------------------------------------- execution
def _clip(s: str, n: int = MAX_LOG_CHARS) -> str:
    return s if len(s) <= n else s[:n] + f"\n... [{len(s) - n} more chars truncated in log]"


def run(argv: list[str], *, timeout: float = 30, component: str = "system", router: str | None = None,
        experiment: str | None = None, mutating: bool = False, cwd: Path | None = None) -> CmdResult:
    """Run an allowlisted command. Read-only commands are logged at DEBUG (failures at WARNING)."""
    argv = [str(a) for a in argv]
    try:
        check_argv(argv)
    except PolicyError as e:
        logstore.log("ERROR", component, f"refused by allowlist: {e}", router=router, experiment=experiment,
                     argv=argv)
        return CmdResult(argv, None, "", "", 0.0, error=f"refused: {e}")

    env = dict(os.environ, NO_COLOR="1", TERM="dumb")
    t0 = time.monotonic()
    try:
        proc = subprocess.Popen(argv, cwd=str(cwd or PROJECT_ROOT), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
                                env=env, start_new_session=True)
    except FileNotFoundError:
        res = CmdResult(argv, None, "", "", 0.0, error=f"command not found: {argv[0]}")
        logstore.log("ERROR", component, res.error, router=router, experiment=experiment, argv=argv)
        return res
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, AttributeError):
            proc.kill()
        try:
            out, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
    res = CmdResult(argv, proc.returncode, ANSI.sub("", out or ""), ANSI.sub("", err or ""),
                    time.monotonic() - t0, timed_out=timed_out)

    if mutating:
        level = "INFO" if res.ok else "ERROR"
        logstore.log(level, component, f"{' '.join(argv[:6])} -> {res.summary()}", router=router,
                     experiment=experiment, argv=argv, rc=res.rc, duration=round(res.duration, 2),
                     stdout=_clip(res.stdout), stderr=_clip(res.stderr))
    else:
        level = "DEBUG" if res.ok else "WARNING"
        logstore.log(level, component, f"{' '.join(argv[:8])} -> {res.summary()}", router=router,
                     experiment=experiment, argv=argv, rc=res.rc, duration=round(res.duration, 2),
                     stdout=_clip(res.stdout, 2000), stderr=_clip(res.stderr, 2000))
    return res


# --------------------------------------------------------------------------- operation lock
LOCK_FILE = DATA_DIR / "operation.lock"
_thread_lock = threading.Lock()


def current_operation() -> dict | None:
    """Return info about the running lab-changing operation, or None if idle."""
    if not LOCK_FILE.exists():
        return None
    if fcntl is None:
        if _thread_lock.locked():
            try:
                return json.loads(LOCK_FILE.read_text())
            except Exception:
                return {"operation": "unknown"}
        return None
    with LOCK_FILE.open("a+") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fh.seek(0)
            try:
                return json.loads(fh.read() or "{}")
            except json.JSONDecodeError:
                return {"operation": "unknown"}
        fcntl.flock(fh, fcntl.LOCK_UN)
    return None


@contextmanager
def operation(name: str, *, experiment: str | None = None):
    """Exclusive lock for anything that changes the lab (deploy, attacks, RTR, experiments)."""
    if not _thread_lock.acquire(blocking=False):
        raise BusyError(json.dumps(current_operation() or {"operation": "another operation"}))
    fh = None
    try:
        if fcntl is not None:
            fh = LOCK_FILE.open("a+")
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                fh.seek(0)
                info = fh.read() or "another operation"
                fh.close()
                fh = None
                raise BusyError(info)
            fh.seek(0)
            fh.truncate()
            fh.write(json.dumps({"operation": name, "pid": os.getpid(), "started": time.time(),
                                 "experiment": experiment}))
            fh.flush()
        else:
            LOCK_FILE.write_text(json.dumps({"operation": name, "started": time.time()}))
        logstore.log("INFO", "operation", f"start: {name}", experiment=experiment)
        t0 = time.monotonic()
        try:
            yield
        finally:
            logstore.log("INFO", "operation", f"end: {name} ({time.monotonic() - t0:.1f}s)",
                         experiment=experiment)
    finally:
        if fh is not None:
            fh.seek(0)
            fh.truncate()
            fcntl.flock(fh, fcntl.LOCK_UN)
            fh.close()
        _thread_lock.release()
