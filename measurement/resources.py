"""CPU / memory sampling with ``docker stats`` (report sections 4.4 and 5.5).

``sample_resources`` samples for a fixed duration; :class:`ResourceSampler`
samples in the background for the whole duration of a scenario run, so every
run carries its own CPU/RAM series without lengthening the run.
"""
from __future__ import annotations

import threading
import time

from controller.lab import LAB, Lab
from controller.model import ResourceSample

DEFAULT_CONTAINERS = ["T-V", "T-A", "T-C", "rpki-routinator", "rpki-krill"]


def _mem_to_bytes(text: str) -> int:
    text = text.strip().upper().replace("IB", "B")
    units = {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}
    for u in ("TB", "GB", "MB", "KB", "B"):
        if text.endswith(u):
            try:
                return int(float(text[:-len(u)]) * units[u])
            except ValueError:
                return 0
    return 0


def sample_once(lab: Lab, containers: list[str]) -> list[ResourceSample]:
    names = [lab.container(c) for c in containers]
    out = lab.r.run(["docker", "stats", "--no-stream", "--format",
                     "{{.Name}};{{.CPUPerc}};{{.MemUsage}}", *names]).out
    now = time.time()
    samples = []
    for line in out.splitlines():
        parts = line.split(";")
        if len(parts) != 3:
            continue
        name, cpu, mem = parts
        short = name.replace(f"{LAB}-", "")
        try:
            cpu_pct = float(cpu.strip().rstrip("%"))
        except ValueError:
            cpu_pct = 0.0
        samples.append(ResourceSample(short, now, cpu_pct, _mem_to_bytes(mem.split("/")[0])))
    return samples


def sample_resources(lab: Lab, containers: list[str], duration: float = 6.0,
                     interval: float = 2.0) -> list[ResourceSample]:
    """Sample CPU/RAM of ``containers`` for ``duration`` seconds."""
    samples: list[ResourceSample] = []
    end = time.time() + duration
    while time.time() < end:
        samples += sample_once(lab, containers)
        time.sleep(interval)
    return samples


class ResourceSampler:
    """Background ``docker stats`` sampling for the duration of a run."""

    def __init__(self, lab: Lab, containers: list[str] | None = None,
                 interval: float = 2.0) -> None:
        self.lab = lab
        self.containers = [c for c in (containers or DEFAULT_CONTAINERS) if lab.running(c)]
        self.interval = interval
        self.samples: list[ResourceSample] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.samples += sample_once(self.lab, self.containers)
            except Exception:  # noqa: BLE001 - sampling must never break a run
                pass
            self._stop.wait(self.interval)

    def start(self) -> "ResourceSampler":
        if self.containers:
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        return self

    def stop(self) -> list[ResourceSample]:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)
        return self.samples


def summarise(samples: list[dict]) -> dict[str, dict]:
    """Mean / max CPU (%) and RAM (MiB) per container."""
    out: dict[str, dict] = {}
    for c in sorted({s["container"] for s in samples}):
        cpu = [s["cpu_pct"] for s in samples if s["container"] == c]
        mem = [s["mem_bytes"] / 1024**2 for s in samples if s["container"] == c]
        out[c] = {"cpu_mean_pct": round(sum(cpu) / len(cpu), 2), "cpu_max_pct": round(max(cpu), 2),
                  "mem_mean_mib": round(sum(mem) / len(mem), 1), "mem_max_mib": round(max(mem), 1),
                  "n": len(cpu)}
    return out
