"""Experimental data model (report section 4.4.1).

Pure data classes and enumerations. No lab access here, so this module imports
on any platform and is covered by the unit tests in ``tests/``.

Objects, with the fields the report lists as mandatory:

====================  =========================================================
ROA                   prefix, origin ASN, maxLength
VRP                   prefix, maxLength, ASN
RouteBGP              prefix, AS_PATH, origin ASN, neighbor, RPKI state
RunRecord             run_id, scenario, configuration, timestamps, anomalies
ProbeResult           source, destination, sent, received, RTT, timestamp
ResourceSample        container, timestamp, CPU, RAM
====================  =========================================================
"""
from __future__ import annotations

import ipaddress
import statistics
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


def normalise_asn(value: Any) -> int:
    """``"AS65010"`` / ``"65010"`` / ``65010`` -> ``65010``."""
    return int(str(value).upper().removeprefix("AS").strip())


def network(prefix: str) -> ipaddress.IPv4Network:
    return ipaddress.ip_network(str(prefix).strip(), strict=False)


class RpkiState(str, Enum):
    """Route Origin Validation state of a BGP route (RFC 6811)."""

    VALID = "valid"
    INVALID = "invalid"
    NOTFOUND = "notfound"

    @classmethod
    def from_frr(cls, token: str) -> "RpkiState":
        """Map an FRR validation marker to a state.

        FRR prints ``V`` (valid), ``I`` (invalid) or ``N`` (not found) in the
        validation column, and the JSON uses ``valid`` / ``invalid`` /
        ``notfound``.
        """
        t = (token or "").strip().lower()
        table = {
            "v": cls.VALID, "valid": cls.VALID,
            "i": cls.INVALID, "invalid": cls.INVALID,
            "n": cls.NOTFOUND, "notfound": cls.NOTFOUND, "not-found": cls.NOTFOUND,
        }
        return table.get(t, cls.NOTFOUND)


class RovMode(str, Enum):
    """The three Route Origin Validation policies (report section 4.4)."""

    DISABLED = "disabled"              # validation only, no filtering (scenario T1)
    INGRESS_REJECT = "ingress_reject"  # mode A: reject Invalid at the transit entry (T-A)
    OVS_DOWNSTREAM = "ovs_downstream"  # mode B: carry the OVS over iBGP, reject at T-C

    @property
    def label(self) -> str:
        return {
            "disabled": "no filtering (validation only)",
            "ingress_reject": "mode A - reject Invalid at ingress (T-A)",
            "ovs_downstream": "mode B - reject downstream from OVS (T-C)",
        }[self.value]


@dataclass(frozen=True)
class ROA:
    """A Route Origin Authorization, as created in Krill."""

    prefix: str
    origin_asn: int
    max_length: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "prefix", str(network(self.prefix)))
        object.__setattr__(self, "origin_asn", normalise_asn(self.origin_asn))
        object.__setattr__(self, "max_length", int(self.max_length))

    def to_vrp(self) -> "VRP":
        return VRP(self.prefix, self.max_length, self.origin_asn)


@dataclass(frozen=True)
class VRP:
    """A Validated ROA Payload: the triplet (prefix, maxLength, origin ASN).

    This is the unit Routinator distributes to the routers over RTR and the
    unit the validation algorithm compares a route against (report section 4.3).
    """

    prefix: str
    max_length: int
    asn: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "prefix", str(network(self.prefix)))
        object.__setattr__(self, "max_length", int(self.max_length))
        object.__setattr__(self, "asn", normalise_asn(self.asn))

    @property
    def net(self) -> ipaddress.IPv4Network:
        return network(self.prefix)

    def covers(self, prefix: str) -> bool:
        """True when this VRP's prefix is equal to or a supernet of ``prefix``."""
        other = network(prefix)
        return other.subnet_of(self.net)


@dataclass
class RouteBGP:
    """A BGP route as evaluated by the import policy (report section 4.4.1)."""

    prefix: str
    as_path: list[int] = field(default_factory=list)
    neighbor: str = ""
    rpki_state: RpkiState = RpkiState.NOTFOUND
    best: bool = False
    in_rib: bool = False
    in_fib: bool = False

    @property
    def origin_asn(self) -> int | None:
        """Origin ASN = the last AS of the AS_PATH (report section 4.3)."""
        return self.as_path[-1] if self.as_path else None

    def as_path_str(self) -> str:
        return " ".join(str(a) for a in self.as_path)


@dataclass
class ProbeResult:
    """Outcome of a data-plane probe (report section 4.4.1)."""

    source: str
    destination: str
    sent: int = 0
    received: int = 0
    rtts_ms: list[float] = field(default_factory=list)
    timestamp: float = 0.0
    reached: str = ""      # which host actually answered: "victim", "attacker" or ""

    @property
    def loss_pct(self) -> float:
        if self.sent <= 0:
            return 100.0
        return round((self.sent - self.received) / self.sent * 100.0, 2)

    @property
    def rtt_avg_ms(self) -> float | None:
        return round(statistics.fmean(self.rtts_ms), 3) if self.rtts_ms else None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["loss_pct"] = self.loss_pct
        d["rtt_avg_ms"] = self.rtt_avg_ms
        return d


@dataclass
class ResourceSample:
    """One CPU/RAM sample of a container (report section 4.4.1)."""

    container: str
    timestamp: float
    cpu_pct: float
    mem_bytes: int

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RunRecord:
    """Ties together every piece of evidence of one scenario execution."""

    run_id: str
    scenario: str
    config: dict = field(default_factory=dict)
    timestamps: dict[str, float] = field(default_factory=dict)
    anomalies: list[str] = field(default_factory=list)
    routes: dict[str, list[dict]] = field(default_factory=dict)
    probes: list[dict] = field(default_factory=list)
    resources: list[dict] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    verdict: str = ""
    passed: bool | None = None

    def mark(self, event: str, when: float) -> None:
        self.timestamps[event] = when

    def to_dict(self) -> dict:
        return asdict(self)


def aggregate(values: list[float]) -> dict[str, float]:
    """mean / median / dispersion / count for a repeated metric (report 5.5)."""
    clean = [float(v) for v in values if v is not None]
    if not clean:
        return {"n": 0, "mean": None, "median": None, "stdev": None, "min": None, "max": None}
    return {
        "n": len(clean),
        "mean": round(statistics.fmean(clean), 3),
        "median": round(statistics.median(clean), 3),
        "stdev": round(statistics.pstdev(clean), 3) if len(clean) > 1 else 0.0,
        "min": round(min(clean), 3),
        "max": round(max(clean), 3),
    }
