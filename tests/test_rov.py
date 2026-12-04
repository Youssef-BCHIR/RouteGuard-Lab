"""Unit tests for the pure logic: ROV algorithm, model, metric aggregation.

These run on any platform (no Docker needed):  python3 -m pytest tests/
or simply:  python3 tests/test_rov.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from controller.model import ROA, VRP, RouteBGP, RpkiState, RovMode, aggregate  # noqa: E402
from controller.rov import validate, explain, vrps_from_roas  # noqa: E402

ROAS = [ROA("198.51.100.0/24", 65010, 24), ROA("203.0.113.0/24", "AS65040", 24)]
VRPS = vrps_from_roas(ROAS)


def _state(prefix, origin):
    return validate(RouteBGP(prefix=prefix, as_path=[origin]), VRPS)


def test_c1_conforming_is_valid():
    assert _state("198.51.100.0/24", 65010) is RpkiState.VALID


def test_c2_wrong_origin_is_invalid():
    assert _state("198.51.100.0/24", 65030) is RpkiState.INVALID


def test_c3_too_long_is_invalid():
    assert _state("198.51.100.0/25", 65010) is RpkiState.INVALID


def test_c4_uncovered_is_notfound():
    assert _state("192.0.2.128/25", 65099) is RpkiState.NOTFOUND


def test_subprefix_wrong_origin_is_invalid():
    assert _state("198.51.100.0/25", 65030) is RpkiState.INVALID


def test_origin_spoof_is_valid_blind_spot():
    # forged AS_PATH 65030 65010 -> origin looks like 65010 -> ROV says Valid
    route = RouteBGP(prefix="198.51.100.0/24", as_path=[65030, 65010])
    assert validate(route, VRPS) is RpkiState.VALID


def test_origin_is_last_as():
    assert RouteBGP(prefix="0.0.0.0/0", as_path=[65020, 65030, 65010]).origin_asn == 65010


def test_vrp_covers():
    v = VRP("198.51.100.0/24", 24, 65010)
    assert v.covers("198.51.100.0/25")
    assert v.covers("198.51.100.0/24")
    assert not v.covers("198.51.0.0/16")


def test_explain_mentions_reason():
    assert "not authorised" in explain(RouteBGP("198.51.100.0/24", [65030]), VRPS)
    assert "maxLength" in explain(RouteBGP("198.51.100.0/25", [65010]), VRPS)


def test_rpki_state_from_frr():
    assert RpkiState.from_frr("I") is RpkiState.INVALID
    assert RpkiState.from_frr("valid") is RpkiState.VALID
    assert RpkiState.from_frr("N") is RpkiState.NOTFOUND


def test_rov_mode_labels():
    assert RovMode("ingress_reject").label.startswith("mode A")
    assert RovMode("ovs_downstream").label.startswith("mode B")


def test_aggregate():
    a = aggregate([1.0, 2.0, 3.0])
    assert a["n"] == 3 and a["mean"] == 2.0 and a["median"] == 2.0
    assert aggregate([])["n"] == 0


def test_probe_loss():
    from controller.model import ProbeResult
    p = ProbeResult("H-C", "198.51.100.10", sent=5, received=4)
    assert p.loss_pct == 20.0


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS {t.__name__}")
        except AssertionError as exc:
            failed += 1
            print(f"FAIL {t.__name__}: {exc}")
    print(f"\n{len(tests) - failed}/{len(tests)} tests passed")
    sys.exit(1 if failed else 0)
