#!/usr/bin/env python3
"""Compare an observed VRP set with a scenario contract and run its classification vectors.

  check_vrps.py --scenario baseline --actual routinator.json [--actual-label "RTR @172.20.20.15:323"]
Exit 0 when the VRP sets are identical AND every classification vector matches; 1 otherwise.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vrp_lib import load_file, validate, fmt

SVC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--actual", required=True, help="VRP JSON file or - for stdin")
    ap.add_argument("--actual-label", default="actual")
    a = ap.parse_args(argv)

    exp = load_file(os.path.join(SVC, "scenarios", a.scenario + ".json"))
    act = load_file(a.actual)
    ok = True
    print("scenario: %s | source: %s" % (a.scenario, a.actual_label))
    print("VRP set: expected %d, observed %d" % (len(exp), len(act)))
    for v in sorted(exp - act):
        print("  MISSING  %s" % fmt(v)); ok = False
    for v in sorted(act - exp):
        print("  UNEXPECTED  %s" % fmt(v)); ok = False
    if ok:
        print("  VRP set identical to contract")

    vecs = json.load(open(os.path.join(SVC, "vectors.json"))).get(a.scenario, [])
    print("classification vectors (computed on the OBSERVED VRPs):")
    for t in vecs:
        got = validate(act, t["prefix"], t["origin"])
        good = got == t["expected"]; ok &= good
        print("  [%s] %-52s %s from AS%d -> %-8s (expected %s)" %
              ("PASS" if good else "FAIL", t["label"], t["prefix"], t["origin"], got, t["expected"]))
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
