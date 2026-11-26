#!/usr/bin/env python3
"""Compute the Krill ROA delta that turns the CURRENT ROA set into a scenario's target set.

  krillc roas list --ca testbed --format json | scenario_delta.py --target scenarios/noroa.json
Prints lines in Krill's delta syntax ("A: 198.51.100.0/24-25 => 65010" / "R: ..."), nothing if equal.
The parser is deliberately tolerant about Krill's output layout (JSON of any nesting, or text lines),
because the exact `roas list` format varies by release; it only needs prefix, max length and ASN.
"""
import argparse, ipaddress, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vrp_lib import load_file, norm_asn

TEXT = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}|[0-9a-fA-F:]+:[0-9a-fA-F:]*/\d{1,3})(?:-(\d{1,3}))?\s*=>\s*(?:AS)?(\d+)")


def _walk(o, out):
    if isinstance(o, dict):
        if "prefix" in o and "asn" in o:
            net = ipaddress.ip_network(str(o["prefix"]).split("-")[0], strict=False)
            ml = o.get("max_length", o.get("maxLength"))
            if ml is None and "-" in str(o["prefix"]):
                ml = str(o["prefix"]).split("-")[1]
            out.add((str(net), int(ml if ml is not None else net.prefixlen), norm_asn(o["asn"])))
        for v in o.values():
            _walk(v, out)
    elif isinstance(o, list):
        for v in o:
            _walk(v, out)


def parse_current(text):
    out = set()
    text = text.strip()
    if not text:
        return out
    try:
        _walk(json.loads(text), out)
    except json.JSONDecodeError:
        for m in TEXT.finditer(text):
            net = ipaddress.ip_network(m.group(1), strict=False)
            out.add((str(net), int(m.group(2) or net.prefixlen), int(m.group(3))))
    return out


def line(tag, v):
    net, ml, asn = v
    plen = int(net.split("/")[1])
    return "%s: %s%s => %d" % (tag, net, "" if ml == plen else "-%d" % ml, asn)


def delta(current, target):
    return [line("R", v) for v in sorted(current - target)] + [line("A", v) for v in sorted(target - current)]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--current", default="-", help="file with `krillc roas list` output, or - for stdin")
    a = ap.parse_args()
    cur_txt = sys.stdin.read() if a.current == "-" else open(a.current).read()
    print("\n".join(delta(parse_current(cur_txt), load_file(a.target))))
