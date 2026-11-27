#!/usr/bin/env python3
"""ROA helper used by rpki.sh (standard library only).

  roas.py delta roas.json  < "krillc roas list" JSON  -> Krill delta lines that make Krill sign roas.json
  roas.py check roas.json  < Routinator /json         -> exit 0 when Routinator serves exactly roas.json
  roas.py show             < Routinator /json         -> print the VRPs
"""
import ipaddress
import json
import re
import sys


def asn(a):
    return int(str(a).upper().removeprefix("AS"))


def load(doc):
    """{"roas": [{"prefix", "maxLength", "asn"}]} (roas.json or Routinator) -> {(prefix, maxlen, asn)}"""
    out = set()
    for r in doc.get("roas", []) if isinstance(doc, dict) else doc:
        net = ipaddress.ip_network(r["prefix"], strict=False)
        ml = r.get("maxLength", r.get("max_length", net.prefixlen))
        out.add((str(net), int(ml), asn(r["asn"])))
    return out


def krill_current(text):
    """Parse "krillc roas list" output (JSON of any shape, or "prefix-max => asn" text lines)."""
    out = set()

    def walk(o):
        if isinstance(o, dict):
            if "prefix" in o and "asn" in o:
                p = str(o["prefix"])
                net = ipaddress.ip_network(p.split("-")[0], strict=False)
                ml = o.get("max_length", o.get("maxLength", p.split("-")[1] if "-" in p else net.prefixlen))
                out.add((str(net), int(ml), asn(o["asn"])))
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    text = text.strip()
    if text:
        try:
            walk(json.loads(text))
        except json.JSONDecodeError:
            for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+/\d+)(?:-(\d+))?\s*=>\s*(?:AS)?(\d+)", text):
                net = ipaddress.ip_network(m.group(1), strict=False)
                out.add((str(net), int(m.group(2) or net.prefixlen), int(m.group(3))))
    return out


def krill_line(tag, roa):
    net, ml, a = roa
    return f"{tag}: {net}{'' if ml == int(net.split('/')[1]) else f'-{ml}'} => {a}"


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    data = sys.stdin.read()
    if cmd == "delta":
        want, have = load(json.load(open(sys.argv[2]))), krill_current(data)
        lines = [krill_line("R", r) for r in sorted(have - want)] + [krill_line("A", r) for r in sorted(want - have)]
        print("\n".join(lines))
    elif cmd == "check":
        return 0 if load(json.loads(data)) == load(json.load(open(sys.argv[2]))) else 1
    elif cmd == "show":
        for net, ml, a in sorted(load(json.loads(data))):
            print(f"    {net:<18} maxLength {ml:<3} origin AS{a}")
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
