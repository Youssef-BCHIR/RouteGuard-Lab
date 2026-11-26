"""Shared helpers: VRP normalisation and RFC 6811 route-origin validation (stdlib only)."""
import ipaddress, json, re


def norm_asn(a):
    s = str(a).upper().removeprefix("AS")
    return int(s)


def load_vrps(doc):
    """Accept {"roas":[...]} (roas.json / Routinator /json / rtr_client) or a bare list.
    Returns a set of (network_str, maxlen, asn_int)."""
    roas = doc.get("roas", doc) if isinstance(doc, dict) else doc
    out = set()
    for r in roas:
        net = ipaddress.ip_network(r["prefix"], strict=False)
        ml = int(r.get("maxLength", r.get("max_length", net.prefixlen)))
        out.add((str(net), ml, norm_asn(r["asn"])))
    return out


def load_file(path):
    import sys
    txt = sys.stdin.read() if path == "-" else open(path, encoding="utf-8").read()
    return load_vrps(json.loads(txt))


def validate(vrps, prefix, origin):
    """RFC 6811: Valid / Invalid / NotFound. Same semantics as gui/backend/rpki.py validate_origin."""
    net = ipaddress.ip_network(prefix, strict=False)
    covered = False
    for p, ml, asn in vrps:
        v = ipaddress.ip_network(p)
        if v.version != net.version or not net.subnet_of(v):
            continue
        covered = True
        if net.prefixlen <= ml and asn == origin:
            return "Valid"
    return "Invalid" if covered else "NotFound"


def fmt(v):
    return "%s maxLength %d AS%d" % v
