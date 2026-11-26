#!/usr/bin/env python3
"""Minimal RTR (RFC 6810 / 8210) client: connect, Reset Query, print the VRPs the server serves.

Standalone (stdlib only) so it can be piped into a lab container:
    docker exec -i clab-projet-bgp-T-V python3 - 172.20.20.15 323 < rtr_client.py
Output: JSON {"roas":[{"prefix","maxLength","asn"}], "rtr":{...}}  (same "roas" shape as rpki/roas.json)
Exit codes: 0 ok, 2 connection/protocol failure.
"""
import ipaddress, json, socket, struct, sys, time

SERIAL_NOTIFY, SERIAL_QUERY, RESET_QUERY, CACHE_RESPONSE = 0, 1, 2, 3
IPV4, IPV6, END_OF_DATA, CACHE_RESET, ROUTER_KEY, ERROR = 4, 6, 7, 8, 9, 10


def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def _read_pdu(s):
    hdr = _recv_exact(s, 8)
    ver, typ, field, length = struct.unpack("!BBHI", hdr)
    if length < 8 or length > 1 << 20:
        raise ValueError("bad PDU length %d" % length)
    return ver, typ, field, _recv_exact(s, length - 8)


def query(host, port, version=1, timeout=10.0):
    """One Reset Query exchange. Returns dict; raises on failure."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(struct.pack("!BBHI", version, RESET_QUERY, 0, 8))
        vrps, info, got_data = {}, {"requested_version": version}, False
        while True:
            ver, typ, field, body = _read_pdu(s)
            info["server_version"] = ver
            if typ == CACHE_RESPONSE:
                info["session_id"] = field; got_data = True
            elif typ == IPV4 and len(body) == 12:
                flags, plen, mlen, _, addr, asn = struct.unpack("!BBBB4sI", body)
                vrps[(str(ipaddress.IPv4Address(addr)), plen, mlen, asn)] = flags & 1
            elif typ == IPV6 and len(body) == 24:
                flags, plen, mlen, _, addr, asn = struct.unpack("!BBBB16sI", body)
                vrps[(str(ipaddress.IPv6Address(addr)), plen, mlen, asn)] = flags & 1
            elif typ == END_OF_DATA:
                info["serial"] = struct.unpack("!I", body[:4])[0]
                if ver >= 1 and len(body) >= 16:
                    info["refresh"], info["retry"], info["expire"] = struct.unpack("!III", body[4:16])
                break
            elif typ == ERROR:
                raise RtrError(field, body)
            elif typ in (SERIAL_NOTIFY, ROUTER_KEY) or typ >= 11:
                continue  # not VRP data: ignore (notify, router keys, ASPA)
            elif typ == CACHE_RESET:
                raise RtrError(-1, b"cache reset")
        if not got_data:
            raise ValueError("no Cache Response before End of Data")
        roas = [{"prefix": "%s/%d" % (a, p), "maxLength": m, "asn": "AS%d" % asn}
                for (a, p, m, asn), announce in sorted(vrps.items()) if announce]
        return {"roas": roas, "rtr": info}


class RtrError(Exception):
    def __init__(self, code, body):
        super().__init__("RTR error code %s: %r" % (code, body[:64])); self.code = code


def fetch(host, port, wait=0.0, timeout=10.0):
    """Try v1 then v0; retry for `wait` seconds while the cache has 'no data available' (code 2)."""
    deadline, last = time.time() + wait, None
    while True:
        for ver in (1, 0):
            try:
                return query(host, port, ver, timeout)
            except RtrError as e:
                last = e
                if e.code == 4:      # unsupported version -> try lower
                    continue
                break
            except (OSError, ValueError, ConnectionError) as e:
                last = e; break
        if time.time() >= deadline:
            raise last
        time.sleep(2)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("usage: rtr_client.py HOST PORT [WAIT_SECONDS]")
    try:
        out = fetch(sys.argv[1], int(sys.argv[2]), wait=float(sys.argv[3]) if len(sys.argv) > 3 else 0.0)
    except Exception as e:  # noqa
        print("RTR query to %s:%s failed: %s" % (sys.argv[1], sys.argv[2], e), file=sys.stderr); sys.exit(2)
    print(json.dumps(out, indent=2))
