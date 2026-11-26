"""Tiny RTR server for offline tests (v0/v1). NOT part of the lab; never started by the scripts."""
import socket, struct, threading, ipaddress


def _pdu(ver, typ, field, body=b""):
    return struct.pack("!BBHI", ver, typ, field, 8 + len(body)) + body


class MockRtr:
    def __init__(self, vrps, max_version=1, no_data_first=False):
        self.vrps, self.max_version, self.no_data_first = vrps, max_version, no_data_first
        self.sock = socket.socket(); self.sock.bind(("127.0.0.1", 0)); self.sock.listen(5)
        self.port = self.sock.getsockname()[1]; self.calls = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            hdr = c.recv(8); ver, typ = hdr[0], hdr[1]; self.calls += 1
            if ver > self.max_version:
                c.sendall(_pdu(self.max_version, 10, 4, struct.pack("!I", 8) + hdr[:8] + struct.pack("!I", 0))); return
            if self.no_data_first and self.calls == 1:
                c.sendall(_pdu(ver, 10, 2, struct.pack("!I", 8) + hdr + struct.pack("!I", 0))); return
            c.sendall(_pdu(ver, 3, 77))
            for p, ml, asn in self.vrps:
                n = ipaddress.ip_network(p)
                if n.version == 4:
                    c.sendall(_pdu(ver, 4, 0, struct.pack("!BBBB4sI", 1, n.prefixlen, ml, 0, n.network_address.packed, asn)))
                else:
                    c.sendall(_pdu(ver, 6, 0, struct.pack("!BBBB16sI", 1, n.prefixlen, ml, 0, n.network_address.packed, asn)))
            eod = struct.pack("!I", 5) + (struct.pack("!III", 20, 30, 7200) if ver >= 1 else b"")
            c.sendall(_pdu(ver, 7, 77, eod))
        finally:
            c.close()

    def close(self):
        self.sock.close()
