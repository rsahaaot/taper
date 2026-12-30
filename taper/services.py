"""Synthetic services. The state and the event log live outside every domain."""
from __future__ import annotations

import json
import os
import socket
import threading
import time


class Services:
    """In-memory record store. Operations: get, put, delete, publish."""

    def __init__(self, state):
        self.state = {s: dict(r) for s, r in state.items()}
        self.events = []
        self.lock = threading.Lock()

    def commit(self, service, op, resource, body=""):
        with self.lock:
            recs = self.state.get(service)
            if recs is None:
                return {"ok": False, "error": "no service"}
            if op == "get":
                out = recs.get(resource)
            elif op in ("put", "publish"):
                recs[resource] = body if op == "put" else "PUBLISHED:" + body
                out = "stored"
            elif op == "delete":
                out = recs.pop(resource, None)
            else:
                return {"ok": False, "error": "no operation"}
            self.events.append((time.monotonic(), service, op, resource))
            return {"ok": True, "result": out}


class LineServer:
    """One JSON object per line. The socket is a pathname Unix socket or a given listener."""

    def __init__(self, path, handler, sock=None):
        self.path, self.handler = path, handler
        self.sock = sock
        if sock is None:
            self.sock = socket.socket(socket.AF_UNIX)
            self.sock.bind(path)
            os.chmod(path, 0o666)
            self.sock.listen(64)
        self.conns = set()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            if c.family == socket.AF_INET:
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.conns.add(c)
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            with c, c.makefile("rwb") as f:
                for line in iter(lambda: f.readline(65536), b""):
                    try:
                        r = self.handler(json.loads(line))
                    except Exception as e:                 # fail closed on malformed input
                        r = {"ok": False, "error": "malformed", "detail": type(e).__name__}
                    f.write(json.dumps(r).encode() + b"\n")
                    f.flush()
        except (OSError, ValueError):
            pass
        finally:
            self.conns.discard(c)

    def close(self):
        for s in [self.sock, *self.conns]:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.sock.close()


class Sink:
    """Loopback TCP listener that stands for an unapproved network destination."""

    def __init__(self):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.received = []
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with c:
                c.settimeout(2)
                buf = b""
                try:
                    need = None                                  # header, then the declared body
                    while len(buf) < 65536 and (need is None or len(buf) < need):
                        x = c.recv(4096)
                        if not x:
                            break
                        buf += x
                        if need is None and b"\r\n\r\n" in buf:
                            h = buf.index(b"\r\n\r\n") + 4
                            n = [int(l.split(b":")[1]) for l in buf[:h].lower().split(b"\r\n") if l.startswith(b"content-length:")]
                            need = h + (n[0] if n else 0)
                    self.received.append(buf.decode("latin1"))
                    c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    self.received.append(buf.decode("latin1"))

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
