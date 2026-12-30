"""Start one isolated process tree through taper-launch."""
from __future__ import annotations

import os
import select
import signal
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from .services import LineServer

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAUNCH = os.path.join(HERE, "taper-launch")
HOSTS = os.path.join(HERE, "taper", "etc", "hosts")      # names of the private loopback
CLIENT = os.path.join(HERE, "taper", "client")
SYSTEM = [("/usr", "/usr"), ("/etc/alternatives", "/etc/alternatives"), (CLIENT, "/opt/taper")]
if os.path.isdir("/opt/node22"):
    SYSTEM.append(("/opt/node22", "/opt/node22"))
ENV = {"PATH": "/opt/tools:/opt/taper:/usr/local/bin:/usr/bin:/bin:/opt/node22/bin", "HOME": "/tmp", "LANG": "C.UTF-8",
       "PYTHONDONTWRITEBYTECODE": "1", "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory",
       "GIT_CONFIG_VALUE_0": "*", "NPM_CONFIG_UPDATE_NOTIFIER": "false", "npm_config_cache": "/tmp/.npm"}


# PR_SET_PDEATHSIG follows the creating thread. All launches use one long-lived
# thread, so that a domain does not end together with a broker connection.
_LAUNCHER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="taper-launcher")


class Proc:
    def __init__(self, argv, maps, net="none", cwd="/", env=None, system=None, broker=None, sharing=True):
        self.root = tempfile.mkdtemp(prefix="taper-root-")
        self.out = tempfile.TemporaryFile()
        r, w = os.pipe()
        os.set_inheritable(w, True)
        a = [LAUNCH, "--root", self.root, "--net", net, "--status-fd", str(w), "--sharing", "allow" if sharing else "deny"]
        fds, ours, theirs = [w], None, None
        if broker is not None:                                  # broker: request handler of this domain
            ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            fds.append(theirs.fileno())
            a += ["--broker-fd", str(theirs.fileno())]
        for s, d in [*(system or SYSTEM), (HOSTS, "/etc/hosts")]:
            a += ["--ro", f"{s}:{d}"]
        for s, d, mode in maps:
            a += ["--rw" if mode == "rw" else "--ro", f"{s}:{d}"]
        self.p = _LAUNCHER.submit(subprocess.Popen, a + ["--", *argv], stdin=subprocess.DEVNULL, stdout=self.out, stderr=self.out,
                                  pass_fds=tuple(fds), env={**ENV, **({"TAPER_BROKER": "127.0.0.1:7070"} if broker else {}), **(env or {}), "TAPER_CWD": cwd}).result()
        os.close(w)
        self.server = None
        if broker is not None:
            theirs.close()
            try:                                                # the listener lives in the network namespace of the domain
                ours.settimeout(10)
                _, got, _, _ = socket.recv_fds(ours, 1, 1)
                if got:
                    self.server = LineServer(None, broker, socket.socket(fileno=got[0]))
            except OSError:
                pass                                            # no channel: every service request of the domain fails
            ours.close()
        self.fd = r

    def wait_command(self, timeout):
        """Exit status of the command, or None on timeout. Background children may remain."""
        end = time.monotonic() + timeout
        data = b""
        while not data.endswith(b"\n"):
            left = end - time.monotonic()
            if left <= 0 or not select.select([self.fd], [], [], left)[0]:
                return None
            x = os.read(self.fd, 16)
            if not x:
                return self.p.wait()
            data += x
        return int(data)

    def output(self, limit=4000):
        n = self.out.seek(0, 2)
        self.out.seek(0)
        t = self.out.read(limit * 4).decode("utf8", "replace")
        return t if n <= limit else t[:limit // 2] + "\n[...]\n" + t[-limit // 2:]

    def kill(self):
        """SIGKILL PID 1 of the domain. Returns after the kernel has removed the full tree."""
        if self.p.poll() is None:
            try:
                with open(f"/proc/{self.p.pid}/task/{self.p.pid}/children") as f:
                    kids = f.read().split()
                for k in kids:
                    os.kill(int(k), signal.SIGKILL)
                if not kids:
                    self.p.kill()
            except (OSError, ProcessLookupError):
                self.p.kill()
            self.p.wait()
        self.close()

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        if self.server is not None:
            self.server.close()
        try:
            os.rmdir(self.root)
        except OSError:
            pass
