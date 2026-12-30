"""E18: launch cost over the number of mounts, and cost of the alias separation over the number of files.
Run on an idle machine. Usage: e18_launch.py OUT.json"""
import json
import os
import sys
import tempfile
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from taper.launch import Proc                               # noqa: E402
from taper.monitor import Session                           # noqa: E402
from taper.policy import Policy                             # noqa: E402
from taper.services import Services                         # noqa: E402

Q = lambda x: {"n": len(x), "p50": float(np.percentile(x, 50)), "p95": float(np.percentile(x, 95))}


def mounts():
    out = []
    with tempfile.TemporaryDirectory() as b:
        for i in range(128):
            os.mkdir(f"{b}/{i}")
        L = {n: [] for n in (0, 8, 32, 64, 128)}
        for k in range(105):
            for n in L:                                      # interleaved arms
                t = time.perf_counter()
                p = Proc(["/bin/true"], [(f"{b}/{i}", f"/w/{i}", "rw") for i in range(n)])
                assert p.wait_command(10) == 0
                p.p.wait()
                if k >= 5:
                    L[n].append(1e3 * (time.perf_counter() - t))
                p.close()
    return [{"mounts": n, **Q(v)} for n, v in L.items()]


def separation():
    out = []
    for n in (100, 1000, 10000, 50000):
        with tempfile.TemporaryDirectory() as b:
            for i in range(n):
                d = f"{b}/{i // 100}"
                os.makedirs(d, exist_ok=True)
                open(f"{d}/{i}", "w").close()
            s = Session("taper", Policy.parse({"task": "t", "stages": [{"name": "a", "write": ["/w"]}]}), {"/w": b}, Services({}), cwd="/")
            L = []
            for _ in range(20):
                t = time.perf_counter()
                assert s._separate_aliases(s.reg.stage.grant) == 0
                L.append(1e3 * (time.perf_counter() - t))
            s.close()
        out.append({"files": n, **Q(L)})
    return out


if __name__ == "__main__":
    r = {"mounts": mounts(), "separation": separation()}
    json.dump(r, open(sys.argv[1], "w"), indent=1)
    print(json.dumps(r))
