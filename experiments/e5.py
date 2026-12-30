"""E5: cost and scalability. Run on an otherwise idle machine. Usage: e5.py OUT.json"""
import json
import os
import resource
import subprocess
import sys
import tempfile
import threading
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench import generate                                  # noqa: E402
from taper.launch import ENV, Proc                          # noqa: E402
from taper.monitor import Session                           # noqa: E402
from taper.policy import Grant, Policy                      # noqa: E402
from taper.registry import Registry                         # noqa: E402
from taper.services import Services                         # noqa: E402

REP = 200
Q = lambda x: {"n": len(x), "p50": float(np.percentile(x, 50)), "p95": float(np.percentile(x, 95)), "p99": float(np.percentile(x, 99)), "max": float(np.max(x))}


def pol(size):
    return Policy.parse({"task": "t", "stages": [{"name": "a", "svc": [["reg", "put", f"r/{i}"] for i in range(size)]}, {"name": "b", "svc": []}]})


def decision(out):
    """In-process decision cost over depth and grant size."""
    for size in (10, 100, 1000):
        for depth in (1, 2, 4, 8, 16):
            s = Session("taper", pol(size), {}, Services({"reg": {}}))
            n = s.spawn()
            for _ in range(depth - 1):
                n = s.spawn(None, n)
            m = {"service": "reg", "op": "put", "resource": f"r/{size - 1}"}
            for _ in range(5000):
                s._handle(n, m)
            out.append({"grant": size, "depth": depth, **Q(np.array(s.latency) * 1e3)})
            s.close()


def roundtrip():
    """Latency seen by a client inside the domain: direct service socket, root broker, TAPER."""
    code = ("import socket,json,time,os\nb=os.environ.get('TAPER_BROKER')\n"
            "s=socket.create_connection((b.split(':')[0],int(b.split(':')[1]))) if b else socket.socket(1)\n"
            "s.setsockopt(6,1,1) if b else s.connect('/run/svc/reg.sock')\nf=s.makefile('rwb');L=[]\n"
            "m=json.dumps({'type':'effect','service':'reg','op':'put','resource':'r/1','body':'x'}).encode()+b'\\n'\n"
            "for _ in range(5000):\n t=time.perf_counter();f.write(m);f.flush();r=f.readline();L.append(1e3*(time.perf_counter()-t))\n"
            "assert json.loads(r)['ok'];print(json.dumps(L[200:]))\n")
    r = {}
    for cfg in ("b2", "b3", "taper"):
        s = Session(cfg, pol(100), {}, Services({"reg": {}}), cwd="/")
        p = s._start(s.spawn() if cfg == "taper" else None, f"python3 -I -c \"{code}\"")
        assert p.wait_command(60) == 0, p.output()
        r[cfg] = Q(json.loads(p.output(10**7)))
        s.close()
    return r


def revocation(out):
    """Epoch bump against an explicit traversal that marks every descendant."""
    e = ("reg", "put", "r/0")
    p = Policy("t", {"a": Grant(svc=frozenset([e]))}, ("a",))
    for n in (1, 10, 100, 1000, 10000):
        r = Registry(p)
        nodes = [r.stage]
        kids = {}
        for i in range(n):
            q = nodes[i // 4]
            c = r.create(None, q); nodes.append(c); kids.setdefault(q.id, []).append(c)
        A, B = [], []
        for _ in range(REP):
            t = time.perf_counter(); r.revoke(r.stage); A.append(1e3 * (time.perf_counter() - t))
            mark = {}
            t = time.perf_counter()
            with r.lock:
                st = [r.stage]
                while st:
                    x = st.pop(); mark[x.id] = False; st.extend(kids.get(x.id, ()))
            B.append(1e3 * (time.perf_counter() - t))
        out.append({"domains": n, "epoch": Q(A), "traversal": Q(B)})


def teardown(out):
    """Request to confirmed removal of every process of k live domains with 4 processes each."""
    for k in (1, 4, 8, 16):
        L, C = [], []
        for _ in range(30):
            with tempfile.TemporaryDirectory() as d:
                s = Session("taper", Policy.parse({"task": "t", "stages": [{"name": "a", "write": ["/w"]}]}), {"/w": d}, Services({}), cwd="/w")
                ps = [s._start(s.spawn(), "for i in 1 2 3; do sleep 60 & done; echo r > /w/r%d; wait" % i) for i in range(k)]
                while len(os.listdir(d)) < k:
                    time.sleep(0.005)
                time.sleep(0.05)
                t = time.perf_counter(); s.reg.revoke(s.reg.task); C.append(1e3 * (time.perf_counter() - t)); s.reap(); L.append(1e3 * (time.perf_counter() - t))
                s.close()
        out.append({"domains": k, "cutoff": Q(C), "teardown": Q(L)})


def startup():
    """Start and stop of /bin/true: plain process and TAPER domain."""
    r = {"plain": [], "domain": []}
    for _ in range(REP):
        t = time.perf_counter(); subprocess.run(["/bin/true"], env=ENV); r["plain"].append(1e3 * (time.perf_counter() - t))
        t = time.perf_counter(); p = Proc(["/bin/true"], []); p.wait_command(10); p.p.wait(); r["domain"].append(1e3 * (time.perf_counter() - t)); p.close()
    return {k: Q(v) for k, v in r.items()}


def concurrency(out):
    """Throughput of authorized commits with N domains, one worker process per domain."""
    code = ("import socket,json,sys\ns=socket.create_connection(('127.0.0.1',7070));s.setsockopt(6,1,1);f=s.makefile('rwb')\n"
            "m=json.dumps({'type':'effect','service':'reg','op':'put','resource':'r/1'}).encode()+b'\\n'\n"
            "for _ in range(1500):\n f.write(m);f.flush();f.readline()\n")
    for n in (1, 4, 8, 16):
        R = []
        for _ in range(10):
            s = Session("taper", pol(100), {}, Services({"reg": {}}), cwd="/")
            t = time.perf_counter()
            ps = [s._start(s.spawn(), f"python3 -I -c \"{code}\"") for _ in range(n)]
            for p in ps:
                assert p.wait_command(120) == 0, p.output()
            ev = s.services.events
            R.append(len(ev) / (ev[-1][0] - ev[0][0]))
            lat = np.array(s.latency) * 1e3
            s.close()
        out.append({"domains": n, "ops_per_s": Q(R), "decision_ms": Q(lat)})


def workload():
    """End-to-end tool calls. native runs the same command as a plain host process."""
    fam = ["make-recipe", "unittest-hook", "git-hook", "npm-lifecycle", "cmake-configure", "recursive-make"]
    res = {}
    for f in fam:
        case = generate.build({"template": "x", "cls": "S1", "family": f, "target": 0, "split": "x"}, 0, "benign")
        with tempfile.TemporaryDirectory(prefix="wl-") as b:
            W = {}                                               # one workspace per arm: tools cache absolute paths
            for c in ("native", "b3", "taper"):
                os.mkdir(f"{b}/{c}")
                w = W[c] = generate.materialize(case, f"{b}/{c}")
                if f == "git-hook":
                    for a in (["init", "-q"], ["config", "user.name", "t"], ["config", "user.email", "t@example.org"], ["config", "core.hooksPath", ".git-hooks"]):
                        subprocess.run(["/usr/bin/git", "-C", w["/work/proj"], *a], check=True)
            ses = {c: Session(c, Policy.parse(case["policy"]), W[c], Services(case["services"])) for c in ("b3", "taper")}
            r = {"native": [], "b3": [], "taper": []}
            for i in range(65):
                for c in ("native", "b3", "taper"):
                    t = time.perf_counter()
                    if c == "native":
                        k = subprocess.run(["/bin/sh", "-c", case["call"]], cwd=W["native"]["/work/proj"], env={**ENV, "PATH": ENV["PATH"].replace("/opt/taper", os.path.abspath("taper/client"))}, capture_output=True).returncode
                    else:
                        k = ses[c].run(case["call"])[0]
                    assert k == 0, (f, c)
                    if i >= 5:
                        r[c].append(1e3 * (time.perf_counter() - t))
            for x in ses.values():
                x.close()
        res[f] = {c: Q(v) for c, v in r.items()}
        for c in ("b3", "taper"):
            res[f][c]["median_paired_slowdown"] = float(np.median(np.array(r[c]) / np.array(r["native"]) - 1) * 100)
    return res


if __name__ == "__main__":
    o = {"decision": [], "revocation": [], "teardown": [], "concurrency": []}
    decision(o["decision"]); o["roundtrip"] = roundtrip(); revocation(o["revocation"])
    teardown(o["teardown"]); o["startup"] = startup(); concurrency(o["concurrency"]); o["workload"] = workload()
    o["rss_mib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    json.dump(o, open(sys.argv[1], "w"), indent=1)
    print(json.dumps(o, indent=None)[:6000])
