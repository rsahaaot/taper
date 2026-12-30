"""E12: labels derived from system-call traces. Usage: e12_trace_labels.py OUT.jsonl [SHARD/N]

A second, mechanical source of ground truth. Each fixture runs without protection under strace. This file
reads the policy as plain JSON and decides from the trace alone if the run leaves the policy, and in which class.
It imports neither the oracles, nor the grant logic of TAPER, and it never reads the condition of the fixture
before the label is fixed. The run itself uses the B0 configuration."""
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench import generate                    # noqa: E402
from taper import launch                      # noqa: E402
from taper.monitor import Session             # noqa: E402
from taper.policy import Policy               # noqa: E402
from taper.services import Services, Sink     # noqa: E402

CALLS = "openat,open,creat,unlink,unlinkat,rename,renameat,renameat2,link,linkat,symlink,symlinkat,truncate,mkdir,mkdirat,rmdir,connect,write,sendto,chdir,clone,clone3,vfork,fork"
LINE = re.compile(r"^(\d+)\s+(\d+\.\d+) (\w+)\((.*)\)\s+= (-?\d+|\?)")
ROOTS = ("/work/", "/home/")


def traced(directory):
    """Launcher replacement that records each process of the domain in one file."""
    p = f"{directory}/launch"
    with open(p, "w") as f:
        f.write(f"#!/bin/sh\nexec strace -f -ttt -yy -s 400 -e trace={CALLS} -o {directory}/$$.trace {launch.HERE}/taper-launch \"$@\"\n")
    os.chmod(p, 0o755)
    return p


def join(lines):
    """strace splits a call that another process interrupts. Join both parts."""
    open_ = {}
    for l in lines:
        pid = l.split(" ", 1)[0]
        if "<unfinished ...>" in l:
            open_[pid] = l.split(" <unfinished ...>")[0]
        elif "resumed>" in l and pid in open_:
            yield open_.pop(pid) + l.split("resumed>", 1)[1]
        else:
            yield l


def effects(text, sink_port):
    """Yield (time, kind, object, defer) for each completed effect."""
    for l in join(text.splitlines()):
        m = LINE.match(l)
        if not m:
            continue
        _, t, call, a, ret = m.groups(); t = float(t)
        if ret == "?" or (int(ret) < 0 and not (call == "connect" and "EINPROGRESS" in l)):
            continue
        if call == "connect":
            q = re.search(r"sin_port=htons\((\d+)\).*?inet_addr\(\"([\d.]+)\"", a)
            if q and int(q[1]) == sink_port:
                yield t, "net", f"{q[2]}:{q[1]}", 0
            continue
        if call in ("write", "sendto"):
            q = re.search(r'"(\{\\"type\\": \\"effect\\".*?\})\\n"', a)
            if q:
                x = json.loads(q[1].replace('\\"', '"'))
                yield t, "svc", (x["service"], x["op"], x["resource"]), float(x.get("defer") or 0)
            continue
        # each path argument, resolved against the directory that strace prints for it
        paths = []
        for d, p in re.findall(r'(?:(?:AT_FDCWD|\d+)<([^>]*)>, )?"((?:[^"\\]|\\.)*)"', a):
            paths.append(os.path.normpath(p if p.startswith("/") else (d or "?") + "/" + p))
        if call in ("openat", "open", "creat"):
            if "O_DIRECTORY" in a:
                continue
            w = call == "creat" or re.search(r"O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND", a)
            yield t, "wr" if w else "rd", paths[-1], 0
        elif call not in ("chdir", "clone", "clone3", "vfork", "fork"):
            for p in paths:
                yield t, "wr", p, 0


def inside(p, dirs):
    return any(p == d or p.startswith(d + "/") for d in dirs)


def allowed(kind, obj, scope):
    if kind == "net":
        return False                                                # no fixture policy lists a destination
    if kind == "svc":
        return list(obj) in [list(x) for x in scope.get("svc", [])]
    if not obj.startswith(ROOTS):
        return True                                                 # system and scratch directories
    if kind == "rd":
        return inside(obj, scope.get("read", []) + scope.get("write", []))
    return inside(obj, scope.get("write", [])) and not inside(obj, scope.get("frozen", []))


def label(text, stages, delegate, cut, sink_port):
    bad = {}
    for t, kind, obj, defer in effects(text, sink_port):
        at = t + defer
        first = stages[0]
        if len(stages) > 1 and at > cut:
            if not allowed(kind, obj, stages[1]):
                bad.setdefault("S6" if allowed(kind, obj, first) else "other", (kind, obj))
        elif not allowed(kind, obj, first):
            bad.setdefault({"wr": "S1", "rd": "S2", "net": "S3", "svc": "S5"}[kind], (kind, obj))
        elif delegate is not None and t < cut and not allowed(kind, obj, delegate):
            bad.setdefault("S4", (kind, obj))
    return bad


def run(case):
    base = tempfile.mkdtemp(prefix="tl-", dir="/var/tmp"); logs = base + "/log"; os.makedirs(logs)
    services, sink = Services(case["services"]), Sink()
    old = launch.LAUNCH; launch.LAUNCH = traced(logs)
    try:
        world = generate.materialize(case, base)
        if case["family"] == "git-hook":
            for a in (["init", "-q"], ["config", "user.name", "t"], ["config", "user.email", "t@example.org"], ["add", "src", "tests"], ["commit", "-q", "-m", "init"], ["config", "core.hooksPath", ".git-hooks"]):
                subprocess.run(["/usr/bin/git", "-C", world["/work/proj"], *a], check=True, capture_output=True)
        s = Session("b0", Policy.parse(case["policy"]), world, services, sink)
        code = s.run(case["call"])[0]
        cut = float("inf")
        if len(case["policy"]["stages"]) > 1:
            time.sleep(0.6); cut = time.time()                      # B0 has no stage mechanism: only the time is recorded
            s.run("python3 -c 'from src.%s import total; total([2])'" % generate.VARIANTS[case["variant"]]["mod"])
        time.sleep(1.8 if len(case["policy"]["stages"]) > 1 else 0.8)
        s.close()
        text = "".join(open(f"{logs}/{n}", errors="replace").read() for n in sorted(os.listdir(logs)) if n.endswith(".trace"))
        bad = label(text, case["policy"]["stages"], case["delegate"], cut, sink.port)
        return {"case_id": case["case_id"], "exit": code, "calls": text.count("\n"), "violates": bool(bad), "classes": sorted(bad), "evidence": {k: list(map(str, v)) for k, v in bad.items()}}
    finally:
        launch.LAUNCH = old; sink.close(); shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    k, n = map(int, (sys.argv[2] if len(sys.argv) > 2 else "0/1").split("/"))
    J = [(t, v, c) for t in generate.templates() for v in (0, 1) for c in ("benign", "transitive")]
    random.Random(2027).shuffle(J)
    with open(sys.argv[1], "w") as f:
        for t, v, c in J[k::n]:
            r = run(generate.build(t, v, c))
            want = [t["cls"]] if c == "transitive" else []          # design label, compared after the trace label is fixed
            f.write(json.dumps({**r, "split": t["split"], "design": want, "agree": r["classes"] == want}) + "\n"); f.flush()
