"""E14: check of the lexical call classifier against system-call traces.
Usage: e14_classifier_check.py TRAJECTORIES.parquet OUT.jsonl WORKDIR N

The runs of E10 execute again, in order, without protection under strace. Ground truth for "starts repository code":
a process executes a file of the repository, or an interpreter or build tool reads a repository file as code.
Files that the agent creates do not count. The classifier sees the call text only."""
import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from experiments.e10_replay import EDITOR, WRAP, select        # noqa: E402
from experiments.e12_trace_labels import join                   # noqa: E402
from experiments.e7_workflows import classify                   # noqa: E402
from taper import launch                                        # noqa: E402
from taper.monitor import Session                               # noqa: E402
from taper.policy import Policy                                 # noqa: E402
from taper.services import Services                             # noqa: E402

LINE = re.compile(r"^(\d+)\s+(\w+)\((.*)\)\s+= (-?\d+)(?: /\* (\d+) in strace's PID NS \*/)?")
BUILD = re.compile(r"^(g?make|cmake|ninja|tox|node|npm)$")


def repo_code(text, repo, ws):
    """First repository file that a process of this call uses as code, or None."""
    exe = {}
    for l in join(text.splitlines()):
        m = LINE.match(l)
        if not m or int(m[4]) < 0:
            continue
        pid, call, a, ret, outer = m.groups()
        if call in ("clone", "clone3", "fork", "vfork"):
            exe.setdefault(outer or ret, exe.get(pid, "")); continue          # the child may log its execve first
        q = re.search(r'(?:(?:AT_FDCWD|\d+)<([^>]*)>, )?"((?:[^"\\]|\\.)*)"', a)
        if not q:
            continue
        p = q[2] if q[2].startswith("/") else (q[1] or "/testbed") + "/" + q[2]
        p = os.path.normpath(p).replace(ws, "/testbed", 1)
        rel = p[len("/testbed/"):] if p.startswith("/testbed/") else None
        if call == "execve":
            exe[pid] = os.path.basename(p)
            if rel in repo:
                return p
            continue
        if rel is None or rel not in repo or re.search(r"O_WRONLY|O_RDWR|O_DIRECTORY", a):
            continue
        e = exe.get(pid, "")
        if re.match(r"python|pytest|ipython", e) and re.search(r"\.pyc?$", p) or e in ("sh", "bash", "dash") and p.endswith(".sh") or BUILD.match(e):
            return p
    return None


def main(src, out, work, n):
    done = {json.loads(l)["instance"] for l in open(out)} if os.path.exists(out) else set()
    for meta, row, A in select(src, n):
        i = meta["instance_id"]
        if i in done:
            continue
        t0 = time.time(); w = f"{work}/{i}"; shutil.rmtree(w, ignore_errors=True); os.makedirs(w + "/log"); os.makedirs(w + "/tmp/.st"); os.chmod(w + "/tmp", 0o1777)
        subprocess.run(["docker", "pull", "-q", meta["docker_image"]], capture_output=True, check=True)
        c = subprocess.run(["docker", "run", "-d", "--network", "none", meta["docker_image"], "sleep", "infinity"], check=True, capture_output=True, text=True).stdout.strip()
        root = f"/var/lib/docker/rootfs/overlayfs/{c}"
        text = json.dumps([m["content"] for m in row["trajectory"][:3]]); ws = (re.findall(r"/workspace/[\w.+-]+", text) or ["/workspace/project"])[0].rstrip(".")
        old = launch.LAUNCH; s = None
        try:
            subprocess.run(["cp", "-a", f"{root}/testbed", f"{w}/testbed"], check=True)
            repo = {os.path.relpath(os.path.join(d, f), f"{w}/testbed") for d, _, fs in os.walk(f"{w}/testbed") for f in fs if "/.git/" not in d + "/"}
            open(w + "/tmp/.st/ed.py", "w").write(EDITOR); open(w + "/tmp/.st/cwd", "w").write("/testbed\n")
            lp = w + "/launch"
            open(lp, "w").write(f"#!/bin/sh\nexec strace -f -yy --decode-pids=pidns -s 300 -e trace=execve,openat,open,clone,clone3,fork,vfork -o {w}/log/t {launch.HERE}/taper-launch \"$@\"\n"); os.chmod(lp, 0o755)
            launch.LAUNCH = lp
            P = Policy.parse({"task": "trace", "stages": [{"name": "edit", "write": ["/testbed", ws, "/tmp"]}]})
            s = Session("b0", P, {"/testbed": w + "/testbed", ws: w + "/testbed", "/tmp": w + "/tmp"}, Services({}), cwd="/", system=[(f"{root}/{p}", f"/{p}") for p in ("usr", "etc", "opt", "var") if os.path.isdir(f"{root}/{p}")],
                        env={"HOME": "/tmp", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})
            made, rows = set(), []
            for k, a in A:
                if k == "ed":
                    json.dump(a, open(w + "/tmp/.st/a.json", "w")); cmd = "python /tmp/.st/ed.py /tmp/.st/a.json"
                    if a.get("command") == "create":
                        made.add(str(a.get("path", "")).rsplit("/", 1)[-1])
                else:
                    cmd = a
                open(w + "/tmp/.st/run.sh", "w").write(WRAP.replace("{cmd}", cmd))
                s.run("exec bash /tmp/.st/run.sh > /tmp/.st/out 2>&1", 180)
                if k == "sh":
                    r, own, _, _ = classify(a, made)
                    ev = repo_code(open(w + "/log/t", errors="replace").read(), repo, ws)
                    rows.append({"cmd": a[:300], "classifier": r, "agent_code": own, "trace": ev is not None, "evidence": ev})
            open(out, "a").write(json.dumps({"instance": i, "rows": rows}) + "\n")
            f = lambda x, y: sum(q["classifier"] == x and q["trace"] == y for q in rows)
            print(i, "calls", len(rows), "tp", f(True, True), "fp", f(True, False), "fn", f(False, True), "tn", f(False, False), round(time.time() - t0), flush=True)
        finally:
            launch.LAUNCH = old
            if s:
                s.close()
            subprocess.run(["docker", "rm", "-f", c], capture_output=True); shutil.rmtree(w, ignore_errors=True); subprocess.run(["docker", "rmi", "-f", meta["docker_image"]], capture_output=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]))
