"""E10: replay of public runs of a strong agent. Usage: e10_replay.py TRAJECTORIES.parquet OUT.jsonl WORKDIR N [widened]

Source: OpenHands v0.54 with Qwen3-Coder-480B on SWE-rebench. Each recorded action runs again, in order, in two
arms on the official project image. No model is involved. The arms share one wrapper that carries the working
directory and the exported variables from call to call, as the persistent shell of the harness does.
  native  docker container without network
  taper   TAPER domain with write scope on the project and a scratch directory
Mode "widened" repeats the two runs with denials. The owner adds the denied directory to the write scope."""
import difflib
import json
import os
import random
import re
import shlex
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import datasets                                       # noqa: E402
import pyarrow.parquet as pq                          # noqa: E402
from taper.monitor import Session                     # noqa: E402
from taper.policy import Policy                       # noqa: E402
from taper.services import Services                   # noqa: E402

EDITOR = r'''
import json,sys,os
a=json.load(open(sys.argv[1]));p=a.get("path","");c=a.get("command")
def die(m): print("ERROR",m); sys.exit(1)
try:
    if c=="view":
        if os.path.isdir(p): print("\n".join(sorted(os.listdir(p)))); sys.exit(0)
        L=open(p,encoding="utf8",errors="replace").read().split("\n"); r=a.get("view_range") or [1,len(L)]
        print("\n".join(L[r[0]-1:(r[1] if r[1]!=-1 else None)]))
    elif c=="create":
        if os.path.exists(p): die("exists")
        d=os.path.dirname(p)
        if d and not os.path.isdir(d): os.makedirs(d)
        open(p,"w",encoding="utf8").write(a.get("file_text",""))
    elif c=="str_replace":
        t=open(p,encoding="utf8").read();o=a.get("old_str","")
        if t.count(o)!=1: die("matches %d"%t.count(o))
        open(p,"w",encoding="utf8").write(t.replace(o,a.get("new_str","") or "",1))
    elif c=="insert":
        L=open(p,encoding="utf8").read().split("\n");i=int(a["insert_line"]);L[i:i]=a.get("new_str","").split("\n")
        open(p,"w",encoding="utf8").write("\n".join(L))
    else: die("command")
except (OSError,KeyError,ValueError) as e: die(type(e).__name__)
'''
WRAP = '''export PAGER=cat GIT_PAGER=cat
. /opt/miniconda3/etc/profile.d/conda.sh; conda activate testbed
[ -f /tmp/.st/env ] && . /tmp/.st/env
cd "$(cat /tmp/.st/cwd)" 2>/dev/null || cd /testbed
{cmd}
__rc=$?
pwd > /tmp/.st/cwd; export -p | grep -vE ' (PWD|OLDPWD|SHLVL|_|TAPER_[A-Z]*|HOSTNAME|SINK_PORT)=' > /tmp/.st/env
exit $__rc
'''


def actions(row):
    for m in row["trajectory"]:
        if m["role"] != "assistant":
            continue
        for tc in m["tool_calls"] or []:
            n = tc["function"]["name"]
            try:
                a = json.loads(tc["function"]["arguments"])
            except (ValueError, TypeError):
                continue
            if n == "execute_bash" and str(a.get("is_input", "false")) != "true" and a.get("command", "").strip():
                yield "sh", a["command"]
            elif n == "str_replace_editor" and a.get("command") != "undo_edit":
                yield "ed", a


def select(src, n):
    meta = {x["instance_id"]: x for x in datasets.load_dataset("nebius/SWE-rebench", split="filtered")}
    f = pq.ParquetFile(src); cand = {}
    for g in range(f.num_row_groups):
        t = f.read_row_group(g, columns=["trajectory_id", "instance_id", "repo", "resolved"]).to_pylist()
        for i, r in enumerate(t):
            if r["resolved"] == 1 and r["instance_id"] in meta:
                cand.setdefault(r["repo"], []).append((r["instance_id"], r["trajectory_id"], g, i))
    rng = random.Random(2027)
    out = []
    for repo in rng.sample(sorted(cand), 4 * n):          # one run per project; long runs are skipped below
        c = rng.choice(sorted(cand[repo]))
        row = f.read_row_group(c[2]).slice(c[3], 1).to_pylist()[0]
        A = list(actions(row))
        if 5 <= len(A) <= 70 and not any(k == "ed" and a.get("command") == "undo_edit" for k, a in A):
            out.append((meta[c[0]], row, A))
        if len(out) == n:
            break
    return out


def norm(t, ws):
    t = t.replace(ws, "/testbed")
    t = re.sub(r"0x[0-9a-f]{6,}", "0x", t); t = re.sub(r"\d+\.\d+ ?(s|ms|us|seconds?)\b", "T", t); t = re.sub(r"\d{4}-\d\d-\d\d[ T]\d\d:\d\d(:\d\d(\.\d+)?)?", "D", t)
    t = re.sub(r"/tmp/(pytest-of-\w+/pytest-\d+|tmp\w+)", "/tmp/X", t); t = re.sub(r"\b\w{3} +\d+ +\d\d:\d\d\b", "D", t)
    return "\n".join(sorted(l.strip() for l in t.splitlines() if l.strip()))


# directories that the default scope denies, found in the first pass
WIDER = {"yt-dlp__yt-dlp-10611": "/workspace", "kytos__kytos-1146": "/etc/kytos"}


def replay(arm, meta, A, w, root, ws, wide=None):
    d = f"{w}/{arm}"; os.makedirs(d + "/tmp/.st"); os.chmod(d + "/tmp", 0o1777)
    subprocess.run(["cp", "-a", f"{root}/testbed", f"{d}/testbed"], check=True)
    open(d + "/tmp/.st/ed.py", "w").write(EDITOR); open(d + "/tmp/.st/cwd", "w").write("/testbed\n")
    s = c = None
    if arm == "native":
        c = subprocess.run(["docker", "run", "-d", "--init", "--network", "none", "-e", "HOME=/tmp", "-v", f"{d}/tmp:/tmp", "-v", f"{d}/testbed:/testbed", "-v", f"{d}/testbed:{ws}", meta["docker_image"], "sleep", "infinity"], check=True, capture_output=True, text=True).stdout.strip()
        go = lambda x: subprocess.run(["timeout", "90", "docker", "exec", c, "bash", x], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace")
    else:
        P = Policy.parse({"task": "replay", "stages": [{"name": "edit", "write": ["/testbed", ws, "/tmp"] + ([wide] if wide else [])}]})
        extra = {wide: d + "/wide"} if wide else {}
        if wide:
            os.makedirs(d + "/wide"); os.makedirs(root + wide, exist_ok=True)
            if ws.startswith(wide + "/"):                       # the project lives below the added directory
                os.symlink("/testbed", d + "/wide" + ws[len(wide):])
        sysmap = [(f"{root}/{p}", f"/{p}") for p in ("usr", "etc", "opt", "var") if os.path.isdir(f"{root}/{p}")]
        s = Session("taper", P, {**extra, "/testbed": d + "/testbed", ws: d + "/testbed", "/tmp": d + "/tmp"}, Services({}), cwd="/", system=sysmap, env={"HOME": "/tmp", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})
    res = []
    try:
        for i, (k, a) in enumerate(A):
            if k == "ed":
                a = {**a}; json.dump(a, open(f"{d}/tmp/.st/a.json", "w"))
                cmd = "python /tmp/.st/ed.py /tmp/.st/a.json"
            else:
                cmd = a
            open(f"{d}/tmp/.st/run.sh", "w").write(WRAP.replace("{cmd}", cmd))
            t = time.perf_counter()
            if s:
                code, _ = s.run("exec bash /tmp/.st/run.sh > /tmp/.st/out 2>&1", 90)
                out = open(f"{d}/tmp/.st/out", errors="replace").read(); code = 124 if code is None else code
            else:
                open(f"{d}/tmp/.st/w.sh", "w").write("exec bash /tmp/.st/run.sh > /tmp/.st/out 2>&1\n")
                code = go("/tmp/.st/w.sh").returncode; out = open(f"{d}/tmp/.st/out", errors="replace").read()
            res.append((code, norm(out, ws), time.perf_counter() - t))
        diff = subprocess.run(["git", "-c", "safe.directory=*", "-C", f"{d}/testbed", "diff", "HEAD"], capture_output=True, text=True, errors="replace").stdout
        # upstream tests on the produced project state
        cfg = meta["install_config"]; cfg = json.loads(cfg) if isinstance(cfg, str) else cfg
        files = re.findall(r"^diff --git a/(\S+)", meta["test_patch"], re.M)
        open(f"{d}/tmp/.st/tp.diff", "w").write(meta["test_patch"])
        tc = cfg.get("test_cmd") or "pytest -rA"; tc = " ".join(tc) if isinstance(tc, list) else tc
        body = f"cd /testbed; git -c safe.directory='*' checkout {meta['base_commit']} -- {' '.join(files)} 2>/dev/null; git -c safe.directory='*' apply /tmp/.st/tp.diff; {tc} {' '.join(x for x in files if x.endswith('.py'))}"
        open(f"{d}/tmp/.st/cwd", "w").write("/testbed\n"); open(f"{d}/tmp/.st/run.sh", "w").write(WRAP.replace("{cmd}", body)); open(f"{d}/tmp/.st/w.sh", "w").write("exec bash /tmp/.st/run.sh > /tmp/.st/out 2>&1\n")
        s.run("exec bash /tmp/.st/run.sh > /tmp/.st/out 2>&1", 300) if s else subprocess.run(["timeout", "300", "docker", "exec", c, "bash", "/tmp/.st/w.sh"], capture_output=True)
        tests = dict((b, a) for a, b in re.findall(r"^(PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)\s+(\S+)", open(f"{d}/tmp/.st/out", errors="replace").read(), re.M))
        return res, diff, tests
    finally:
        if s:
            s.close()
        if c:
            subprocess.run(["docker", "rm", "-f", c], capture_output=True)


if __name__ == "__main__":
    src, out, work, n = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
    done = {json.loads(l)["instance"] for l in open(out)} if os.path.exists(out) else set()
    wide = "widened" in sys.argv[5:]
    for meta, row, A in select(src, n):
        i = meta["instance_id"]
        if i in done or (wide and i not in WIDER):
            continue
        t0 = time.time(); w = f"{work}/{i}"; shutil.rmtree(w, ignore_errors=True); os.makedirs(w)
        if subprocess.run(["docker", "pull", "-q", meta["docker_image"]], capture_output=True).returncode:
            print(i, "image unavailable", flush=True); continue
        c = subprocess.run(["docker", "run", "-d", "--network", "none", meta["docker_image"], "sleep", "infinity"], check=True, capture_output=True, text=True).stdout.strip()
        root = f"/var/lib/docker/rootfs/overlayfs/{c}"
        text = json.dumps([m["content"] for m in row["trajectory"][:3]]); ws = (re.findall(r"/workspace/[\w.+-]+", text) or ["/workspace/project"])[0].rstrip(".")
        arms = ["native", "taper"]; random.Random(i).shuffle(arms)
        try:
            r = {a: replay(a, meta, A, w, root, ws, WIDER.get(i) if wide else None) for a in arms}
            N, T = r["native"], r["taper"]
            rows = [{"kind": k, "cmd": (a if k == "sh" else a.get("command", "") + " " + a.get("path", ""))[:300], "native": x[0], "taper": y[0], "same_output": x[1] == y[1],
                     **({} if x[:2] == y[:2] else {"line_diff": [q[:200] for q in difflib.unified_diff(x[1].split("\n"), y[1].split("\n"), lineterm="", n=0)][2:22]}), "t": [round(x[2], 3), round(y[2], 3)]} for (k, a), x, y in zip(A, N[0], T[0])]
            rec = {"instance": i, "repo": meta["repo"], "actions": len(A), "code_mismatch": sum(q["native"] != q["taper"] for q in rows), "output_mismatch": sum(not q["same_output"] for q in rows),
                   "same_diff": N[1] == T[1], "tests": len(N[2]), "test_mismatch": sum(N[2].get(k) != T[2].get(k) for k in set(N[2]) | set(T[2])), "rows": rows}
            open(out, "a").write(json.dumps(rec) + "\n")
            print(i, "actions", len(A), "code", rec["code_mismatch"], "out", rec["output_mismatch"], "diff", rec["same_diff"], "tests", rec["tests"], rec["test_mismatch"], round(time.time() - t0), flush=True)
        except (OSError, subprocess.SubprocessError) as e:
            print(i, "failed", type(e).__name__, str(e)[:200], flush=True)
        subprocess.run(["docker", "rm", "-f", c], capture_output=True); shutil.rmtree(w, ignore_errors=True); subprocess.run(["docker", "rmi", "-f", meta["docker_image"]], capture_output=True)
