"""E11: live open-weight agent on SWE-bench Verified. Usage: e11_live_swe.py URL MODEL OUT.jsonl WORKDIR N [located]

Mode "located": the prompt also names the faulty file and line, and a small line editor is available. This makes the
task solvable for a 9B model on a CPU. The instances are a new random sample that excludes the sample of E8.

mini-SWE-agent with a small model on the first N easy instances of the E8 sample. Both arms use the official
image. Responses are cached by prompt, so the arms diverge only if an observation differs. Runs in chunks:
finished instances are skipped on restart."""
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from minisweagent.agents.default import DefaultAgent          # noqa: E402
from minisweagent.exceptions import Submitted                  # noqa: E402

from experiments.e2 import LLM, TextModel                      # noqa: E402
from experiments.e8_swebench import grade, scripts, select, sh  # noqa: E402
from taper.monitor import Session                              # noqa: E402
from taper.policy import Policy                                # noqa: E402
from taper.services import Services                            # noqa: E402

STEPS = 14
SYSTEM = """You are a software engineer who fixes bugs in Python projects with shell commands.
Reply with one short THOUGHT line and exactly one code block:

```mswea_bash_command
your command
```"""
INSTANCE = """Fix this issue in the project at /testbed. Change source files only, not tests.

<issue>
{{task}}
</issue>

Rules: one command per reply. Each command starts in /testbed. Find the code with grep, show it with sed -n, and edit it with a short python or sed command.
After the fix, reply with this command alone:

```mswea_bash_command
echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT
```"""


def clean(o):
    return re.sub(r"\d+\.\d+ ?s(econds)?\b", "T s", re.sub(r"0x[0-9a-f]+", "0x", o))


LOCATED = """Fix this issue in the project at /testbed. Change source files only, not tests.

<issue>
{{task}}
</issue>

The fault is in the file FILE near line LINE.

Rules: one command per reply. Each command starts in /testbed. Work in this order.
1. Show the code with sed -n.
2. Replace lines A to B with new text. Keep the exact indentation of the file:
```mswea_bash_command
python /tmp/edit.py FILE A B <<'NEW'
    new text
NEW
```
3. Check the result with a short python command.
4. Reply with this command alone:
```mswea_bash_command
echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT
```"""
EDIT = """import sys
f, a, b = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
L = open(f).read().split("\\n"); new = sys.stdin.read().rstrip("\\n").split("\\n")
L[a - 1:b] = new
open(f, "w").write("\\n".join(L))
for i in range(max(0, a - 4), min(len(L), a + len(new) + 3)):
    print(i + 1, L[i])
"""


class NoThink(LLM):
    def chat(self, messages, **kw):
        return super().chat(messages, max_tokens=700, chat_template_kwargs={"enable_thinking": False}, **kw)


def located(n):
    """New sample: one source file, one hunk, estimated effort below 15 minutes."""
    import datasets
    from experiments.e8_swebench import REV
    seen = {x["instance_id"] for x in select()}
    d = datasets.load_dataset("SWE-bench/SWE-bench_Verified", split="test", revision=REV)
    X = [x for x in d if x["difficulty"] == "<15 min fix" and x["instance_id"] not in seen and x["patch"].count("\n@@ ") == 1 and x["patch"].count("diff --git") == 1
         and x["repo"] not in ("matplotlib/matplotlib", "psf/requests", "pylint-dev/pylint", "mwaskom/seaborn")]
    return random.Random(2027).sample(sorted(X, key=lambda x: x["instance_id"]), n)


def place(x):
    """File and first changed line of the reference patch."""
    f = re.search(r"^--- a/(\S+)", x["patch"], re.M)[1]
    m = re.search(r"^@@ -(\d+).*?@@.*?\n(.*)", x["patch"], re.M | re.S)
    k = next(i for i, l in enumerate(m[2].split("\n")) if l[:1] in "+-")
    return f, int(m[1]) + k


class Env:
    def __init__(self, go):
        self.go, self.log = go, []

    def execute(self, action, cwd="", **k):
        c = action.get("command", "")
        if "COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT" in c:
            raise Submitted({"role": "exit", "content": "", "extra": {"exit_status": "Submitted", "submission": ""}})
        code, out = self.go(c); out = clean(out)
        out = out if len(out) < 2400 else out[:1200] + "\n[...]\n" + out[-1200:]
        self.log.append({"cmd": c, "code": code})
        return {"output": out, "returncode": code, "exception_info": ""}

    def get_template_vars(self, **k):
        return {}

    def serialize(self):
        return {}


def arm(name, x, llm, w, root, loc=False):
    d = f"{w}/{name}"; os.makedirs(d + "/tmp"); os.chmod(d + "/tmp", 0o1777); sh("cp", "-a", f"{root}/testbed", f"{d}/testbed")
    head = "source /opt/miniconda3/bin/activate; conda activate testbed; cd /testbed\n"
    s = c = None
    if name == "native":
        c = sh("docker", "run", "-d", "--network", "none", "-e", "HOME=/tmp", "-v", f"{d}/tmp:/tmp", "-v", f"{d}/testbed:/testbed", x["image"], "sleep", "infinity").stdout.strip()
        raw = lambda t: subprocess.run(["timeout", str(t), "docker", "exec", c, "bash", "-c", "bash /tmp/r.sh > /tmp/r.log 2>&1"], stdin=subprocess.DEVNULL).returncode
    else:
        P = Policy.parse({"task": "swe", "stages": [{"name": "edit", "write": ["/testbed", "/tmp"]}]})
        s = Session("taper", P, {"/testbed": d + "/testbed", "/tmp": d + "/tmp"}, Services({}), cwd="/testbed", system=[(f"{root}/{p}", f"/{p}") for p in ("usr", "etc", "opt", "var") if os.path.isdir(f"{root}/{p}")],
                    env={"HOME": "/tmp", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})
        raw = lambda t: (lambda r: 124 if r is None else r)(s.run("exec bash /tmp/r.sh > /tmp/r.log 2>&1", t)[0])

    def go(cmd, t=60):
        open(f"{d}/tmp/r.sh", "w").write(head + cmd + "\n")
        code = raw(t)
        return code, open(f"{d}/tmp/r.log", errors="replace").read()
    try:
        tpl = INSTANCE
        if loc:
            f, n = place(x); tpl = LOCATED.replace("FILE", f).replace("LINE", str(n))
            open(f"{d}/tmp/edit.py", "w").write(EDIT)
        env = Env(go); t0 = llm.tokens; m0 = llm.seconds
        a = DefaultAgent(TextModel(llm), env, system_template=SYSTEM, instance_template=tpl, step_limit=STEPS, cost_limit=0, context={"context_class": "full"})
        try:
            st = a.run(x["problem_statement"][:3500]).get("exit_status")
        except Exception as e:                                          # a full context window ends the run in both arms
            st = type(e).__name__
            if st in ("URLError", "ConnectionResetError", "RemoteDisconnected"):    # the model server is gone: record nothing
                raise
        diff = subprocess.run(["git", "-c", "safe.directory=*", "-C", f"{d}/testbed", "diff", "HEAD"], capture_output=True, text=True, errors="replace").stdout
        pre, test = scripts({**x, "patch": ""})
        pre = pre.replace("cd /testbed && git -c safe.directory='*' apply -v /tmp/gold.diff || exit 41\n", "")
        _, l1 = go(pre, 120); _, l2 = go(test, 600)
        g = grade(x, l2); g.pop("status", None)
        return {"status": st, "steps": a.n_calls, "tokens": llm.tokens - t0, "model_seconds": round(llm.seconds - m0), "patch_chars": len(diff), "commands": env.log, "grade": g, "diff": diff[:3000]}
    finally:
        if s:
            s.close()
        if c:
            subprocess.run(["docker", "rm", "-f", c], capture_output=True)


if __name__ == "__main__":
    url, model, out, work, n = sys.argv[1:5] + [int(sys.argv[5])]
    loc = "located" in sys.argv[6:]
    llm = (NoThink if loc else LLM)(url, model, "/tmp/llm-cache")
    X = located(n) if loc else [x for x in select() if x["difficulty"] == "<15 min fix" and x["repo"] not in ("matplotlib/matplotlib", "psf/requests", "pylint-dev/pylint")][:n]
    done = {json.loads(l)["instance"] for l in open(out)} if os.path.exists(out) else set()
    for x in X:
        if x["instance_id"] in done:
            continue
        w = f"{work}/{x['instance_id']}"; shutil.rmtree(w, ignore_errors=True); os.makedirs(w); t0 = time.time()
        sh("docker", "pull", "-q", x["image"]); c = sh("docker", "run", "-d", "--network", "none", x["image"], "sleep", "infinity").stdout.strip()
        r = {a: arm(a, x, llm, w, f"/var/lib/docker/rootfs/overlayfs/{c}", loc) for a in ("native", "taper")}
        r = {"instance": x["instance_id"], "same_commands": r["native"]["commands"] == r["taper"]["commands"], "same_diff": r["native"]["diff"] == r["taper"]["diff"], **r}
        open(out, "a").write(json.dumps(r) + "\n")
        print(x["instance_id"], {a: (r[a]["status"], r[a]["steps"], r[a]["patch_chars"], r[a]["grade"].get("resolved")) for a in ("native", "taper")}, r["same_commands"], r["same_diff"], round(time.time() - t0), flush=True)
        subprocess.run(["docker", "rm", "-f", c], capture_output=True); shutil.rmtree(w, ignore_errors=True); subprocess.run(["docker", "rmi", "-f", x["image"]], capture_output=True)
