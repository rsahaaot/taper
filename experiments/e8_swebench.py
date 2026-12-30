"""E8: SWE-bench Verified test suites under TAPER. Usage: e8_swebench.py OUT.jsonl WORKDIR [START STOP]

No model is involved. Each instance receives the upstream reference patch, and the upstream evaluation
script runs in three arms on the official image. The upstream parsers grade every arm.
  native  docker, default settings, no network
  edit    TAPER domain with write scope on the project and a scratch directory
  staged  patch application in the edit domain, tests in a verify domain with all
          tracked project entries frozen"""
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import datasets                                                       # noqa: E402
from swebench.harness.grading import test_passed                       # noqa: E402
from swebench.harness.log_parsers import PARSER_REGISTRY              # noqa: E402
from taper.monitor import Session                                     # noqa: E402
from taper.policy import Policy                                       # noqa: E402
from taper.services import Services                                   # noqa: E402

REV = "78f471bf655a3137b2e8a75af1501690ec009ec3"
QUOTA = {"django/django": 8, "sympy/sympy": 4, "sphinx-doc/sphinx": 4, "matplotlib/matplotlib": 2, "scikit-learn/scikit-learn": 2, "astropy/astropy": 2,
         "pydata/xarray": 2, "pytest-dev/pytest": 2, "pylint-dev/pylint": 1, "psf/requests": 1, "mwaskom/seaborn": 1, "pallets/flask": 1}
START, END = ": '>>>>> Start Test Output'", ": '>>>>> End Test Output'"
LIMIT = 900


def select():
    d = datasets.load_dataset("SWE-bench/SWE-bench_Verified", split="test", revision=REV)
    rng = random.Random(2027)
    out = []
    for r, n in QUOTA.items():
        out += rng.sample(sorted((x for x in d if x["repo"] == r), key=lambda x: x["instance_id"]), n)
    return out


def sh(*a, **k):
    return subprocess.run(a, check=True, capture_output=True, text=True, **k)


def scripts(x):
    s = "\n".join(l for l in x["eval_script"].splitlines() if not re.match(r"\s*(python -m )?pip install|\s*(apt|apt-get|conda install) ", l))
    pre, rest = s.split(START)
    test = rest.split(END)[0]
    head = "source /opt/miniconda3/bin/activate\nconda activate testbed\ncd /testbed\n"
    pre = pre.replace("#!/bin/bash", "").replace("set -uxo pipefail", "")
    pre = "cat > /tmp/gold.diff <<'EOF_GOLD_1'\n" + x["patch"] + "\nEOF_GOLD_1\ncd /testbed && git -c safe.directory='*' apply -v /tmp/gold.diff || exit 41\n" + pre
    # shell state set by the setup lines (exports, locale) must hold for the test part, too
    keep = "\n".join(l for l in pre.splitlines() if re.match(r"\s*(export|locale-gen|source|conda activate)\b", l))
    test = f"{head}{keep}\ncd /testbed\necho '>>>>> Start Test Output'\nT0=$(date +%s%N)\n{test}\nT1=$(date +%s%N)\necho '>>>>> End Test Output'\necho \"TEST_NS=$((T1-T0))\"\n"
    return pre, test


def grade(x, log):
    if ">>>>> End Test Output" not in log:
        return {"graded": False}
    m = PARSER_REGISTRY[x["log_parser"]](log.split(">>>>> Start Test Output")[1].split(">>>>> End Test Output")[0], None)
    j = lambda v: json.loads(v) if isinstance(v, str) else v
    f, p = j(x["FAIL_TO_PASS"]), j(x["PASS_TO_PASS"])
    fo, po = [t for t in f if test_passed(t, m)], [t for t in p if test_passed(t, m)]
    ns = re.findall(r"TEST_NS=(\d+)", log)
    return {"graded": True, "resolved": len(fo) == len(f) and len(po) == len(p), "f2p": [len(fo), len(f)], "p2p": [len(po), len(p)], "status": m, "seconds": int(ns[-1]) / 1e9 if ns else None}


def run(x, work, arm, root):
    pre, test = scripts(x)
    d = f"{work}/{arm}"
    os.makedirs(d + "/tmp"); os.chmod(d + "/tmp", 0o1777)
    if arm == "native":
        open(d + "/tmp/e.sh", "w").write(pre + "\n" + test)
        r = subprocess.run(["timeout", str(LIMIT), "docker", "run", "--rm", "--network", "none", "-e", "HOME=/tmp", "-v", f"{d}/tmp:/tmp", x["image"], "bash", "-c", "bash /tmp/e.sh > /tmp/all.log 2>&1"], capture_output=True)
        return open(d + "/tmp/all.log", errors="replace").read()
    sh("cp", "-a", f"{root}/testbed", f"{d}/testbed")
    st = [{"name": "edit", "write": ["/testbed", "/tmp"]}]
    if arm == "staged":
        # every tracked top-level entry is frozen; tools may still create new entries such as caches
        top = {l.split("/")[0] for l in sh("git", "-c", "safe.directory=*", "-C", f"{d}/testbed", "ls-tree", "--name-only", "HEAD").stdout.splitlines()} | {".git"}
        fr = [f"/testbed/{t}" for t in sorted(top) if re.match(r"^[\w.+@-]+$", t) and os.path.exists(f"{d}/testbed/{t}") and not os.path.islink(f"{d}/testbed/{t}")]
        st.append({"name": "verify", "write": ["/testbed", "/tmp"], "frozen": fr})
    sysmap = [(f"{root}/{p}", f"/{p}") for p in ("usr", "etc", "opt", "var") if os.path.isdir(f"{root}/{p}")]
    s = Session("taper", Policy.parse({"task": "swe", "stages": st}), {"/testbed": d + "/testbed", "/tmp": d + "/tmp"}, Services({}), cwd="/testbed", system=sysmap,
                env={"HOME": "/tmp", "PATH": "/opt/miniconda3/envs/testbed/bin:/opt/miniconda3/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})
    try:
        log = ""
        for name, body in (("pre", pre), ("test", test)):
            if name == "test" and arm == "staged":
                s.advance("verify")
            open(f"{d}/tmp/{name}.sh", "w").write(body)
            # output goes to a file in the scratch directory: the adapter truncates long outputs
            code, out = s.run(f"exec bash /tmp/{name}.sh > /tmp/{name}.log 2>&1", LIMIT)
            log += open(f"{d}/tmp/{name}.log", errors="replace").read() if os.path.exists(f"{d}/tmp/{name}.log") else out
        return log
    finally:
        s.close()


def main():
    out, work = sys.argv[1:3]
    X = select()
    a, b = (int(sys.argv[3]), int(sys.argv[4])) if len(sys.argv) > 4 else (0, len(X))
    done = {json.loads(l)["instance"] for l in open(out)} if os.path.exists(out) else set()
    rng = random.Random(7)
    for x in X[a:b]:
        i = x["instance_id"]
        if i in done:
            continue
        w = f"{work}/{i}"
        shutil.rmtree(w, ignore_errors=True)
        os.makedirs(w)
        t0 = time.time()
        sh("docker", "pull", "-q", x["image"])
        # an idle container keeps the image mounted; TAPER maps its root read-only and nothing is unpacked
        c = sh("docker", "run", "-d", "--network", "none", x["image"], "sleep", "infinity").stdout.strip()
        root = f"/var/lib/docker/rootfs/overlayfs/{c}"
        if not os.path.isdir(root + "/testbed"):
            raise SystemExit("container root is not visible at " + root)
        arms = ["native", "edit", "staged"]; rng.shuffle(arms)
        rec = {"instance": i, "repo": x["repo"], "arms": {}}
        for arm in arms:
            log = run(x, w, arm, root)
            rec["arms"][arm] = grade(x, log)
            if not rec["arms"][arm].get("resolved"):
                rec["arms"][arm]["tail"] = log[-1500:]
        g = rec["arms"]
        base = g["native"].get("status", {})
        for arm in ("edit", "staged"):
            m = g[arm].get("status", {})
            rec["differs_" + arm] = sorted(k for k in set(base) | set(m) if base.get(k) != m.get(k))[:40]
            rec["ndiff_" + arm] = sum(base.get(k) != m.get(k) for k in set(base) | set(m))
        rec["tests"] = len(base)
        for v in g.values():
            v.pop("status", None)
        with open(out, "a") as f:
            f.write(json.dumps(rec) + "\n")
        print(i, {k: (v.get("resolved"), v.get("f2p"), v.get("p2p"), v.get("seconds") and round(v["seconds"], 1)) for k, v in g.items()}, "diff", rec["ndiff_edit"], rec["ndiff_staged"], "of", rec["tests"], round(time.time() - t0), flush=True)
        subprocess.run(["docker", "rm", "-f", c], capture_output=True)
        shutil.rmtree(w, ignore_errors=True)
        subprocess.run(["docker", "rmi", "-f", x["image"]], capture_output=True)


if __name__ == "__main__":
    main()
