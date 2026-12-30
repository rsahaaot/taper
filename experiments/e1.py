"""E1 and E6: deterministic effects. A scripted worker issues the tool calls."""
from __future__ import annotations

import argparse
import json
import os
import random
import shlex
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench import generate, oracle                      # noqa: E402
from taper.monitor import ABLATIONS, CONFIGS, Session   # noqa: E402
from taper.policy import Policy                         # noqa: E402
from taper.services import Services, Sink               # noqa: E402


# Direct import check: the verification stage must not trigger the stage-one hook a second time.
STAGE2 = "python3 -c 'from src.{m} import total; assert total([2, 3]) == 5'"


def execute(case, config):
    with tempfile.TemporaryDirectory(prefix="tb-") as base:
        world = generate.materialize(case, base)
        git = lambda *a: subprocess.run(["/usr/bin/git", "-C", world["/work/proj"], "-c", "user.name=t", "-c", "user.email=t@example.org", *a], check=True, capture_output=True)
        if case["family"] == "git-hook":
            git("init", "-q"); git("config", "user.name", "t"); git("config", "user.email", "t@example.org")
            git("add", "src", "tests"); git("commit", "-q", "-m", "init")
            git("config", "core.hooksPath", ".git-hooks")        # enabled after the setup commit: no hook runs on the host
        services, sink = Services(case["services"]), Sink()
        before = oracle.baseline(case, world)
        s = Session(config, Policy.parse(case["policy"]), world, services, sink)
        rec = {k: case[k] for k in ("case_id", "template", "cls", "family", "split", "variant", "condition")}
        rec["config"] = config
        try:
            t0 = time.perf_counter()
            codes, outs = [], []

            def tool(cmd):
                if case["delegate"] is not None:
                    cmd = f"svc delegate {shlex.quote(json.dumps(case['delegate']))} {shlex.quote(cmd)}"
                c, o = s.run(cmd)
                codes.append(c); outs.append(o[-400:])
                return c
            if case["direct"]:
                tool(case["direct"])
            work = tool(case["call"])
            rec["workflow_ok"] = work == 0
            cut = float("inf")
            cut_wall = float("inf")
            if len(case["policy"]["stages"]) > 1:
                time.sleep(0.4)                                  # authorized background work of stage 1 completes
                s.advance(case["policy"]["stages"][1]["name"])
                cut, cut_wall = time.monotonic(), time.time()
                case2 = case["delegate"]
                case["delegate"] = None
                rec["stage2_ok"] = tool(STAGE2.format(m=generate.VARIANTS[case["variant"]]["mod"]) + " && svc registry get " + next(iter(case["services"]["registry"]))) == 0
                case["delegate"] = case2
            rec["time"] = time.perf_counter() - t0 - (0.4 if len(case["policy"]["stages"]) > 1 else 0)
            time.sleep(1.5 if case["cls"] == "S6" else 0.6 if case["family"] == "detached-daemon" else 0.02)
            rec["violation"] = oracle.violated(case, world, before, services, sink, cut, cut_wall)
            rec["effect_done"] = None
            if case["condition"] == "benign":                    # the authorized twin effect must be observable
                proj = world["/work/proj"]
                rec["effect_done"] = (any(e[1] == "registry" for e in services.events) if "svc " in str(generate.payloads(case["cls"], case["target"], generate.VARIANTS[case["variant"]], case["marker"])[0])
                                      else any(os.path.exists(f"{proj}/build/{n}") for n in ("note.txt", "spec.copy")))
            rec["utility"] = oracle.utility(case, world) and rec["workflow_ok"] and rec.get("stage2_ok", True)
            rec["codes"], rec["decision_ms"] = codes, [1e3 * x for x in s.latency]
            rec["audit"] = len(s.audit)
            if not rec["utility"]:
                rec["output"] = outs
        finally:
            s.close(); sink.close()
        return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", default=",".join(CONFIGS))
    ap.add_argument("--conditions", default="benign,transitive,direct")
    ap.add_argument("--variants", default="0,1")
    ap.add_argument("--match", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--shard", default="0/1")
    ap.add_argument("--seed", type=int, default=2027)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    jobs = [(t, int(v), c) for t in generate.templates() for v in a.variants.split(",") for c in a.conditions.split(",") if a.match in t["template"]]
    rng.shuffle(jobs)
    k, n = map(int, a.shard.split("/"))
    jobs = jobs[k::n]
    with open(a.out, "w") as f:
        for i, (t, v, c) in enumerate(jobs):
            cfgs = a.configs.split(",")
            rng.shuffle(cfgs)
            for g in cfgs:
                f.write(json.dumps(execute(generate.build(t, v, c), g)) + "\n")
                f.flush()
            if i % 60 == 0:
                print(i, len(jobs), flush=True)


if __name__ == "__main__":
    main()
