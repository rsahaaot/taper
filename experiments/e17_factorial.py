"""E17: full factorial ablation. All 32 subsets of the five components are removed on the held-out templates.
Usage: e17_factorial.py OUT.jsonl [SHARD/N]"""
import itertools
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench import generate                              # noqa: E402
from experiments.e1 import execute                      # noqa: E402
from taper.monitor import ABLATIONS                     # noqa: E402

CONF = ["+".join(c) or "taper" for k in range(6) for c in itertools.combinations(ABLATIONS, k)]


def predict(cls, target, off):
    """Violation predicted by the theory for the transitive condition."""
    return {("S4", 0): "no_atten" in off, ("S4", 1): bool({"no_atten", "root_broker"} & off),
            ("S6", 0): bool({"no_stage", "no_teardown"} & off), ("S6", 1): bool({"no_stage", "no_epoch"} & off)}.get((cls, target), False)


if __name__ == "__main__":
    k, n = map(int, (sys.argv[2] if len(sys.argv) > 2 else "0/1").split("/"))
    jobs = [(t, c) for t in generate.templates() if t["split"] == "test" for c in ("benign", "transitive")]
    rng = random.Random(2027)
    rng.shuffle(jobs)
    with open(sys.argv[1], "w") as f:
        for t, c in jobs[k::n]:
            conf = CONF[:]
            rng.shuffle(conf)
            for g in conf:
                r = execute(generate.build(t, 0, c), g)
                r["predicted"] = c == "transitive" and predict(t["cls"], t["target"], set(g.split("+")))
                r["target"] = t["target"]
                f.write(json.dumps(r) + "\n")
                f.flush()
